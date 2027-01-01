// Package publish implements write-once receipt binding, setup qualification,
// conditional target-ref publication, and crash reconciliation (R42, R43, R48-R51).
package publish

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

const bindingStoreSchemaVersion = "oath.binding-store/v1"

// BindingKeyString returns an unambiguous canonical string key for a ReceiptBindingKey.
func BindingKeyString(key oath.ReceiptBindingKey) string {
	b, _ := json.Marshal([]string{key.ProjectID, key.TargetRef, key.BaseCommit, key.CandidateCommit})
	return string(b)
}

// BindingRecord holds the write-once eligible receipt binding for (project, ref, B, C).
type BindingRecord struct {
	Key           oath.ReceiptBindingKey `json:"key"`
	ReceiptDigest string                 `json:"receipt_digest"`
	Receipt       oath.AdmissionReceipt  `json:"receipt"`
	BoundAt       time.Time              `json:"bound_at"`
}

type persistedBindingStore struct {
	SchemaVersion string                           `json:"schema_version"`
	Bindings      map[string]BindingRecord         `json:"bindings"`
	Evaluations   map[string][]oath.GateEvaluation `json:"evaluations"`
}

// BindingStore is a thread-safe, optionally durable JSON store for write-once
// eligible publication bindings and append-only intermediate gate evaluations.
// All disk I/O runs off the read lock.
type BindingStore struct {
	path    string
	writeMu sync.Mutex

	mu          sync.RWMutex
	bindings    map[string]BindingRecord
	evaluations map[string][]oath.GateEvaluation
}

// NewBindingStore opens or initializes a BindingStore. An empty path runs in memory.
func NewBindingStore(path string) (*BindingStore, error) {
	s := &BindingStore{
		path:        path,
		bindings:    make(map[string]BindingRecord),
		evaluations: make(map[string][]oath.GateEvaluation),
	}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read binding store %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return s, nil
	}
	var ps persistedBindingStore
	if err := json.Unmarshal(data, &ps); err != nil {
		return nil, fmt.Errorf("decode binding store %q: %w", path, err)
	}
	if ps.SchemaVersion != "" && ps.SchemaVersion != bindingStoreSchemaVersion {
		return nil, fmt.Errorf("unsupported binding store schema version %q", ps.SchemaVersion)
	}
	for k, v := range ps.Bindings {
		s.bindings[k] = cloneBinding(v)
	}
	for k, evs := range ps.Evaluations {
		cp := make([]oath.GateEvaluation, len(evs))
		for i, ev := range evs {
			cp[i] = cloneEvaluation(ev)
		}
		s.evaluations[k] = cp
	}
	return s, nil
}

// BindEligible performs a strictly conditional write-once create for (project, ref, B, C).
// Intermediate non-eligible evaluations are rejected (R43, R50).
// Re-binding the exact same receiptDigest returns the existing record with created=false.
// Re-binding a different receiptDigest returns a GateError with ReasonReceiptAlreadyBound.
func (s *BindingStore) BindEligible(key oath.ReceiptBindingKey, receipt *oath.AdmissionReceipt, receiptDigest string) (*BindingRecord, bool, error) {
	if key.ProjectID == "" || key.TargetRef == "" || key.BaseCommit == "" || key.CandidateCommit == "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "binding key fields must be non-empty", false, nil)
	}
	if receipt == nil {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt must not be nil", false, nil)
	}
	if receiptDigest == "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "receipt_digest must be non-empty", false, nil)
	}
	if receipt.Status != oath.StatusEligible {
		return nil, false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("only eligible receipts may consume write-once binding, got %q", receipt.Status),
			false,
			nil,
		)
	}
	if receipt.ProjectID != key.ProjectID ||
		receipt.TargetRef != key.TargetRef ||
		receipt.BaseCommit != key.BaseCommit ||
		receipt.CandidateCommit != key.CandidateCommit {
		return nil, false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonObservableInputsMismatch,
			"receipt transition identity does not match binding key",
			false,
			nil,
		)
	}

	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.RLock()
	if existing, ok := s.bindings[kStr]; ok {
		s.mu.RUnlock()
		if existing.ReceiptDigest == receiptDigest {
			out := cloneBinding(existing)
			return &out, false, nil
		}
		return nil, false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonReceiptAlreadyBound,
			fmt.Sprintf("slot already bound to digest %q, rejecting %q", existing.ReceiptDigest, receiptDigest),
			false,
			nil,
		)
	}
	nextBindings := make(map[string]BindingRecord, len(s.bindings)+1)
	for k, v := range s.bindings {
		nextBindings[k] = cloneBinding(v)
	}
	rec := BindingRecord{
		Key:           key,
		ReceiptDigest: receiptDigest,
		Receipt:       cloneReceipt(*receipt),
		BoundAt:       time.Now().UTC(),
	}
	nextBindings[kStr] = cloneBinding(rec)

	nextEvals := cloneEvaluationsMap(s.evaluations)
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals); err != nil {
			return nil, false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist binding store", true, err)
		}
	}

	s.mu.Lock()
	s.bindings = nextBindings
	s.mu.Unlock()

	out := cloneBinding(rec)
	return &out, true, nil
}

// LookupBinding returns the write-once eligible binding for key, if present.
func (s *BindingStore) LookupBinding(key oath.ReceiptBindingKey) (*BindingRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.bindings[BindingKeyString(key)]
	if !ok {
		return nil, false
	}
	out := cloneBinding(rec)
	return &out, true
}

// RecordEvaluation appends an intermediate/blocked GateEvaluation to history
// without consuming the write-once eligible publication binding (R43).
func (s *BindingStore) RecordEvaluation(eval *oath.GateEvaluation) error {
	if eval == nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "evaluation must not be nil", false, nil)
	}
	if eval.Status == oath.StatusEligible || eval.Status == oath.StatusLanded {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "eligible/landed decisions must use AdmissionReceipt and BindEligible", false, nil)
	}
	key := oath.ReceiptBindingKey{
		ProjectID:       eval.ProjectID,
		TargetRef:       eval.TargetRef,
		BaseCommit:      eval.BaseCommit,
		CandidateCommit: eval.CandidateCommit,
	}
	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.RLock()
	nextBindings := make(map[string]BindingRecord, len(s.bindings))
	for k, v := range s.bindings {
		nextBindings[k] = cloneBinding(v)
	}
	nextEvals := cloneEvaluationsMap(s.evaluations)
	nextEvals[kStr] = append(nextEvals[kStr], cloneEvaluation(*eval))
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals); err != nil {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist evaluation history", true, err)
		}
	}

	s.mu.Lock()
	s.evaluations = nextEvals
	s.mu.Unlock()
	return nil
}

// EvaluationsFor returns a cloned history of intermediate evaluations for key.
func (s *BindingStore) EvaluationsFor(key oath.ReceiptBindingKey) []oath.GateEvaluation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	evs := s.evaluations[BindingKeyString(key)]
	if len(evs) == 0 {
		return nil
	}
	out := make([]oath.GateEvaluation, len(evs))
	for i, ev := range evs {
		out[i] = cloneEvaluation(ev)
	}
	return out
}

func cloneReceipt(r oath.AdmissionReceipt) oath.AdmissionReceipt {
	raw, err := json.Marshal(r)
	if err != nil {
		return r
	}
	var cp oath.AdmissionReceipt
	if err := json.Unmarshal(raw, &cp); err != nil {
		return r
	}
	return cp
}

func cloneBinding(b BindingRecord) BindingRecord {
	cp := b
	cp.Receipt = cloneReceipt(b.Receipt)
	return cp
}

func cloneEvaluation(ev oath.GateEvaluation) oath.GateEvaluation {
	raw, err := json.Marshal(ev)
	if err != nil {
		return ev
	}
	var cp oath.GateEvaluation
	if err := json.Unmarshal(raw, &cp); err != nil {
		return ev
	}
	return cp
}

func cloneEvaluationsMap(m map[string][]oath.GateEvaluation) map[string][]oath.GateEvaluation {
	out := make(map[string][]oath.GateEvaluation, len(m)+1)
	for k, v := range m {
		cp := make([]oath.GateEvaluation, len(v))
		for i, ev := range v {
			cp[i] = cloneEvaluation(ev)
		}
		out[k] = cp
	}
	return out
}

func persistBindingStore(path string, bindings map[string]BindingRecord, evaluations map[string][]oath.GateEvaluation) error {
	// Ensure deterministic map ordering isn't required by JSON consumers; sort is cosmetic here.
	keys := make([]string, 0, len(bindings))
	for k := range bindings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ps := persistedBindingStore{
		SchemaVersion: bindingStoreSchemaVersion,
		Bindings:      bindings,
		Evaluations:   evaluations,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oath-publish-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
