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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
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
	SchemaVersion   string                           `json:"schema_version"`
	Bindings        map[string]BindingRecord         `json:"bindings"`
	Evaluations     map[string][]oath.GateEvaluation `json:"evaluations"`
	ConsumedWaivers map[string]bool                  `json:"consumed_waivers,omitempty"`
}

// BindingStore is a thread-safe, cross-process-locked, optionally durable JSON
// store for write-once eligible publication bindings, append-only intermediate
// gate evaluations, and durably consumed one-use waivers.
// All disk I/O runs off the read lock.
type BindingStore struct {
	path    string
	writeMu sync.Mutex

	mu              sync.RWMutex
	bindings        map[string]BindingRecord
	evaluations     map[string][]oath.GateEvaluation
	consumedWaivers map[string]bool
}

// NewBindingStore opens or initializes a BindingStore. An empty path runs in memory.
func NewBindingStore(path string) (*BindingStore, error) {
	s := &BindingStore{
		path:            path,
		bindings:        make(map[string]BindingRecord),
		evaluations:     make(map[string][]oath.GateEvaluation),
		consumedWaivers: make(map[string]bool),
	}
	if path == "" {
		return s, nil
	}
	if err := s.reloadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *BindingStore) reloadLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read binding store %q: %w", s.path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	var ps persistedBindingStore
	if err := receipt.DecodeStrictJSON(data, &ps); err != nil {
		return fmt.Errorf("decode binding store %q: %w", s.path, err)
	}
	if ps.SchemaVersion != "" && ps.SchemaVersion != bindingStoreSchemaVersion {
		return fmt.Errorf("unsupported binding store schema version %q", ps.SchemaVersion)
	}
	bindings := make(map[string]BindingRecord, len(ps.Bindings))
	for k, v := range ps.Bindings {
		bindings[k] = cloneBinding(v)
	}
	evals := make(map[string][]oath.GateEvaluation, len(ps.Evaluations))
	for k, evs := range ps.Evaluations {
		cp := make([]oath.GateEvaluation, len(evs))
		for i, ev := range evs {
			cp[i] = cloneEvaluation(ev)
		}
		evals[k] = cp
	}
	consumed := make(map[string]bool, len(ps.ConsumedWaivers))
	for wid, used := range ps.ConsumedWaivers {
		if used && wid != "" {
			consumed[wid] = true
		}
	}
	s.mu.Lock()
	s.bindings = bindings
	s.evaluations = evals
	s.consumedWaivers = consumed
	s.mu.Unlock()
	return nil
}

// validateEligibleReceipt verifies AdmissionReceipt schema/completeness AND
// exact canonical SHA-256 digest binding (P0-14).
func validateEligibleReceipt(r *oath.AdmissionReceipt, receiptDigest string) error {
	if r == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt must not be nil", false, nil)
	}
	if receiptDigest == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "receipt_digest must be non-empty", false, nil)
	}
	if r.Status != oath.StatusEligible {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("only eligible receipts may consume write-once binding, got %q", r.Status),
			false,
			nil,
		)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "marshal admission receipt", false, err)
	}
	if _, err := receipt.ValidateAdmissionReceipt(raw); err != nil {
		return err
	}
	computedDigest, err := receipt.SHA256Canonical(r)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "canonicalize admission receipt", false, err)
	}
	if computedDigest != receiptDigest {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("receipt_digest mismatch: computed %q, got %q", computedDigest, receiptDigest),
			false,
			nil,
		)
	}
	return nil
}

// BindEligible performs a strictly conditional write-once create for (project, ref, B, C).
// Intermediate non-eligible evaluations are rejected (R43, R50).
// Re-binding the exact same receiptDigest returns the existing record with created=false.
// Re-binding a different receiptDigest returns a GateError with ReasonReceiptAlreadyBound.
func (s *BindingStore) BindEligible(key oath.ReceiptBindingKey, recInput *oath.AdmissionReceipt, receiptDigest string) (*BindingRecord, bool, error) {
	if key.ProjectID == "" || key.TargetRef == "" || key.BaseCommit == "" || key.CandidateCommit == "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "binding key fields must be non-empty", false, nil)
	}
	if err := validateEligibleReceipt(recInput, receiptDigest); err != nil {
		return nil, false, err
	}
	if recInput.ProjectID != key.ProjectID ||
		recInput.TargetRef != key.TargetRef ||
		recInput.BaseCommit != key.BaseCommit ||
		recInput.CandidateCommit != key.CandidateCommit {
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

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return nil, false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire binding store lock", true, err)
		}
		defer unlock()
		if err := s.reloadLocked(); err != nil {
			return nil, false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "reload binding store", true, err)
		}
	}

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
		Receipt:       cloneReceipt(*recInput),
		BoundAt:       time.Now().UTC(),
	}
	nextBindings[kStr] = cloneBinding(rec)

	nextEvals := cloneEvaluationsMap(s.evaluations)
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextConsumed); err != nil {
			return nil, false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist binding store", true, err)
		}
	}

	s.mu.Lock()
	s.bindings = nextBindings
	s.mu.Unlock()

	out := cloneBinding(rec)
	return &out, true, nil
}

// BindEligibleWithWaivers atomically (under both in-process writeMu and cross-process
// Flock) checks that none of waiverIDs have already been consumed by another transition,
// creates the write-once binding for (project, ref, B, C), and marks waiverIDs consumed
// in a single atomic write (P1-12, R47, R50).
// If the exact (key, receiptDigest) binding already exists, it returns created=false
// idempotently without re-failing on its own already-consumed waivers.
func (s *BindingStore) BindEligibleWithWaivers(key oath.ReceiptBindingKey, recInput *oath.AdmissionReceipt, receiptDigest string, waiverIDs []string) (*BindingRecord, bool, error) {
	if key.ProjectID == "" || key.TargetRef == "" || key.BaseCommit == "" || key.CandidateCommit == "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "binding key fields must be non-empty", false, nil)
	}
	if err := validateEligibleReceipt(recInput, receiptDigest); err != nil {
		return nil, false, err
	}
	if recInput.ProjectID != key.ProjectID ||
		recInput.TargetRef != key.TargetRef ||
		recInput.BaseCommit != key.BaseCommit ||
		recInput.CandidateCommit != key.CandidateCommit {
		return nil, false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonObservableInputsMismatch,
			"receipt transition identity does not match binding key",
			false,
			nil,
		)
	}

	cleanedWaivers := make([]string, 0, len(waiverIDs))
	seenWaiver := make(map[string]bool, len(waiverIDs))
	for _, rawID := range waiverIDs {
		wid := strings.TrimSpace(rawID)
		if wid == "" {
			return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiverID must not be empty", false, nil)
		}
		if !seenWaiver[wid] {
			seenWaiver[wid] = true
			cleanedWaivers = append(cleanedWaivers, wid)
		}
	}

	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return nil, false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire binding store lock", true, err)
		}
		defer unlock()
		if err := s.reloadLocked(); err != nil {
			return nil, false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "reload binding store", true, err)
		}
	}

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
	for _, wid := range cleanedWaivers {
		if s.consumedWaivers[wid] {
			s.mu.RUnlock()
			return nil, false, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonWaiverAlreadyConsumed,
				fmt.Sprintf("one-use waiver %q has already been consumed", wid),
				false,
				nil,
			)
		}
	}
	nextBindings := make(map[string]BindingRecord, len(s.bindings)+1)
	for k, v := range s.bindings {
		nextBindings[k] = cloneBinding(v)
	}
	rec := BindingRecord{
		Key:           key,
		ReceiptDigest: receiptDigest,
		Receipt:       cloneReceipt(*recInput),
		BoundAt:       time.Now().UTC(),
	}
	nextBindings[kStr] = cloneBinding(rec)

	nextEvals := cloneEvaluationsMap(s.evaluations)
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	for _, wid := range cleanedWaivers {
		nextConsumed[wid] = true
	}
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextConsumed); err != nil {
			return nil, false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist binding store", true, err)
		}
	}

	s.mu.Lock()
	s.bindings = nextBindings
	s.consumedWaivers = nextConsumed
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

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire binding store lock", true, err)
		}
		defer unlock()
		if err := s.reloadLocked(); err != nil {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "reload binding store", true, err)
		}
	}

	s.mu.RLock()
	nextBindings := make(map[string]BindingRecord, len(s.bindings))
	for k, v := range s.bindings {
		nextBindings[k] = cloneBinding(v)
	}
	nextEvals := cloneEvaluationsMap(s.evaluations)
	nextEvals[kStr] = append(nextEvals[kStr], cloneEvaluation(*eval))
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextConsumed); err != nil {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist evaluation history", true, err)
		}
	}

	s.mu.Lock()
	s.evaluations = nextEvals
	s.mu.Unlock()
	return nil
}

// MarkWaiverConsumed durably records a waiverID as consumed (P0-12 / P1-11).
func (s *BindingStore) MarkWaiverConsumed(waiverID string) error {
	wid := strings.TrimSpace(waiverID)
	if wid == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiverID must not be empty", false, nil)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire binding store lock", true, err)
		}
		defer unlock()
		if err := s.reloadLocked(); err != nil {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "reload binding store", true, err)
		}
	}

	s.mu.RLock()
	if s.consumedWaivers[wid] {
		s.mu.RUnlock()
		return nil
	}
	nextBindings := make(map[string]BindingRecord, len(s.bindings))
	for k, v := range s.bindings {
		nextBindings[k] = cloneBinding(v)
	}
	nextEvals := cloneEvaluationsMap(s.evaluations)
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	nextConsumed[wid] = true
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextConsumed); err != nil {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist consumed waivers", true, err)
		}
	}

	s.mu.Lock()
	s.consumedWaivers = nextConsumed
	s.mu.Unlock()
	return nil
}

// IsWaiverConsumed reports whether waiverID has been durably consumed.
func (s *BindingStore) IsWaiverConsumed(waiverID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.consumedWaivers[strings.TrimSpace(waiverID)]
}

// ConsumedWaivers returns a cloned map of all durably consumed waiver IDs.
func (s *BindingStore) ConsumedWaivers() map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneBoolMap(s.consumedWaivers)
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

func cloneBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m)+1)
	for k, v := range m {
		if v {
			out[k] = true
		}
	}
	return out
}

func persistBindingStore(path string, bindings map[string]BindingRecord, evaluations map[string][]oath.GateEvaluation, consumedWaivers map[string]bool) error {
	// Ensure deterministic map ordering isn't required by JSON consumers; sort is cosmetic here.
	keys := make([]string, 0, len(bindings))
	for k := range bindings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ps := persistedBindingStore{
		SchemaVersion:   bindingStoreSchemaVersion,
		Bindings:        bindings,
		Evaluations:     evaluations,
		ConsumedWaivers: consumedWaivers,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

func lockFileExclusive(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(lockPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink lock path %q", lockPath)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink target path %q", path)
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
