// Package review implements the protected assignment and spec handoff state
// machine (R04, R37-R42).
package review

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

const storeSchemaVersion = "oath.review-store/v1"

// AllowedHumanRoles defines the strict human role allowlist for protected
// assignment approvals and lifecycle transitions (P0-13).
var AllowedHumanRoles = map[string]bool{
	"maintainer": true,
	"publisher":  true,
	"owner":      true,
	"reviewer":   true,
	"security":   true,
}

func isAllowedHumanRole(role string) bool {
	return AllowedHumanRoles[strings.ToLower(strings.TrimSpace(role))]
}

// KeyString returns an unambiguous canonical string key for an AssignmentKey.
func KeyString(k oath.AssignmentKey) string {
	b, _ := json.Marshal([]string{k.Provider, k.ProjectID, k.TargetRef, k.ChangeID})
	return string(b)
}

type persistedEvent struct {
	EventID string                `json:"event_id"`
	Digest  string                `json:"digest"`
	Record  oath.AssignmentRecord `json:"record"`
}

type persistedStore struct {
	SchemaVersion string                           `json:"schema_version"`
	History       map[string][]oath.AssignmentRecord `json:"history"`
	Events        []persistedEvent                 `json:"events"`
}

type eventEntry struct {
	digest string
	record oath.AssignmentRecord
}

// Store is a thread-safe assignment store with optional durable JSON file
// persistence using atomic temp-file + fsync + rename performed off the read
// lock (R39, R41, R42).
type Store struct {
	path    string
	writeMu sync.Mutex // serializes mutations & off-lock disk writes

	mu      sync.RWMutex
	history map[string][]oath.AssignmentRecord
	events  map[string]eventEntry
}

// NewStore opens or initializes an assignment store. When path is empty, the
// store operates purely in memory.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:    path,
		history: make(map[string][]oath.AssignmentRecord),
		events:  make(map[string]eventEntry),
	}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read review store %q: %w", path, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return s, nil
	}
	var ps persistedStore
	if err := receipt.DecodeStrictJSON(data, &ps); err != nil {
		return nil, fmt.Errorf("decode review store %q: %w", path, err)
	}
	if ps.SchemaVersion != "" && ps.SchemaVersion != storeSchemaVersion {
		return nil, fmt.Errorf("unsupported review store schema version %q", ps.SchemaVersion)
	}
	for k, recs := range ps.History {
		cloned := make([]oath.AssignmentRecord, len(recs))
		for i, r := range recs {
			cloned[i] = cloneRecord(r)
		}
		s.history[k] = cloned
	}
	for _, ev := range ps.Events {
		s.events[ev.EventID] = eventEntry{
			digest: ev.Digest,
			record: cloneRecord(ev.Record),
		}
	}
	return s, nil
}

// RecordEvent durably persists a new assignment revision following R39 and R41:
//   - Supports both two-step (pending -> approved referencing predecessor) and
//     atomic (approved directly as initial revision) flows.
//   - Replaying the same event_id with identical content returns the recorded
//     outcome idempotently.
//   - Reusing an event_id with conflicting content is rejected.
//   - Conditional revision check prevents delayed older events from overwriting
//     newer revisions.
//   - Lifecycle transitions (withdrawn, superseded, returned_to_parent) require
//     authorization proof and never resurrect earlier approvals.
func (s *Store) RecordEvent(rec oath.AssignmentRecord) (*oath.AssignmentRecord, error) {
	if err := validateBaseRecord(rec); err != nil {
		return nil, err
	}
	rec = cloneRecord(rec)
	recDigest, err := canonicalRecordDigest(rec)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "canonicalize assignment record", false, err)
	}
	keyStr := KeyString(rec.Key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	// Acquire cross-process flock and reload-merge-persist when backed by a file (P1-11).
	var unlock func()
	if s.path != "" {
		var lockErr error
		unlock, lockErr = lockFileExclusive(s.path + ".lock")
		if lockErr != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire review store lock", true, lockErr)
		}
		defer unlock()
		if err := s.reloadLocked(); err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "reload review store", true, err)
		}
	}

	// Snapshot current state under RLock; release before any disk I/O.
	s.mu.RLock()
	if existing, ok := s.events[rec.EventID]; ok {
		s.mu.RUnlock()
		if existing.digest == recDigest {
			out := cloneRecord(existing.record)
			return &out, nil
		}
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("conflicting reuse of event_id %q", rec.EventID),
			false,
			nil,
		)
	}
	hist := s.history[keyStr]
	hasLatest := len(hist) > 0
	var latest oath.AssignmentRecord
	if hasLatest {
		latest = hist[len(hist)-1]
	}
	s.mu.RUnlock()

	// Conditional revision & predecessor verification.
	if hasLatest {
		if rec.Revision <= latest.Revision {
			return nil, oath.NewGateError(
				oath.StatusStale,
				oath.ReasonAssignmentAdvanced,
				fmt.Sprintf("revision %d cannot overwrite newer revision %d", rec.Revision, latest.Revision),
				false,
				nil,
			)
		}
		if rec.PredecessorRevision == nil {
			return nil, oath.NewGateError(
				oath.StatusStale,
				oath.ReasonAssignmentAdvanced,
				fmt.Sprintf("revision %d must reference predecessor revision %d", rec.Revision, latest.Revision),
				false,
				nil,
			)
		}
		if *rec.PredecessorRevision != latest.Revision {
			return nil, oath.NewGateError(
				oath.StatusStale,
				oath.ReasonAssignmentAdvanced,
				fmt.Sprintf("predecessor revision %d does not match current revision %d", *rec.PredecessorRevision, latest.Revision),
				false,
				nil,
			)
		}
	} else {
		if rec.PredecessorRevision != nil {
			return nil, oath.NewGateError(
				oath.StatusStale,
				oath.ReasonAssignmentAdvanced,
				fmt.Sprintf("initial revision %d must not reference unknown predecessor %d", rec.Revision, *rec.PredecessorRevision),
				false,
				nil,
			)
		}
	}

	if err := validateStateRequirements(rec); err != nil {
		return nil, err
	}

	// Build copy of state for atomic off-lock persistence.
	s.mu.RLock()
	nextHistory := make(map[string][]oath.AssignmentRecord, len(s.history)+1)
	for k, v := range s.history {
		cp := make([]oath.AssignmentRecord, len(v))
		copy(cp, v)
		nextHistory[k] = cp
	}
	nextHistory[keyStr] = append(nextHistory[keyStr], cloneRecord(rec))

	nextEvents := make(map[string]eventEntry, len(s.events)+1)
	for k, v := range s.events {
		nextEvents[k] = v
	}
	nextEvents[rec.EventID] = eventEntry{
		digest: recDigest,
		record: cloneRecord(rec),
	}
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistStore(s.path, nextHistory, nextEvents); err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist assignment store", true, err)
		}
	}

	s.mu.Lock()
	s.history = nextHistory
	s.events = nextEvents
	s.mu.Unlock()

	out := cloneRecord(rec)
	return &out, nil
}

// Latest returns the current highest-revision record for key, if registered.
func (s *Store) Latest(key oath.AssignmentKey) (*oath.AssignmentRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hist := s.history[KeyString(key)]
	if len(hist) == 0 {
		return nil, false
	}
	out := cloneRecord(hist[len(hist)-1])
	return &out, true
}

// History returns a cloned slice of all recorded revisions for key in order.
func (s *Store) History(key oath.AssignmentKey) []oath.AssignmentRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hist := s.history[KeyString(key)]
	if len(hist) == 0 {
		return nil
	}
	out := make([]oath.AssignmentRecord, len(hist))
	for i, r := range hist {
		out[i] = cloneRecord(r)
	}
	return out
}

// LookupByEventID returns the recorded assignment for eventID, if present.
func (s *Store) LookupByEventID(eventID string) (*oath.AssignmentRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ev, ok := s.events[eventID]
	if !ok {
		return nil, false
	}
	out := cloneRecord(ev.record)
	return &out, true
}

// Snapshot captures an authoritative snapshot of the latest revisions for the
// specified keys (or all registered keys when keys is empty).
func (s *Store) Snapshot(snapshotID string, keys []oath.AssignmentKey) oath.AssignmentSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := oath.AssignmentSnapshot{
		SnapshotID:          snapshotID,
		AuthoritativeLookup: true,
	}
	if len(keys) == 0 {
		allKeys := make([]string, 0, len(s.history))
		for k := range s.history {
			allKeys = append(allKeys, k)
		}
		sort.Strings(allKeys)
		for _, k := range allKeys {
			hist := s.history[k]
			if len(hist) > 0 {
				snap.Assignments = append(snap.Assignments, cloneRecord(hist[len(hist)-1]))
			}
		}
	} else {
		for _, key := range keys {
			hist := s.history[KeyString(key)]
			if len(hist) > 0 {
				snap.Assignments = append(snap.Assignments, cloneRecord(hist[len(hist)-1]))
			}
		}
	}
	snap.AuthoritativeAbsent = len(snap.Assignments) == 0
	return snap
}

func validateBaseRecord(rec oath.AssignmentRecord) error {
	if rec.Key.Provider == "" || rec.Key.ProjectID == "" || rec.Key.TargetRef == "" || rec.Key.ChangeID == "" {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "assignment key fields must be non-empty", false, nil)
	}
	if rec.EventID == "" {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "event_id must be non-empty", false, nil)
	}
	if rec.Actor == "" {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "actor must be non-empty", false, nil)
	}
	if rec.ParentSpecDigest == "" {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "parent_spec_digest must be non-empty", false, nil)
	}
	if rec.Revision == 0 {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "revision must be >= 1", false, nil)
	}
	switch rec.State {
	case oath.AssignmentPending,
		oath.AssignmentApproved,
		oath.AssignmentWithdrawn,
		oath.AssignmentSuperseded,
		oath.AssignmentReturnedToParent:
		return nil
	default:
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, fmt.Sprintf("unsupported assignment state %q", rec.State), false, nil)
	}
}

func validateStateRequirements(rec oath.AssignmentRecord) error {
	switch rec.State {
	case oath.AssignmentPending:
		if rec.ProposalDigest == "" {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "pending assignment requires proposal_digest", false, nil)
		}
		return nil
	case oath.AssignmentApproved:
		if !isAllowedHumanRole(rec.ActorRole) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, fmt.Sprintf("actor_role %q is not in authorized human role allowlist", rec.ActorRole), false, nil)
		}
		if rec.ProposalDigest == "" {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "approved assignment requires proposal_digest", false, nil)
		}
		if rec.CanonicalDeltaDigest == "" {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "approved assignment requires canonical_delta_digest", false, nil)
		}
		if rec.RenderedRevisionHash == "" {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "approved assignment requires rendered_revision_hash", false, nil)
		}
		if rec.EffectiveSpecDigest == "" {
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, "approved assignment requires effective_spec_digest", false, nil)
		}
		if rec.AuthorizationProof == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, "approved assignment requires authorization_proof", false, nil)
		}
		return nil
	case oath.AssignmentWithdrawn, oath.AssignmentSuperseded, oath.AssignmentReturnedToParent:
		if !isAllowedHumanRole(rec.ActorRole) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, fmt.Sprintf("actor_role %q is not in authorized human role allowlist", rec.ActorRole), false, nil)
		}
		if rec.AuthorizationProof == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, fmt.Sprintf("%s transition requires authorization_proof", rec.State), false, nil)
		}
		return nil
	default:
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAssignmentInvalid, fmt.Sprintf("invalid state %q", rec.State), false, nil)
	}
}

func canonicalRecordDigest(rec oath.AssignmentRecord) (string, error) {
	// Exclude transient delivery timestamp RecordedAt so retried deliveries with
	// updated timestamps remain cleanly idempotent (P1-15), and hash using RFC 8785 JCS.
	norm := cloneRecord(rec)
	norm.RecordedAt = time.Time{}
	if norm.ExpiresAt != nil {
		t := norm.ExpiresAt.UTC()
		norm.ExpiresAt = &t
	}
	return receipt.SHA256Canonical(norm)
}

func (s *Store) reloadLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	var ps persistedStore
	if err := receipt.DecodeStrictJSON(data, &ps); err != nil {
		return err
	}
	if ps.SchemaVersion != "" && ps.SchemaVersion != storeSchemaVersion {
		return fmt.Errorf("unsupported review store schema version %q", ps.SchemaVersion)
	}
	history := make(map[string][]oath.AssignmentRecord, len(ps.History))
	for k, recs := range ps.History {
		cloned := make([]oath.AssignmentRecord, len(recs))
		for i, r := range recs {
			cloned[i] = cloneRecord(r)
		}
		history[k] = cloned
	}
	events := make(map[string]eventEntry, len(ps.Events))
	for _, ev := range ps.Events {
		events[ev.EventID] = eventEntry{
			digest: ev.Digest,
			record: cloneRecord(ev.Record),
		}
	}
	s.mu.Lock()
	s.history = history
	s.events = events
	s.mu.Unlock()
	return nil
}

func lockFileExclusive(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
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

func cloneRecord(r oath.AssignmentRecord) oath.AssignmentRecord {
	cp := r
	if r.PredecessorRevision != nil {
		v := *r.PredecessorRevision
		cp.PredecessorRevision = &v
	}
	if r.SuccessorRevision != nil {
		v := *r.SuccessorRevision
		cp.SuccessorRevision = &v
	}
	if r.ExpiresAt != nil {
		t := *r.ExpiresAt
		cp.ExpiresAt = &t
	}
	return cp
}

func persistStore(path string, history map[string][]oath.AssignmentRecord, events map[string]eventEntry) error {
	evIDs := make([]string, 0, len(events))
	for id := range events {
		evIDs = append(evIDs, id)
	}
	sort.Strings(evIDs)
	persistedEvents := make([]persistedEvent, 0, len(evIDs))
	for _, id := range evIDs {
		ev := events[id]
		persistedEvents = append(persistedEvents, persistedEvent{
			EventID: id,
			Digest:  ev.digest,
			Record:  ev.record,
		})
	}
	ps := persistedStore{
		SchemaVersion: storeSchemaVersion,
		History:       history,
		Events:        persistedEvents,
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
	tmp, err := os.CreateTemp(dir, ".oath-review-*.tmp")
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
