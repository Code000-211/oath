package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/Code000-211/oath/pkg/oath"
)

// AttemptState represents the lifecycle state of a single execution attempt.
type AttemptState string

const (
	AttemptPlanned        AttemptState = "planned"
	AttemptRunning        AttemptState = "running"
	AttemptSucceeded      AttemptState = "succeeded"
	AttemptDomainFailed   AttemptState = "domain_failed"
	AttemptInfraFailed    AttemptState = "infra_failed"
	AttemptInconclusive   AttemptState = "inconclusive"
	AttemptSuperseded     AttemptState = "superseded"
	AttemptFrozenConflict AttemptState = "frozen_conflict"
)

// GroupKey uniquely identifies a scheduled execution group.
type GroupKey struct {
	ProjectID            string
	EffectiveInputDigest string
	Profile              string
	Purpose              string
	Group                string
}

// ExecutionAttempt tracks one whole-group execution attempt and its delivered events.
type ExecutionAttempt struct {
	RunID         string
	AttemptNumber int
	Owner         string
	State         AttemptState
	Result        *oath.RunResult
	Events        map[string]string                // eventID -> SHA-256(payload)
	CaseEvents    map[string]string                // caseID -> first terminal eventID
	CaseVerdicts  map[string]oath.CaseOutcomeStatus // caseID -> terminal status
}

// GroupRecord holds the authoritative execution history for one GroupKey.
type GroupRecord struct {
	Key                  GroupKey
	ActiveRunID          string
	Attempts             []*ExecutionAttempt
	InfraRetriesUsed     int
	Frozen               bool
	FreezeReason         string
	PersistentDomainFail bool
	AuthoritativeVerdict oath.DomainVerdict
	AuthoritativeCases   map[string]oath.CaseOutcomeStatus
	SupersededRunIDs     map[string]bool
}

// GroupScheduler implements the single-execution-group scheduler, idempotent event ledger,
// bounded transient infrastructure retry state machine, persistent domain-failure tracking,
// and authoritative contradiction freeze (R34, R43, R44, Freeze-Review §2A).
type GroupScheduler struct {
	mu                 sync.Mutex
	maxInfraRetries    int
	globalWorkerBudget int
	totalWorkersUsed   int
	groups             map[GroupKey]*GroupRecord
	// Tracks genuine domain failures by (ProjectID, EffectiveInputDigest) so they persist
	// even across new run IDs, timestamps, seeds, resharding, or commit SHAs with identical inputs.
	persistentFailures map[string]string // project+"\x00"+effectiveInputDigest -> originating runID
}

// ExecutionLedger is an alias for GroupScheduler.
type ExecutionLedger = GroupScheduler

// NewGroupScheduler constructs a scheduler enforcing shared retry and worker budgets.
func NewGroupScheduler(maxInfraRetries, globalWorkerBudget int) *GroupScheduler {
	if maxInfraRetries < 0 {
		maxInfraRetries = 0
	}
	if globalWorkerBudget < 0 {
		globalWorkerBudget = 0
	}
	return &GroupScheduler{
		maxInfraRetries:    maxInfraRetries,
		globalWorkerBudget: globalWorkerBudget,
		groups:             make(map[GroupKey]*GroupRecord),
		persistentFailures: make(map[string]string),
	}
}

// NewExecutionLedger constructs an ExecutionLedger sharing GroupScheduler semantics.
func NewExecutionLedger(maxInfraRetries, globalWorkerBudget int) *ExecutionLedger {
	return NewGroupScheduler(maxInfraRetries, globalWorkerBudget)
}

func persistKey(projectID, effectiveInputDigest string) string {
	return projectID + "\x00" + effectiveInputDigest
}

// Plan registers (key, runID, owner) BEFORE execution begins.
// Duplicate dispatch requests for already-planned or running work observe the registered runID
// instead of launching duplicate executions.
// Genuine domain failures persist across identical effective inputs.
func (s *GroupScheduler) Plan(key GroupKey, runID, owner string) (string, bool, error) {
	if key.ProjectID == "" || key.EffectiveInputDigest == "" || runID == "" {
		return "", false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "projectID, effectiveInputDigest, and runID are required", false, nil)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, exists := s.groups[key]
	if exists && rec.Frozen {
		return rec.ActiveRunID, true, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("execution group is frozen due to %s", rec.FreezeReason),
			false,
			nil,
		)
	}

	// Genuine domain failure persists across identical effective inputs regardless of runID/seed/shard.
	pk := persistKey(key.ProjectID, key.EffectiveInputDigest)
	if origRunID, failed := s.persistentFailures[pk]; failed {
		return origRunID, true, oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonRequiredCaseFailed,
			fmt.Sprintf("genuine domain failure persists for identical effective input digest (originating run %q)", origRunID),
			false,
			nil,
		)
	}

	if exists && rec.ActiveRunID != "" {
		active := findAttempt(rec, rec.ActiveRunID)
		if active != nil && (active.State == AttemptPlanned || active.State == AttemptRunning || active.State == AttemptSucceeded) {
			return rec.ActiveRunID, true, nil
		}
		if active != nil && active.State == AttemptDomainFailed {
			return rec.ActiveRunID, true, oath.NewGateError(
				oath.StatusFailed,
				oath.ReasonRequiredCaseFailed,
				"genuine domain failure persists for execution group",
				false,
				nil,
			)
		}
		if active != nil && active.State == AttemptInfraFailed {
			// Must retry through RetryInfraFault so retry budget and superseding are enforced.
			return rec.ActiveRunID, true, oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonInfraFault,
				"previous attempt failed due to infrastructure fault; use RetryInfraFault",
				true,
				nil,
			)
		}
		if active != nil && active.State == AttemptInconclusive {
			return rec.ActiveRunID, true, oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonIncompleteExecution,
				"previous attempt ended inconclusive; automatic retry forbidden",
				false,
				nil,
			)
		}
	}

	if s.globalWorkerBudget > 0 && s.totalWorkersUsed >= s.globalWorkerBudget {
		return "", false, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonInfraFault,
			fmt.Sprintf("global worker budget exhausted (%d/%d)", s.totalWorkersUsed, s.globalWorkerBudget),
			false,
			nil,
		)
	}

	if !exists {
		rec = &GroupRecord{
			Key:                key,
			AuthoritativeCases: make(map[string]oath.CaseOutcomeStatus),
			SupersededRunIDs:   make(map[string]bool),
		}
		s.groups[key] = rec
	}

	attempt := &ExecutionAttempt{
		RunID:         runID,
		AttemptNumber: len(rec.Attempts) + 1,
		Owner:         owner,
		State:         AttemptPlanned,
		Events:        make(map[string]string),
		CaseEvents:    make(map[string]string),
		CaseVerdicts:  make(map[string]oath.CaseOutcomeStatus),
	}
	rec.Attempts = append(rec.Attempts, attempt)
	rec.ActiveRunID = runID
	s.totalWorkersUsed++
	return runID, false, nil
}

// RecordEvent records one terminal event for an active registered execution.
// Byte-identical redelivery of the same eventID is idempotent (returns duplicate=false, err=nil).
// Conflicting reuse of the same eventID freezes the group with ReasonAuthoritativeConflict.
// Distinct terminal events for the same caseID return duplicate=true and ReasonDuplicateTerminalEvent.
// Late/superseded/unassigned workers are strictly rejected with zero authority.
func (s *GroupScheduler) RecordEvent(key GroupKey, runID, eventID, caseID string, status oath.CaseOutcomeStatus, rawPayload []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.groups[key]
	if !ok {
		return false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "execution group not registered", false, nil)
	}
	if rec.Frozen {
		return false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonAuthoritativeConflict, "execution group is frozen due to authoritative conflict", false, nil)
	}
	if rec.SupersededRunIDs[runID] {
		return false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("superseded worker %q has zero authority over successor", runID), false, nil)
	}
	if runID != rec.ActiveRunID {
		return false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("unassigned worker %q is not active run %q", runID, rec.ActiveRunID), false, nil)
	}
	attempt := findAttempt(rec, runID)
	if attempt == nil {
		return false, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "attempt not found", false, nil)
	}
	if attempt.State == AttemptPlanned {
		attempt.State = AttemptRunning
	}

	h := sha256.Sum256(rawPayload)
	digest := hex.EncodeToString(h[:])

	if prevDigest, seen := attempt.Events[eventID]; seen {
		if prevDigest == digest {
			// Byte-identical redelivery is idempotent.
			return false, nil
		}
		// Conflicting reuse of the same eventID freezes the group.
		rec.Frozen = true
		rec.FreezeReason = oath.ReasonAuthoritativeConflict
		attempt.State = AttemptFrozenConflict
		return false, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("conflicting payload reused eventID %q", eventID),
			false,
			nil,
		)
	}

	if caseID != "" {
		if prevEventID, seen := attempt.CaseEvents[caseID]; seen && prevEventID != eventID {
			attempt.Events[eventID] = digest
			attempt.CaseVerdicts[caseID] = oath.CaseDuplicate
			return true, oath.NewGateError(
				oath.StatusFailed,
				oath.ReasonDuplicateTerminalEvent,
				fmt.Sprintf("distinct terminal events (%q vs %q) for case %q", prevEventID, eventID, caseID),
				false,
				nil,
			)
		}
		attempt.CaseEvents[caseID] = eventID
		attempt.CaseVerdicts[caseID] = status
	}
	attempt.Events[eventID] = digest
	return false, nil
}

// CompleteAttempt finalizes an active execution attempt.
// Genuine domain failures become binding for (ProjectID, EffectiveInputDigest).
// Only proven transient infrastructure faults transition to AttemptInfraFailed.
// Timeouts and unknown causes become AttemptInconclusive (never relabeled as infra faults).
// Late/superseded workers gain zero authority over successor runs.
func (s *GroupScheduler) CompleteAttempt(key GroupKey, runID string, result *oath.RunResult) error {
	if result == nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "nil run result", false, nil)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.groups[key]
	if !ok {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "execution group not registered", false, nil)
	}
	if rec.SupersededRunIDs[runID] {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("late superseded worker %q cannot alter successor %q", runID, rec.ActiveRunID), false, nil)
	}
	if runID != rec.ActiveRunID {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("run %q is not the active run %q", runID, rec.ActiveRunID), false, nil)
	}
	if rec.Frozen {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAuthoritativeConflict, "execution group is frozen", false, nil)
	}

	attempt := findAttempt(rec, runID)
	if attempt == nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "attempt not found", false, nil)
	}
	attempt.Result = result

	// Check for authoritative contradiction in either arrival order if an authoritative verdict already exists.
	if result.DomainVerdict == oath.VerdictPass || result.DomainVerdict == oath.VerdictFail {
		if err := s.applyAuthoritativeLocked(rec, attempt, result.DomainVerdict, extractCaseVerdicts(result.ObservedCases)); err != nil {
			return err
		}
	}

	switch {
	case result.DomainVerdict == oath.VerdictFail:
		// Genuine domain failure: never retry as infra fault; persist across identical effective inputs.
		attempt.State = AttemptDomainFailed
		rec.PersistentDomainFail = true
		s.persistentFailures[persistKey(key.ProjectID, key.EffectiveInputDigest)] = runID
	case result.TimedOut:
		// Timeouts are NEVER relabeled as infrastructure faults.
		attempt.State = AttemptInconclusive
	case result.InfraFault && result.DomainVerdict != oath.VerdictPass && result.DomainVerdict != oath.VerdictFail:
		attempt.State = AttemptInfraFailed
	case result.DomainVerdict == oath.VerdictPass && result.ExecutionError.IsExplicitNull() && !result.StreamTruncated && !result.InfraFault:
		attempt.State = AttemptSucceeded
	default:
		attempt.State = AttemptInconclusive
	}
	return nil
}

// RecordAuthoritativeOutcome records an authoritative verdict for key and checks for
// contradictions in either arrival order. Any contradiction freezes the affected group
// with ReasonAuthoritativeConflict.
func (s *GroupScheduler) RecordAuthoritativeOutcome(key GroupKey, runID string, verdict oath.DomainVerdict, cases map[string]oath.CaseOutcomeStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.groups[key]
	if !ok {
		rec = &GroupRecord{
			Key:                key,
			ActiveRunID:        runID,
			AuthoritativeCases: make(map[string]oath.CaseOutcomeStatus),
			SupersededRunIDs:   make(map[string]bool),
		}
		s.groups[key] = rec
	}
	if rec.SupersededRunIDs[runID] {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("superseded worker %q has zero authority", runID), false, nil)
	}
	attempt := findAttempt(rec, runID)
	return s.applyAuthoritativeLocked(rec, attempt, verdict, cases)
}

func (s *GroupScheduler) applyAuthoritativeLocked(rec *GroupRecord, attempt *ExecutionAttempt, verdict oath.DomainVerdict, cases map[string]oath.CaseOutcomeStatus) error {
	if rec.Frozen {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAuthoritativeConflict, "execution group already frozen", false, nil)
	}
	if rec.AuthoritativeVerdict != "" && rec.AuthoritativeVerdict != verdict {
		rec.Frozen = true
		rec.FreezeReason = oath.ReasonAuthoritativeConflict
		if attempt != nil {
			attempt.State = AttemptFrozenConflict
		}
		return oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("authoritative contradiction: recorded %q vs incoming %q", rec.AuthoritativeVerdict, verdict),
			false,
			nil,
		)
	}
	for cid, st := range cases {
		if prev, exists := rec.AuthoritativeCases[cid]; exists && prev != st {
			rec.Frozen = true
			rec.FreezeReason = oath.ReasonAuthoritativeConflict
			if attempt != nil {
				attempt.State = AttemptFrozenConflict
			}
			return oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("authoritative contradiction for case %q: recorded %q vs incoming %q", cid, prev, st),
				false,
				nil,
			)
		}
	}
	if rec.AuthoritativeVerdict == "" && verdict != "" {
		rec.AuthoritativeVerdict = verdict
	}
	for cid, st := range cases {
		rec.AuthoritativeCases[cid] = st
	}
	if verdict == oath.VerdictFail {
		rec.PersistentDomainFail = true
		runID := rec.ActiveRunID
		if attempt != nil {
			runID = attempt.RunID
		}
		s.persistentFailures[persistKey(rec.Key.ProjectID, rec.Key.EffectiveInputDigest)] = runID
	}
	return nil
}

// RetryInfraFault closes a proven transient infrastructure failure, supersedes failedRunID,
// and schedules a fresh WHOLE-GROUP attempt under the shared retry and worker budgets.
// Never stitches partial results across attempts and never retries domain failures or timeouts.
func (s *GroupScheduler) RetryInfraFault(key GroupKey, failedRunID, newRunID, owner string) error {
	if newRunID == "" || newRunID == failedRunID {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "new unique runID is required for retry", false, nil)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.groups[key]
	if !ok {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "execution group not registered", false, nil)
	}
	if rec.Frozen {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonAuthoritativeConflict, "cannot retry frozen execution group", false, nil)
	}
	if rec.PersistentDomainFail {
		return oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, "cannot retry genuine domain failure as infrastructure fault", false, nil)
	}
	if pk := persistKey(key.ProjectID, key.EffectiveInputDigest); s.persistentFailures[pk] != "" {
		return oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, "cannot retry persistent domain failure", false, nil)
	}
	if rec.ActiveRunID != failedRunID {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("run %q is not active run %q", failedRunID, rec.ActiveRunID), false, nil)
	}
	failed := findAttempt(rec, failedRunID)
	if failed == nil || failed.State != AttemptInfraFailed {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "only proven transient infrastructure faults may be retried", false, nil)
	}
	if rec.InfraRetriesUsed >= s.maxInfraRetries {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("infra retry budget exhausted (%d/%d)", rec.InfraRetriesUsed, s.maxInfraRetries), false, nil)
	}
	if s.globalWorkerBudget > 0 && s.totalWorkersUsed >= s.globalWorkerBudget {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("global worker budget exhausted (%d/%d)", s.totalWorkersUsed, s.globalWorkerBudget), false, nil)
	}

	// Supersede the failed attempt so late callbacks gain zero authority.
	failed.State = AttemptSuperseded
	rec.SupersededRunIDs[failedRunID] = true

	// Register a fresh whole-group attempt with empty event/case maps (never stitching).
	next := &ExecutionAttempt{
		RunID:         newRunID,
		AttemptNumber: len(rec.Attempts) + 1,
		Owner:         owner,
		State:         AttemptPlanned,
		Events:        make(map[string]string),
		CaseEvents:    make(map[string]string),
		CaseVerdicts:  make(map[string]oath.CaseOutcomeStatus),
	}
	rec.Attempts = append(rec.Attempts, next)
	rec.ActiveRunID = newRunID
	rec.InfraRetriesUsed++
	s.totalWorkersUsed++
	return nil
}

// IsFrozen reports whether key is frozen due to an authoritative contradiction.
func (s *GroupScheduler) IsFrozen(key GroupKey) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.groups[key]
	if !ok {
		return false, ""
	}
	return rec.Frozen, rec.FreezeReason
}

// HasPersistentFailure reports whether a genuine domain failure has been recorded for
// (projectID, effectiveInputDigest).
func (s *GroupScheduler) HasPersistentFailure(projectID, effectiveInputDigest string) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	orig, ok := s.persistentFailures[persistKey(projectID, effectiveInputDigest)]
	return ok, orig
}

// WorkersUsed returns the total worker invocations consumed against GlobalWorkerBudget.
func (s *GroupScheduler) WorkersUsed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalWorkersUsed
}

// Snapshot returns a copy of the GroupRecord for inspection.
func (s *GroupScheduler) Snapshot(key GroupKey) (*GroupRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.groups[key]
	if !ok {
		return nil, false
	}
	cp := &GroupRecord{
		Key:                  rec.Key,
		ActiveRunID:          rec.ActiveRunID,
		InfraRetriesUsed:     rec.InfraRetriesUsed,
		Frozen:               rec.Frozen,
		FreezeReason:         rec.FreezeReason,
		PersistentDomainFail: rec.PersistentDomainFail,
		AuthoritativeVerdict: rec.AuthoritativeVerdict,
		AuthoritativeCases:   make(map[string]oath.CaseOutcomeStatus, len(rec.AuthoritativeCases)),
		SupersededRunIDs:     make(map[string]bool, len(rec.SupersededRunIDs)),
		Attempts:             make([]*ExecutionAttempt, 0, len(rec.Attempts)),
	}
	for k, v := range rec.AuthoritativeCases {
		cp.AuthoritativeCases[k] = v
	}
	for k, v := range rec.SupersededRunIDs {
		cp.SupersededRunIDs[k] = v
	}
	for _, a := range rec.Attempts {
		ac := &ExecutionAttempt{
			RunID:         a.RunID,
			AttemptNumber: a.AttemptNumber,
			Owner:         a.Owner,
			State:         a.State,
			Result:        a.Result,
			Events:        make(map[string]string, len(a.Events)),
			CaseEvents:    make(map[string]string, len(a.CaseEvents)),
			CaseVerdicts:  make(map[string]oath.CaseOutcomeStatus, len(a.CaseVerdicts)),
		}
		for k, v := range a.Events {
			ac.Events[k] = v
		}
		for k, v := range a.CaseEvents {
			ac.CaseEvents[k] = v
		}
		for k, v := range a.CaseVerdicts {
			ac.CaseVerdicts[k] = v
		}
		cp.Attempts = append(cp.Attempts, ac)
	}
	return cp, true
}

func findAttempt(rec *GroupRecord, runID string) *ExecutionAttempt {
	for _, a := range rec.Attempts {
		if a.RunID == runID {
			return a
		}
	}
	return nil
}

func extractCaseVerdicts(observed []oath.ObservedCase) map[string]oath.CaseOutcomeStatus {
	if len(observed) == 0 {
		return nil
	}
	out := make(map[string]oath.CaseOutcomeStatus, len(observed))
	for _, o := range observed {
		out[o.ID] = o.Status
	}
	return out
}
