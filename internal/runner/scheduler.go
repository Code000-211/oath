package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const maxSchedulerStateFileBytes = 64 << 20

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
	persistPath        string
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

// NewGroupScheduler constructs an in-memory scheduler enforcing shared retry and worker budgets.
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

// NewPersistentGroupScheduler constructs a GroupScheduler backed by durable atomic JSON
// persistence at path with OS-level cross-process file locking (syscall.Flock) and strict
// JSON decoding (receipt.DecodeStrictJSON) so persistentFailures and execution attempts
// survive across CI processes (P1-09).
func NewPersistentGroupScheduler(path string, maxInfraRetries, globalWorkerBudget int) (*GroupScheduler, error) {
	if path == "" {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "persistent scheduler path is required", false, nil)
	}
	absPath, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("resolve scheduler path: %w", err)
	}
	if err := checkNoSymlinkSchedulerAncestors(absPath); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("create scheduler state directory: %w", err)
	}
	s := NewGroupScheduler(maxInfraRetries, globalWorkerBudget)
	s.persistPath = absPath

	if err := s.withFileLock(true, func() error {
		return s.loadLocked()
	}); err != nil {
		return nil, err
	}
	return s, nil
}

// NewExecutionLedger constructs an ExecutionLedger sharing GroupScheduler semantics.
func NewExecutionLedger(maxInfraRetries, globalWorkerBudget int) *ExecutionLedger {
	return NewGroupScheduler(maxInfraRetries, globalWorkerBudget)
}

func persistKey(projectID, effectiveInputDigest string) string {
	return projectID + "\x00" + effectiveInputDigest
}

func isTerminalAttemptState(st AttemptState) bool {
	switch st {
	case AttemptSucceeded, AttemptDomainFailed, AttemptInfraFailed, AttemptInconclusive, AttemptSuperseded, AttemptFrozenConflict:
		return true
	default:
		return false
	}
}

type persistedSchedulerState struct {
	SchemaVersion      int                         `json:"schema_version"`
	TotalWorkersUsed   int                         `json:"total_workers_used"`
	Groups             []persistedGroupRecord      `json:"groups"`
	PersistentFailures []persistedDomainFailureRec `json:"persistent_failures"`
}

type persistedDomainFailureRec struct {
	ProjectID            string `json:"project_id"`
	EffectiveInputDigest string `json:"effective_input_digest"`
	RunID                string `json:"run_id"`
}

type persistedGroupRecord struct {
	Key                  GroupKey                          `json:"key"`
	ActiveRunID          string                            `json:"active_run_id"`
	Attempts             []persistedExecutionAttempt       `json:"attempts"`
	InfraRetriesUsed     int                               `json:"infra_retries_used"`
	Frozen               bool                              `json:"frozen"`
	FreezeReason         string                            `json:"freeze_reason"`
	PersistentDomainFail bool                              `json:"persistent_domain_fail"`
	AuthoritativeVerdict oath.DomainVerdict                `json:"authoritative_verdict"`
	AuthoritativeCases   map[string]oath.CaseOutcomeStatus `json:"authoritative_cases"`
	SupersededRunIDs     map[string]bool                   `json:"superseded_run_ids"`
}

type persistedExecutionAttempt struct {
	RunID         string                            `json:"run_id"`
	AttemptNumber int                               `json:"attempt_number"`
	Owner         string                            `json:"owner"`
	State         AttemptState                      `json:"state"`
	Result        *persistedRunResult               `json:"result,omitempty"`
	Events        map[string]string                 `json:"events"`
	CaseEvents    map[string]string                 `json:"case_events"`
	CaseVerdicts  map[string]oath.CaseOutcomeStatus `json:"case_verdicts"`
}

type persistedRunResult struct {
	RunID                 string               `json:"run_id"`
	ExitCode              int                  `json:"exit_code"`
	TimedOut              bool                 `json:"timed_out"`
	StreamTruncated       bool                 `json:"stream_truncated"`
	StreamClosedCleanly   bool                 `json:"stream_closed_cleanly"`
	InfraFault            bool                 `json:"infra_fault"`
	InfraFaultReason      string               `json:"infra_fault_reason"`
	EnvironmentDigest     string               `json:"environment_digest"`
	InvocationDigest      string               `json:"invocation_digest"`
	CommandDigest         string               `json:"command_digest"`
	RawStdout             []byte               `json:"raw_stdout,omitempty"`
	RawStderr             []byte               `json:"raw_stderr,omitempty"`
	ObservedCases         []oath.ObservedCase  `json:"observed_cases,omitempty"`
	CaseClaimLinks        []oath.CaseClaimLink `json:"case_claim_links,omitempty"`
	UnmappedClaims        []string             `json:"unmapped_claims,omitempty"`
	ExecutionErrorPresent bool                 `json:"execution_error_present"`
	ExecutionErrorValue   *string              `json:"execution_error_value,omitempty"`
	DomainVerdict         oath.DomainVerdict   `json:"domain_verdict"`
}

func sanitizePersistedCases(in []oath.ObservedCase) []oath.ObservedCase {
	if len(in) == 0 {
		return nil
	}
	out := make([]oath.ObservedCase, len(in))
	for i, oc := range in {
		oc.Diagnostic = "" // R52: raw diagnostics belong strictly in private --audit-dir, never scheduler.json.
		out[i] = oc
	}
	return out
}

func safeOptionalReason(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return oath.SafeReasonCode(s)
}

func toPersistedResult(r *oath.RunResult) *persistedRunResult {
	if r == nil {
		return nil
	}
	var errVal *string
	if r.ExecutionError.Value != nil {
		v := oath.SafeReasonCode(*r.ExecutionError.Value)
		errVal = &v
	}
	// R52 (P2-P1-3): NEVER persist RawStdout, RawStderr, raw InfraFaultReason, or
	// ObservedCases[*].Diagnostic into scheduler.json; raw logs belong strictly in --audit-dir.
	return &persistedRunResult{
		RunID:                 r.RunID,
		ExitCode:              r.ExitCode,
		TimedOut:              r.TimedOut,
		StreamTruncated:       r.StreamTruncated,
		StreamClosedCleanly:   r.StreamClosedCleanly,
		InfraFault:            r.InfraFault,
		InfraFaultReason:      safeOptionalReason(r.InfraFaultReason),
		EnvironmentDigest:     r.EnvironmentDigest,
		InvocationDigest:      r.InvocationDigest,
		CommandDigest:         r.CommandDigest,
		RawStdout:             nil,
		RawStderr:             nil,
		ObservedCases:         sanitizePersistedCases(r.ObservedCases),
		CaseClaimLinks:        append([]oath.CaseClaimLink(nil), r.CaseClaimLinks...),
		UnmappedClaims:        append([]string(nil), r.UnmappedClaims...),
		ExecutionErrorPresent: r.ExecutionError.Present,
		ExecutionErrorValue:   errVal,
		DomainVerdict:         r.DomainVerdict,
	}
}

func fromPersistedResult(p *persistedRunResult) *oath.RunResult {
	if p == nil {
		return nil
	}
	var errVal *string
	if p.ExecutionErrorValue != nil {
		v := oath.SafeReasonCode(*p.ExecutionErrorValue)
		errVal = &v
	}
	// R52 (P2-P1-3): Scrub raw logs/diagnostics on load as well so even legacy
	// scheduler.json files cannot expose raw logs through LoadSchedulerSnapshot.
	return &oath.RunResult{
		RunID:               p.RunID,
		ExitCode:            p.ExitCode,
		TimedOut:            p.TimedOut,
		StreamTruncated:     p.StreamTruncated,
		StreamClosedCleanly: p.StreamClosedCleanly,
		InfraFault:          p.InfraFault,
		InfraFaultReason:    safeOptionalReason(p.InfraFaultReason),
		EnvironmentDigest:   p.EnvironmentDigest,
		InvocationDigest:    p.InvocationDigest,
		CommandDigest:       p.CommandDigest,
		RawStdout:           nil,
		RawStderr:           nil,
		ObservedCases:       sanitizePersistedCases(p.ObservedCases),
		CaseClaimLinks:      append([]oath.CaseClaimLink(nil), p.CaseClaimLinks...),
		UnmappedClaims:      append([]string(nil), p.UnmappedClaims...),
		ExecutionError: oath.NullableError{
			Present: p.ExecutionErrorPresent,
			Value:   errVal,
		},
		DomainVerdict: p.DomainVerdict,
	}
}

// checkNoSymlinkSchedulerAncestors walks every path component from root down to
// the deepest existing component of path via os.Lstat, failing closed on any
// symlink (P2-P0-1).
func checkNoSymlinkSchedulerAncestors(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("resolve scheduler path %q: %v", path, err), false, err)
	}
	cleaned := filepath.Clean(absPath)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	sep := string(filepath.Separator)
	var cur string
	if strings.HasPrefix(rest, sep) {
		cur = vol + sep
		rest = strings.TrimPrefix(rest, sep)
	} else {
		cur = vol
	}
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, sep)
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" || cur == sep {
			cur = cur + part
		} else {
			cur = filepath.Join(cur, part)
		}
		info, lErr := os.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				return nil
			}
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat scheduler path component %q: %v", cur, lErr), false, lErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink component %q in scheduler path", cur), false, nil)
		}
		isLast := i == len(parts)-1
		if !isLast && !info.IsDir() {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("ancestor %q of scheduler state is not a directory", cur), false, nil)
		}
	}
	return nil
}

func (s *GroupScheduler) withFileLock(exclusive bool, fn func() error) error {
	if s.persistPath == "" {
		return fn()
	}
	lockPath := s.persistPath + ".lock"
	if err := checkNoSymlinkSchedulerAncestors(lockPath); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.persistPath), 0o700); err != nil {
		return fmt.Errorf("ensure scheduler directory: %w", err)
	}
	if fi, err := os.Lstat(lockPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink scheduler lock path %q", lockPath), false, nil)
	}
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink scheduler lock path %q", lockPath), false, err)
		}
		return fmt.Errorf("open scheduler lock file: %w", err)
	}
	defer lf.Close()

	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(lf.Fd()), mode); err != nil {
		return fmt.Errorf("acquire scheduler flock: %w", err)
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	}()
	return fn()
}

func readSchedulerFileNoFollow(path string) ([]byte, error) {
	if err := checkNoSymlinkSchedulerAncestors(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink scheduler state path %q", path), false, nil)
	}
	if !info.Mode().IsRegular() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("scheduler state path %q must be a regular file", path), false, nil)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink scheduler state path %q", path), false, err)
		}
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSchedulerStateFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSchedulerStateFileBytes {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("scheduler state %q exceeds %d-byte limit", path, maxSchedulerStateFileBytes), false, nil)
	}
	return data, nil
}

// PersistentFailureRecord is a typed R44 persistent domain failure entry.
type PersistentFailureRecord struct {
	ProjectID            string
	EffectiveInputDigest string
	OriginatingRunID     string
}

// LoadSchedulerSnapshot reads persisted GroupRecords and R44 persistent domain
// failures from path strictly read-only (zero writes, zero lock-file creation,
// O_NOFOLLOW symlink rejection). Safe alongside concurrent atomic-rename writers.
func LoadSchedulerSnapshot(path string) ([]*GroupRecord, []PersistentFailureRecord, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "scheduler state path must be non-empty", false, nil)
	}
	raw, err := readSchedulerFileNoFollow(path)
	if err != nil {
		return nil, nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil, nil
	}
	var st persistedSchedulerState
	if err := receipt.DecodeStrictJSON(raw, &st); err != nil {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "corrupt or invalid persisted scheduler state", false, err)
	}
	groups, pfs := decodePersistedSchedulerState(st)
	records := make([]*GroupRecord, 0, len(groups))
	for _, rec := range groups {
		records = append(records, rec)
	}
	sortGroupRecords(records)
	pfOut := make([]PersistentFailureRecord, 0, len(pfs))
	for pk, runID := range pfs {
		proj, dig, ok := splitPersistKey(pk)
		if !ok {
			continue
		}
		pfOut = append(pfOut, PersistentFailureRecord{
			ProjectID:            proj,
			EffectiveInputDigest: dig,
			OriginatingRunID:     runID,
		})
	}
	sort.Slice(pfOut, func(i, j int) bool {
		if pfOut[i].ProjectID != pfOut[j].ProjectID {
			return pfOut[i].ProjectID < pfOut[j].ProjectID
		}
		if pfOut[i].EffectiveInputDigest != pfOut[j].EffectiveInputDigest {
			return pfOut[i].EffectiveInputDigest < pfOut[j].EffectiveInputDigest
		}
		return pfOut[i].OriginatingRunID < pfOut[j].OriginatingRunID
	})
	return records, pfOut, nil
}

func decodePersistedSchedulerState(st persistedSchedulerState) (map[GroupKey]*GroupRecord, map[string]string) {
	groups := make(map[GroupKey]*GroupRecord, len(st.Groups))
	for _, pg := range st.Groups {
		authCases := make(map[string]oath.CaseOutcomeStatus, len(pg.AuthoritativeCases))
		for k, v := range pg.AuthoritativeCases {
			authCases[k] = v
		}
		superseded := make(map[string]bool, len(pg.SupersededRunIDs))
		for k, v := range pg.SupersededRunIDs {
			superseded[k] = v
		}
		attempts := make([]*ExecutionAttempt, 0, len(pg.Attempts))
		for _, pa := range pg.Attempts {
			events := make(map[string]string, len(pa.Events))
			for k, v := range pa.Events {
				events[k] = v
			}
			caseEvents := make(map[string]string, len(pa.CaseEvents))
			for k, v := range pa.CaseEvents {
				caseEvents[k] = v
			}
			caseVerdicts := make(map[string]oath.CaseOutcomeStatus, len(pa.CaseVerdicts))
			for k, v := range pa.CaseVerdicts {
				caseVerdicts[k] = v
			}
			attempts = append(attempts, &ExecutionAttempt{
				RunID:         pa.RunID,
				AttemptNumber: pa.AttemptNumber,
				Owner:         pa.Owner,
				State:         pa.State,
				Result:        fromPersistedResult(pa.Result),
				Events:        events,
				CaseEvents:    caseEvents,
				CaseVerdicts:  caseVerdicts,
			})
		}
		groups[pg.Key] = &GroupRecord{
			Key:                  pg.Key,
			ActiveRunID:          pg.ActiveRunID,
			Attempts:             attempts,
			InfraRetriesUsed:     pg.InfraRetriesUsed,
			Frozen:               pg.Frozen,
			FreezeReason:         pg.FreezeReason,
			PersistentDomainFail: pg.PersistentDomainFail,
			AuthoritativeVerdict: pg.AuthoritativeVerdict,
			AuthoritativeCases:   authCases,
			SupersededRunIDs:     superseded,
		}
	}
	pfs := make(map[string]string, len(st.PersistentFailures))
	for _, pf := range st.PersistentFailures {
		pfs[persistKey(pf.ProjectID, pf.EffectiveInputDigest)] = pf.RunID
	}
	return groups, pfs
}

func sortGroupRecords(out []*GroupRecord) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key.ProjectID != out[j].Key.ProjectID {
			return out[i].Key.ProjectID < out[j].Key.ProjectID
		}
		if out[i].Key.Group != out[j].Key.Group {
			return out[i].Key.Group < out[j].Key.Group
		}
		if out[i].Key.Profile != out[j].Key.Profile {
			return out[i].Key.Profile < out[j].Key.Profile
		}
		if out[i].Key.Purpose != out[j].Key.Purpose {
			return out[i].Key.Purpose < out[j].Key.Purpose
		}
		return out[i].Key.EffectiveInputDigest < out[j].Key.EffectiveInputDigest
	})
}

func (s *GroupScheduler) loadLocked() error {
	if s.persistPath == "" {
		return nil
	}
	raw, err := readSchedulerFileNoFollow(s.persistPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var st persistedSchedulerState
	if err := receipt.DecodeStrictJSON(raw, &st); err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "corrupt or invalid persisted scheduler state", false, err)
	}
	groups, pfs := decodePersistedSchedulerState(st)
	s.totalWorkersUsed = st.TotalWorkersUsed
	s.groups = groups
	s.persistentFailures = pfs
	return nil
}

func (s *GroupScheduler) saveLocked() error {
	if s.persistPath == "" {
		return nil
	}
	keys := make([]GroupKey, 0, len(s.groups))
	for k := range s.groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ProjectID != keys[j].ProjectID {
			return keys[i].ProjectID < keys[j].ProjectID
		}
		if keys[i].EffectiveInputDigest != keys[j].EffectiveInputDigest {
			return keys[i].EffectiveInputDigest < keys[j].EffectiveInputDigest
		}
		if keys[i].Profile != keys[j].Profile {
			return keys[i].Profile < keys[j].Profile
		}
		if keys[i].Purpose != keys[j].Purpose {
			return keys[i].Purpose < keys[j].Purpose
		}
		return keys[i].Group < keys[j].Group
	})

	groups := make([]persistedGroupRecord, 0, len(keys))
	for _, k := range keys {
		rec := s.groups[k]
		attempts := make([]persistedExecutionAttempt, 0, len(rec.Attempts))
		for _, a := range rec.Attempts {
			attempts = append(attempts, persistedExecutionAttempt{
				RunID:         a.RunID,
				AttemptNumber: a.AttemptNumber,
				Owner:         a.Owner,
				State:         a.State,
				Result:        toPersistedResult(a.Result),
				Events:        a.Events,
				CaseEvents:    a.CaseEvents,
				CaseVerdicts:  a.CaseVerdicts,
			})
		}
		groups = append(groups, persistedGroupRecord{
			Key:                  rec.Key,
			ActiveRunID:          rec.ActiveRunID,
			Attempts:             attempts,
			InfraRetriesUsed:     rec.InfraRetriesUsed,
			Frozen:               rec.Frozen,
			FreezeReason:         rec.FreezeReason,
			PersistentDomainFail: rec.PersistentDomainFail,
			AuthoritativeVerdict: rec.AuthoritativeVerdict,
			AuthoritativeCases:   rec.AuthoritativeCases,
			SupersededRunIDs:     rec.SupersededRunIDs,
		})
	}

	pfKeys := make([]string, 0, len(s.persistentFailures))
	for k := range s.persistentFailures {
		pfKeys = append(pfKeys, k)
	}
	sort.Strings(pfKeys)
	pfs := make([]persistedDomainFailureRec, 0, len(pfKeys))
	for _, pk := range pfKeys {
		proj, dig, ok := splitPersistKey(pk)
		if !ok {
			continue
		}
		pfs = append(pfs, persistedDomainFailureRec{
			ProjectID:            proj,
			EffectiveInputDigest: dig,
			RunID:                s.persistentFailures[pk],
		})
	}

	st := persistedSchedulerState{
		SchemaVersion:      1,
		TotalWorkersUsed:   s.totalWorkersUsed,
		Groups:             groups,
		PersistentFailures: pfs,
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("marshal scheduler state: %w", err)
	}

	if err := checkNoSymlinkSchedulerAncestors(s.persistPath); err != nil {
		return err
	}
	dir := filepath.Dir(s.persistPath)
	if fi, err := os.Lstat(s.persistPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink scheduler state path %q", s.persistPath), false, nil)
	}
	tmp, err := os.CreateTemp(dir, ".oath-sched-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp scheduler file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp scheduler file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp scheduler file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp scheduler file: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("chmod temp scheduler file: %w", err)
	}
	if err := os.Rename(tmpName, s.persistPath); err != nil {
		return fmt.Errorf("atomic rename scheduler file: %w", err)
	}
	cleanup = false
	return nil
}

func splitPersistKey(pk string) (string, string, bool) {
	for i := 0; i < len(pk); i++ {
		if pk[i] == 0 {
			return pk[:i], pk[i+1:], true
		}
	}
	return "", "", false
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

	var (
		retRunID string
		retDup   bool
		retErr   error
	)
	lockErr := s.withFileLock(true, func() error {
		if err := s.loadLocked(); err != nil {
			return err
		}

		rec, exists := s.groups[key]
		if exists && rec.Frozen {
			retRunID, retDup = rec.ActiveRunID, true
			retErr = oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("execution group is frozen due to %s", rec.FreezeReason),
				false,
				nil,
			)
			return nil
		}

		// Genuine domain failure persists across identical effective inputs regardless of runID/seed/shard.
		pk := persistKey(key.ProjectID, key.EffectiveInputDigest)
		if origRunID, failed := s.persistentFailures[pk]; failed {
			retRunID, retDup = origRunID, true
			retErr = oath.NewGateError(
				oath.StatusFailed,
				oath.ReasonRequiredCaseFailed,
				fmt.Sprintf("genuine domain failure persists for identical effective input digest (originating run %q)", origRunID),
				false,
				nil,
			)
			return nil
		}

		if exists && rec.ActiveRunID != "" {
			active := findAttempt(rec, rec.ActiveRunID)
			if active != nil && (active.State == AttemptPlanned || active.State == AttemptRunning || active.State == AttemptSucceeded) {
				retRunID, retDup = rec.ActiveRunID, true
				return nil
			}
			if active != nil && active.State == AttemptDomainFailed {
				retRunID, retDup = rec.ActiveRunID, true
				retErr = oath.NewGateError(
					oath.StatusFailed,
					oath.ReasonRequiredCaseFailed,
					"genuine domain failure persists for execution group",
					false,
					nil,
				)
				return nil
			}
			if active != nil && active.State == AttemptInfraFailed {
				// Must retry through RetryInfraFault so retry budget and superseding are enforced.
				retRunID, retDup = rec.ActiveRunID, true
				retErr = oath.NewGateError(
					oath.StatusInconclusive,
					oath.ReasonInfraFault,
					"previous attempt failed due to infrastructure fault; use RetryInfraFault",
					true,
					nil,
				)
				return nil
			}
			if active != nil && active.State == AttemptInconclusive {
				retRunID, retDup = rec.ActiveRunID, true
				retErr = oath.NewGateError(
					oath.StatusInconclusive,
					oath.ReasonIncompleteExecution,
					"previous attempt ended inconclusive; automatic retry forbidden",
					false,
					nil,
				)
				return nil
			}
		}

		// GlobalWorkerBudget bounds concurrently active (in-flight) workers, NOT
		// lifetime historical completions (so completed jobs never permanently
		// exhaust the persistent scheduler across subsequent commits).
		if active := s.activeWorkersLocked(); s.globalWorkerBudget > 0 && active >= s.globalWorkerBudget {
			retErr = oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonInfraFault,
				fmt.Sprintf("global worker budget exhausted (%d/%d active)", active, s.globalWorkerBudget),
				true,
				nil,
			)
			return nil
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
		retRunID, retDup = runID, false
		return s.saveLocked()
	})
	if lockErr != nil {
		return "", false, lockErr
	}
	return retRunID, retDup, retErr
}

// RecordEvent records one terminal event for an active registered execution.
// Byte-identical redelivery of the same eventID is idempotent (returns duplicate=false, err=nil).
// Conflicting reuse of the same eventID freezes the group with ReasonAuthoritativeConflict.
// Distinct terminal events for the same caseID return duplicate=true and ReasonDuplicateTerminalEvent.
// Late/superseded/unassigned workers and post-seal mutations are strictly rejected.
func (s *GroupScheduler) RecordEvent(key GroupKey, runID, eventID, caseID string, status oath.CaseOutcomeStatus, rawPayload []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		retDup bool
		retErr error
	)
	lockErr := s.withFileLock(true, func() error {
		if err := s.loadLocked(); err != nil {
			return err
		}

		rec, ok := s.groups[key]
		if !ok {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "execution group not registered", false, nil)
			return nil
		}
		if rec.Frozen {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonAuthoritativeConflict, "execution group is frozen due to authoritative conflict", false, nil)
			return nil
		}
		if rec.SupersededRunIDs[runID] {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("superseded worker %q has zero authority over successor", runID), false, nil)
			return nil
		}
		if runID != rec.ActiveRunID {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("unassigned worker %q is not active run %q", runID, rec.ActiveRunID), false, nil)
			return nil
		}
		attempt := findAttempt(rec, runID)
		if attempt == nil {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "attempt not found", false, nil)
			return nil
		}
		// Reject mutations once attempt state is terminal (P1-09).
		if isTerminalAttemptState(attempt.State) {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("cannot record event on sealed attempt %q in terminal state %q", runID, attempt.State), false, nil)
			return nil
		}
		if attempt.State == AttemptPlanned {
			attempt.State = AttemptRunning
		}

		h := sha256.Sum256(rawPayload)
		digest := hex.EncodeToString(h[:])

		if prevDigest, seen := attempt.Events[eventID]; seen {
			if prevDigest == digest {
				// Byte-identical redelivery is idempotent.
				return nil
			}
			// Conflicting reuse of the same eventID freezes the group.
			rec.Frozen = true
			rec.FreezeReason = oath.ReasonAuthoritativeConflict
			attempt.State = AttemptFrozenConflict
			retErr = oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("conflicting payload reused eventID %q", eventID),
				false,
				nil,
			)
			return s.saveLocked()
		}

		if caseID != "" {
			if prevEventID, seen := attempt.CaseEvents[caseID]; seen && prevEventID != eventID {
				attempt.Events[eventID] = digest
				attempt.CaseVerdicts[caseID] = oath.CaseDuplicate
				retDup = true
				retErr = oath.NewGateError(
					oath.StatusFailed,
					oath.ReasonDuplicateTerminalEvent,
					fmt.Sprintf("distinct terminal events (%q vs %q) for case %q", prevEventID, eventID, caseID),
					false,
					nil,
				)
				return s.saveLocked()
			}
			attempt.CaseEvents[caseID] = eventID
			attempt.CaseVerdicts[caseID] = status
		}
		attempt.Events[eventID] = digest
		return s.saveLocked()
	})
	if lockErr != nil {
		return false, lockErr
	}
	return retDup, retErr
}

// CompleteAttempt finalizes an active execution attempt.
// Genuine domain failures become binding for (ProjectID, EffectiveInputDigest).
// Only proven transient infrastructure faults transition to AttemptInfraFailed.
// Timeouts and unknown causes become AttemptInconclusive (never relabeled as infra faults).
// Late/superseded workers and post-seal mutations are strictly rejected.
func (s *GroupScheduler) CompleteAttempt(key GroupKey, runID string, result *oath.RunResult) error {
	if result == nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "nil run result", false, nil)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var retErr error
	lockErr := s.withFileLock(true, func() error {
		if err := s.loadLocked(); err != nil {
			return err
		}

		rec, ok := s.groups[key]
		if !ok {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "execution group not registered", false, nil)
			return nil
		}
		if rec.SupersededRunIDs[runID] {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("late superseded worker %q cannot alter successor %q", runID, rec.ActiveRunID), false, nil)
			return nil
		}
		if runID != rec.ActiveRunID {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("run %q is not the active run %q", runID, rec.ActiveRunID), false, nil)
			return nil
		}
		if rec.Frozen {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonAuthoritativeConflict, "execution group is frozen", false, nil)
			return nil
		}

		attempt := findAttempt(rec, runID)
		if attempt == nil {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "attempt not found", false, nil)
			return nil
		}
		// Reject mutations once attempt state is terminal (P1-09).
		if isTerminalAttemptState(attempt.State) {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("cannot complete sealed attempt %q already in terminal state %q", runID, attempt.State), false, nil)
			return nil
		}
		attempt.Result = result

		// Check for authoritative contradiction in either arrival order if an authoritative verdict already exists.
		if result.DomainVerdict == oath.VerdictPass || result.DomainVerdict == oath.VerdictFail {
			if err := s.applyAuthoritativeLocked(rec, attempt, result.DomainVerdict, extractCaseVerdicts(result.ObservedCases)); err != nil {
				retErr = err
				return s.saveLocked()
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
		return s.saveLocked()
	})
	if lockErr != nil {
		return lockErr
	}
	return retErr
}

// RecordAuthoritativeOutcome records an authoritative verdict for key and checks for
// contradictions in either arrival order. Unassigned/rogue or superseded runIDs are
// rejected without freezing a healthy group (P1-09).
func (s *GroupScheduler) RecordAuthoritativeOutcome(key GroupKey, runID string, verdict oath.DomainVerdict, cases map[string]oath.CaseOutcomeStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var retErr error
	lockErr := s.withFileLock(true, func() error {
		if err := s.loadLocked(); err != nil {
			return err
		}

		rec, ok := s.groups[key]
		if !ok {
			if runID == "" {
				retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "runID is required", false, nil)
				return nil
			}
			rec = &GroupRecord{
				Key:                key,
				ActiveRunID:        runID,
				AuthoritativeCases: make(map[string]oath.CaseOutcomeStatus),
				SupersededRunIDs:   make(map[string]bool),
			}
			s.groups[key] = rec
		}
		if rec.SupersededRunIDs[runID] {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("superseded worker %q has zero authority", runID), false, nil)
			return nil
		}
		// Reject unassigned/rogue workers so they cannot inject outcomes or freeze a healthy group (P1-09).
		if runID != rec.ActiveRunID {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("unassigned worker %q is not active run %q", runID, rec.ActiveRunID), false, nil)
			return nil
		}
		attempt := findAttempt(rec, runID)
		retErr = s.applyAuthoritativeLocked(rec, attempt, verdict, cases)
		return s.saveLocked()
	})
	if lockErr != nil {
		return lockErr
	}
	return retErr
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

	var retErr error
	lockErr := s.withFileLock(true, func() error {
		if err := s.loadLocked(); err != nil {
			return err
		}

		rec, ok := s.groups[key]
		if !ok {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "execution group not registered", false, nil)
			return nil
		}
		if rec.Frozen {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonAuthoritativeConflict, "cannot retry frozen execution group", false, nil)
			return nil
		}
		if rec.PersistentDomainFail {
			retErr = oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, "cannot retry genuine domain failure as infrastructure fault", false, nil)
			return nil
		}
		if pk := persistKey(key.ProjectID, key.EffectiveInputDigest); s.persistentFailures[pk] != "" {
			retErr = oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, "cannot retry persistent domain failure", false, nil)
			return nil
		}
		if rec.ActiveRunID != failedRunID {
			retErr = oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict, fmt.Sprintf("run %q is not active run %q", failedRunID, rec.ActiveRunID), false, nil)
			return nil
		}
		failed := findAttempt(rec, failedRunID)
		if failed == nil || failed.State != AttemptInfraFailed {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "only proven transient infrastructure faults may be retried", false, nil)
			return nil
		}
		if rec.InfraRetriesUsed >= s.maxInfraRetries {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("infra retry budget exhausted (%d/%d)", rec.InfraRetriesUsed, s.maxInfraRetries), false, nil)
			return nil
		}
		if active := s.activeWorkersLocked(); s.globalWorkerBudget > 0 && active >= s.globalWorkerBudget {
			retErr = oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("global worker budget exhausted (%d/%d active)", active, s.globalWorkerBudget), true, nil)
			return nil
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
		return s.saveLocked()
	})
	if lockErr != nil {
		return lockErr
	}
	return retErr
}

// IsFrozen reports whether key is frozen due to an authoritative contradiction.
func (s *GroupScheduler) IsFrozen(key GroupKey) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.withFileLock(false, s.loadLocked)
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
	_ = s.withFileLock(false, s.loadLocked)
	orig, ok := s.persistentFailures[persistKey(projectID, effectiveInputDigest)]
	return ok, orig
}

// PersistentFailures returns a cloned map of persistent domain failures keyed by
// "<project_id>:<effective_input_digest>" -> originating failing run ID (R44).
func (s *GroupScheduler) PersistentFailures() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.withFileLock(false, s.loadLocked)
	out := make(map[string]string, len(s.persistentFailures))
	for pk, runID := range s.persistentFailures {
		proj, dig, ok := splitPersistKey(pk)
		if !ok {
			continue
		}
		out[proj+":"+dig] = runID
	}
	return out
}

// AllRecords returns cloned copies of all recorded GroupRecords sorted deterministically
// by (ProjectID, Group, Profile, Purpose, EffectiveInputDigest) for read-only history
// inspection (R44).
func (s *GroupScheduler) AllRecords() []*GroupRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.withFileLock(false, s.loadLocked)
	out := make([]*GroupRecord, 0, len(s.groups))
	for _, rec := range s.groups {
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
		out = append(out, cp)
	}
	sortGroupRecords(out)
	return out
}

func (s *GroupScheduler) activeWorkersLocked() int {
	active := 0
	for _, rec := range s.groups {
		if rec == nil || rec.Frozen || rec.ActiveRunID == "" {
			continue
		}
		if att := findAttempt(rec, rec.ActiveRunID); att != nil && !isTerminalAttemptState(att.State) {
			active++
		}
	}
	return active
}

// ActiveWorkers returns the number of currently in-flight (non-terminal) worker
// attempts consuming GlobalWorkerBudget slots.
func (s *GroupScheduler) ActiveWorkers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.withFileLock(false, s.loadLocked)
	return s.activeWorkersLocked()
}

// WorkersUsed returns the cumulative historical worker invocations recorded by this scheduler.
func (s *GroupScheduler) WorkersUsed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.withFileLock(false, s.loadLocked)
	return s.totalWorkersUsed
}

// Snapshot returns a copy of the GroupRecord for inspection.
func (s *GroupScheduler) Snapshot(key GroupKey) (*GroupRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.withFileLock(false, s.loadLocked)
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
