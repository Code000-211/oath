// Package sampled implements the pre-run seed-locked sampled / property
// generator verifier with durable syscall.Flock persistence (R09).
//
// Plans lock generator ID, version, distribution, domain, MinSamples, MinBound,
// seed policy, and pre-allocated seed/draw rule BEFORE execution starts.
// Observed counterexamples and failures (including on rejected candidates) are
// retained in restricted failure records and are never erased by a new seed,
// timestamp, or shard split for the same effective inputs.
package sampled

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

const (
	// SchemaVersionSampleStore identifies persisted SampleStore files.
	SchemaVersionSampleStore = "oath.sampled-store/v1"

	// SchemaVersionSamplePlan identifies locked SamplePlan documents.
	SchemaVersionSamplePlan = "oath.sample-plan/v1"

	// DefaultMaxCounterexampleBytes bounds stored restricted audit payloads.
	DefaultMaxCounterexampleBytes = 64 * 1024
)

// AllowedSeedPolicies defines the strict allowlist of pre-run seed policies (R09).
var AllowedSeedPolicies = map[string]bool{
	"fixed":                 true,
	"preallocated":          true,
	"deterministic_derived": true,
}

// SamplePlan defines a pre-run seed-locked sampled/property test plan.
type SamplePlan struct {
	SchemaVersion         string       `json:"schema_version"`
	PlanID                string       `json:"plan_id"`
	GeneratorID           string       `json:"generator_id"`
	GeneratorVersion      string       `json:"generator_version"`
	Distribution          string       `json:"distribution"`
	Domain                string       `json:"domain"`
	MinSamples            oath.Counter `json:"min_samples"`
	MinBound              oath.Counter `json:"min_bound"`
	SeedPolicy            string       `json:"seed_policy"`
	LockedSeed            string       `json:"locked_seed"`
	DrawRule              string       `json:"draw_rule"`
	EffectiveInputsDigest string       `json:"effective_inputs_digest"`
	LockedAt              time.Time    `json:"locked_at"`
	PlanDigest            string       `json:"plan_digest,omitempty"`
}

// SampleRun records one execution against a pre-locked SamplePlan.
type SampleRun struct {
	RunID                 string       `json:"run_id"`
	PlanID                string       `json:"plan_id"`
	ShardID               string       `json:"shard_id"`
	Seed                  string       `json:"seed"`
	Draws                 []string     `json:"draws,omitempty"`
	ActualSamples         oath.Counter `json:"actual_samples"`
	ActualBound           oath.Counter `json:"actual_bound"`
	EffectiveInputsDigest string       `json:"effective_inputs_digest,omitempty"`
	CandidateCommit       string       `json:"candidate_commit,omitempty"`
	CandidateRejected     bool         `json:"candidate_rejected,omitempty"`
	Passed                bool         `json:"passed"`
	Counterexample        string       `json:"counterexample,omitempty"`
	FailureReason         string       `json:"failure_reason,omitempty"`
	ExecutedAt            time.Time    `json:"executed_at"`
}

// FailureRecord persists an observed sampled failure or counterexample in
// restricted storage (R09). A new seed, timestamp, or shard split never erases it.
type FailureRecord struct {
	FailureID             string            `json:"failure_id"`
	PlanID                string            `json:"plan_id"`
	RunID                 string            `json:"run_id"`
	GeneratorID           string            `json:"generator_id"`
	EffectiveInputsDigest string            `json:"effective_inputs_digest"`
	CandidateCommit       string            `json:"candidate_commit,omitempty"`
	CandidateRejected     bool              `json:"candidate_rejected,omitempty"`
	Seed                  string            `json:"seed"`
	ShardID               string            `json:"shard_id"`
	Counterexample        string            `json:"counterexample,omitempty"`
	FailureReason         string            `json:"failure_reason,omitempty"`
	Resolved              bool              `json:"resolved"`
	RecordedAt            time.Time         `json:"recorded_at"`
	AuditRecord           *oath.AuditRecord `json:"audit_record,omitempty"`
}

// RunOutcome summarizes RecordRun acceptance or rejection.
type RunOutcome struct {
	Accepted              bool            `json:"accepted"`
	BlockedByPriorFailure bool            `json:"blocked_by_prior_failure"`
	RecordedFailure       *FailureRecord  `json:"recorded_failure,omitempty"`
	PriorFailures         []FailureRecord `json:"prior_failures,omitempty"`
}

type persistedSampleStore struct {
	SchemaVersion string          `json:"schema_version"`
	Plans         []SamplePlan    `json:"plans"`
	Runs          []SampleRun     `json:"runs"`
	Failures      []FailureRecord `json:"failures"`
}

// SampleStore is a thread-safe store for pre-run locked SamplePlans, executed
// SampleRuns, and persistent FailureRecords with durable syscall.Flock storage.
type SampleStore struct {
	path    string
	writeMu sync.Mutex

	mu       sync.RWMutex
	plans    map[string]SamplePlan
	runs     []SampleRun
	failures []FailureRecord
}

// NewSampleStore opens or creates a SampleStore. When path is empty, it runs in memory.
// Existing symlinked store or lock files are rejected (fail-closed).
func NewSampleStore(path string) (*SampleStore, error) {
	s := &SampleStore{
		path:  path,
		plans: make(map[string]SamplePlan),
	}
	if path == "" {
		return s, nil
	}
	if err := rejectSymlink(path); err != nil {
		return nil, err
	}
	if err := rejectSymlink(path + ".lock"); err != nil {
		return nil, err
	}
	if err := s.loadFromDisk(); err != nil {
		return nil, err
	}
	return s, nil
}

// LockPlanBeforeLaunch locks a SamplePlan BEFORE execution begins (R09).
// Rejects post-hoc seed/draw changes, weakened MinSamples/MinBound, or modified
// domain/distribution/generator for an existing plan or generator commitment.
func (s *SampleStore) LockPlanBeforeLaunch(plan SamplePlan) (*SamplePlan, error) {
	if err := validateSamplePlan(&plan); err != nil {
		return nil, err
	}
	digest, err := canonicalPlanDigest(plan)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "canonicalize sample plan", false, err)
	}
	plan.PlanDigest = digest

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire sample store lock", true, err)
		}
		defer unlock()
		if err := s.loadFromDisk(); err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "reload sample store", true, err)
		}
	}

	s.mu.RLock()
	var existing SamplePlan
	var exists bool
	var prevGenPlans []SamplePlan
	for k, p := range s.plans {
		trimPID := strings.TrimSpace(p.PlanID)
		trimKey := strings.TrimSpace(k)
		if trimPID == plan.PlanID || trimKey == plan.PlanID {
			if p.PlanID != plan.PlanID || k != plan.PlanID {
				s.mu.RUnlock()
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("whitespace-variant plan_id collision between %q and %q", k, plan.PlanID), false, nil)
			}
			existing = p
			exists = true
			continue
		}
		if strings.TrimSpace(p.GeneratorID) == plan.GeneratorID {
			if p.GeneratorID != plan.GeneratorID {
				s.mu.RUnlock()
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("whitespace-variant generator_id collision between %q and %q", p.GeneratorID, plan.GeneratorID), false, nil)
			}
			prevGenPlans = append(prevGenPlans, p)
		}
	}
	s.mu.RUnlock()

	if exists {
		if existing.PlanDigest == plan.PlanDigest {
			cp := clonePlan(existing)
			return &cp, nil
		}
		if plan.MinSamples < existing.MinSamples {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("cannot weaken min_samples from %d to %d for locked plan %q", existing.MinSamples, plan.MinSamples, plan.PlanID), false, nil)
		}
		if plan.MinBound < existing.MinBound {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("cannot weaken min_bound from %d to %d for locked plan %q", existing.MinBound, plan.MinBound, plan.PlanID), false, nil)
		}
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("locked plan %q cannot be altered after lock (post-hoc seed/domain/draw change rejected)", plan.PlanID), false, nil)
	}

	// Preserve generator-level floor commitments across new plan revisions (R09).
	for _, prev := range prevGenPlans {
		if plan.MinSamples < prev.MinSamples {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("generator %q min_samples %d weaker than locked floor %d (plan %q)", plan.GeneratorID, plan.MinSamples, prev.MinSamples, prev.PlanID), false, nil)
		}
		if plan.MinBound < prev.MinBound {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("generator %q min_bound %d weaker than locked floor %d (plan %q)", plan.GeneratorID, plan.MinBound, prev.MinBound, prev.PlanID), false, nil)
		}
		if plan.Domain != prev.Domain {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("generator %q domain changed from %q to %q", plan.GeneratorID, prev.Domain, plan.Domain), false, nil)
		}
		if plan.Distribution != prev.Distribution {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("generator %q distribution changed from %q to %q", plan.GeneratorID, prev.Distribution, plan.Distribution), false, nil)
		}
		if plan.DrawRule != prev.DrawRule {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("generator %q draw_rule changed from %q to %q", plan.GeneratorID, prev.DrawRule, plan.DrawRule), false, nil)
		}
		if strings.ToLower(plan.SeedPolicy) != strings.ToLower(strings.TrimSpace(prev.SeedPolicy)) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("generator %q seed_policy changed from %q to %q", plan.GeneratorID, prev.SeedPolicy, plan.SeedPolicy), false, nil)
		}
	}

	s.mu.RLock()
	nextPlans := make(map[string]SamplePlan, len(s.plans)+1)
	for k, v := range s.plans {
		nextPlans[k] = clonePlan(v)
	}
	nextPlans[plan.PlanID] = clonePlan(plan)
	nextRuns := append([]SampleRun(nil), s.runs...)
	nextFailures := append([]FailureRecord(nil), s.failures...)
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistSampleStore(s.path, nextPlans, nextRuns, nextFailures); err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist sample store", true, err)
		}
	}

	s.mu.Lock()
	s.plans = nextPlans
	s.runs = nextRuns
	s.failures = nextFailures
	s.mu.Unlock()

	cp := clonePlan(plan)
	return &cp, nil
}

// RecordRun verifies a run against its pre-locked SamplePlan and persists all
// runs and failures (including failures from rejected candidates).
//
// Persistent failure invariant (R09): a new seed, timestamp, or different shard
// split NEVER erases an unresolved failure for the same (generator_id, effective_inputs_digest).
func (s *SampleStore) RecordRun(planID string, run SampleRun) (*RunOutcome, error) {
	planID = strings.TrimSpace(planID)
	run.RunID = strings.TrimSpace(run.RunID)
	run.PlanID = strings.TrimSpace(run.PlanID)
	run.ShardID = strings.TrimSpace(run.ShardID)
	run.Seed = strings.TrimSpace(run.Seed)
	run.EffectiveInputsDigest = strings.TrimSpace(run.EffectiveInputsDigest)
	if planID == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "plan_id is required", false, nil)
	}
	if run.RunID == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "run_id is required", false, nil)
	}
	if run.PlanID != "" && run.PlanID != planID {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("run.plan_id %q does not match %q", run.PlanID, planID), false, nil)
	}
	run.PlanID = planID
	if run.ExecutedAt.IsZero() {
		run.ExecutedAt = time.Now().UTC()
	}
	run = cloneRun(run)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire sample store lock", true, err)
		}
		defer unlock()
		if err := s.loadFromDisk(); err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "reload sample store", true, err)
		}
	}

	s.mu.RLock()
	plan, exists := s.plans[planID]
	existingFailures := append([]FailureRecord(nil), s.failures...)
	nextPlans := make(map[string]SamplePlan, len(s.plans))
	for k, v := range s.plans {
		nextPlans[k] = clonePlan(v)
	}
	nextRuns := append([]SampleRun(nil), s.runs...)
	s.mu.RUnlock()

	if !exists {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("sample plan %q was not locked before launch", planID), false, nil)
	}
	for _, existingRun := range nextRuns {
		if strings.TrimSpace(existingRun.RunID) == run.RunID {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("duplicate run_id %q", run.RunID), false, nil)
		}
	}
	if run.ExecutedAt.Before(plan.LockedAt) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("run %q executed_at (%s) precedes plan %q locked_at (%s)", run.RunID, run.ExecutedAt.UTC().Format(time.RFC3339Nano), plan.PlanID, plan.LockedAt.UTC().Format(time.RFC3339Nano)), false, nil)
	}

	effDigest := run.EffectiveInputsDigest
	if effDigest == "" {
		effDigest = plan.EffectiveInputsDigest
		run.EffectiveInputsDigest = effDigest
	}
	if !isLowerHex64(effDigest) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "effective_inputs_digest must be a 64-hex sha256 digest", false, nil)
	}
	if effDigest != plan.EffectiveInputsDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "run effective_inputs_digest does not match locked plan", false, nil)
	}

	// Enforce locked seed (no post-hoc seed selection).
	if run.Seed != plan.LockedSeed {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("run seed %q does not match locked seed %q", run.Seed, plan.LockedSeed), false, nil)
	}
	// Enforce draw retention / count consistency.
	if len(run.Draws) > 0 && uint64(len(run.Draws)) != uint64(run.ActualSamples) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("retained draws count (%d) does not match actual_samples (%d)", len(run.Draws), run.ActualSamples), false, nil)
	}

	// Determine whether this run observed a failure / counterexample.
	hasFailure := !run.Passed || strings.TrimSpace(run.Counterexample) != "" || strings.TrimSpace(run.FailureReason) != ""
	var newFail *FailureRecord
	nextFailures := existingFailures
	if hasFailure {
		rawFail := fmt.Sprintf("plan=%s run=%s shard=%s seed=%s reason=%s counterexample=%s",
			plan.PlanID, run.RunID, run.ShardID, run.Seed, run.FailureReason, run.Counterexample)
		auditRec, _ := receipt.BuildAuditRecord([]byte(rawFail), DefaultMaxCounterexampleBytes, oath.ReasonRequiredCaseFailed, "retain_until_fixed")
		fr := FailureRecord{
			FailureID:             "fail-" + auditRec.IntegrityDigest[:16],
			PlanID:                plan.PlanID,
			RunID:                 run.RunID,
			GeneratorID:           plan.GeneratorID,
			EffectiveInputsDigest: effDigest,
			CandidateCommit:       run.CandidateCommit,
			CandidateRejected:     run.CandidateRejected,
			Seed:                  run.Seed,
			ShardID:               run.ShardID,
			Counterexample:        run.Counterexample,
			FailureReason:         run.FailureReason,
			Resolved:              false,
			RecordedAt:            run.ExecutedAt.UTC(),
			AuditRecord:           auditRec,
		}
		newFail = &fr
		nextFailures = append(nextFailures, cloneFailure(fr))
	}

	nextRuns = append(nextRuns, run)

	// Persist BEFORE returning any error so failures (including on rejected
	// candidates) are durably retained in restricted storage (R09).
	if s.path != "" {
		if err := persistSampleStore(s.path, nextPlans, nextRuns, nextFailures); err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "persist sample store", true, err)
		}
	}

	s.mu.Lock()
	s.plans = nextPlans
	s.runs = nextRuns
	s.failures = nextFailures
	s.mu.Unlock()

	// Reject reduced coverage or bounds.
	if run.ActualSamples < plan.MinSamples {
		return &RunOutcome{Accepted: false, RecordedFailure: newFail}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("actual_samples %d below locked min_samples %d", run.ActualSamples, plan.MinSamples), false, nil)
	}
	if run.ActualBound < plan.MinBound {
		return &RunOutcome{Accepted: false, RecordedFailure: newFail}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("actual_bound %d below locked min_bound %d", run.ActualBound, plan.MinBound), false, nil)
	}

	// If this run itself failed, reject while keeping the retained FailureRecord.
	if hasFailure {
		return &RunOutcome{
			Accepted:        false,
			RecordedFailure: newFail,
		}, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, fmt.Sprintf("sampled run %q failed and failure was persisted", run.RunID), false, nil)
	}

	// Persistent failure invariant: check ANY unresolved failure for the same
	// (generator_id, effective_inputs_digest), regardless of seed, timestamp, or shard.
	var prior []FailureRecord
	for _, f := range existingFailures {
		if !f.Resolved && f.GeneratorID == plan.GeneratorID && f.EffectiveInputsDigest == effDigest {
			prior = append(prior, cloneFailure(f))
		}
	}
	if len(prior) > 0 {
		return &RunOutcome{
			Accepted:              false,
			BlockedByPriorFailure: true,
			PriorFailures:         prior,
		}, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, fmt.Sprintf("unresolved failure persists for generator %q on effective inputs %s (%d prior record(s))", plan.GeneratorID, effDigest, len(prior)), false, nil)
	}

	return &RunOutcome{Accepted: true}, nil
}

// FailuresFor returns a defensive copy of all retained FailureRecords matching
// generatorID and effectiveInputsDigest. When backed by a file, it reloads under
// a shared lock to observe failures persisted by other processes.
func (s *SampleStore) FailuresFor(generatorID, effectiveInputsDigest string) []FailureRecord {
	generatorID = strings.TrimSpace(generatorID)
	effectiveInputsDigest = strings.TrimSpace(effectiveInputsDigest)
	if s.path != "" {
		s.writeMu.Lock()
		if unlock, err := lockFileShared(s.path + ".lock"); err == nil {
			_ = s.loadFromDisk()
			unlock()
		}
		s.writeMu.Unlock()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []FailureRecord
	for _, f := range s.failures {
		if strings.TrimSpace(f.GeneratorID) == generatorID && strings.TrimSpace(f.EffectiveInputsDigest) == effectiveInputsDigest {
			out = append(out, cloneFailure(f))
		}
	}
	return out
}

// CheckReclassification strictly rejects any attempt to automatically
// reclassify an enumerated inventory obligation as a sampled check (R09).
func CheckReclassification(enumeratedIDs []string, sampledIDs []string) error {
	enumSet := make(map[string]string, len(enumeratedIDs))
	for _, id := range enumeratedIDs {
		norm := strings.ToLower(strings.TrimSpace(id))
		if norm == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "empty ID in enumeratedIDs", false, nil)
		}
		enumSet[norm] = id
	}
	var conflicts []string
	for _, id := range sampledIDs {
		norm := strings.ToLower(strings.TrimSpace(id))
		if norm == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "empty ID in sampledIDs", false, nil)
		}
		if orig, hit := enumSet[norm]; hit {
			conflicts = append(conflicts, orig)
		}
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("cannot auto-reclassify enumerated obligation(s) as sampled checks: %v", conflicts), false, nil)
	}
	return nil
}

func validateSamplePlan(plan *SamplePlan) error {
	plan.SchemaVersion = strings.TrimSpace(plan.SchemaVersion)
	if plan.SchemaVersion == "" {
		plan.SchemaVersion = SchemaVersionSamplePlan
	}
	if plan.SchemaVersion != SchemaVersionSamplePlan {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid sample plan schema_version %q", plan.SchemaVersion), false, nil)
	}
	plan.PlanID = strings.TrimSpace(plan.PlanID)
	plan.GeneratorID = strings.TrimSpace(plan.GeneratorID)
	plan.GeneratorVersion = strings.TrimSpace(plan.GeneratorVersion)
	plan.Distribution = strings.TrimSpace(plan.Distribution)
	plan.Domain = strings.TrimSpace(plan.Domain)
	plan.SeedPolicy = strings.ToLower(strings.TrimSpace(plan.SeedPolicy))
	plan.LockedSeed = strings.TrimSpace(plan.LockedSeed)
	plan.DrawRule = strings.TrimSpace(plan.DrawRule)
	plan.EffectiveInputsDigest = strings.TrimSpace(plan.EffectiveInputsDigest)

	required := []struct{ name, val string }{
		{"plan_id", plan.PlanID},
		{"generator_id", plan.GeneratorID},
		{"generator_version", plan.GeneratorVersion},
		{"distribution", plan.Distribution},
		{"domain", plan.Domain},
		{"seed_policy", plan.SeedPolicy},
		{"locked_seed", plan.LockedSeed},
		{"draw_rule", plan.DrawRule},
	}
	for _, f := range required {
		if f.val == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("sample plan missing required field %q", f.name), false, nil)
		}
	}
	if !AllowedSeedPolicies[plan.SeedPolicy] {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("invalid seed_policy %q", plan.SeedPolicy), false, nil)
	}
	if plan.MinSamples == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "sample plan min_samples must be > 0", false, nil)
	}
	if plan.MinBound == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "sample plan min_bound must be > 0", false, nil)
	}
	if !isLowerHex64(plan.EffectiveInputsDigest) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "sample plan effective_inputs_digest must be a 64-hex sha256 digest", false, nil)
	}
	if plan.LockedAt.IsZero() {
		plan.LockedAt = time.Now().UTC()
	}
	return nil
}

func canonicalPlanDigest(plan SamplePlan) (string, error) {
	norm := clonePlan(plan)
	norm.PlanDigest = ""
	norm.LockedAt = time.Time{}
	return receipt.SHA256Canonical(norm)
}

func (s *SampleStore) loadFromDisk() error {
	if err := rejectSymlink(s.path); err != nil {
		return err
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
	var ps persistedSampleStore
	if err := receipt.DecodeStrictJSON(data, &ps); err != nil {
		return fmt.Errorf("decode sample store %q: %w", s.path, err)
	}
	if ps.SchemaVersion != SchemaVersionSampleStore {
		return fmt.Errorf("unsupported sample store schema_version %q", ps.SchemaVersion)
	}
	plans := make(map[string]SamplePlan, len(ps.Plans))
	for _, p := range ps.Plans {
		plans[p.PlanID] = clonePlan(p)
	}
	runs := make([]SampleRun, len(ps.Runs))
	for i, r := range ps.Runs {
		runs[i] = cloneRun(r)
	}
	failures := make([]FailureRecord, len(ps.Failures))
	for i, f := range ps.Failures {
		failures[i] = cloneFailure(f)
	}
	s.mu.Lock()
	s.plans = plans
	s.runs = runs
	s.failures = failures
	s.mu.Unlock()
	return nil
}

func persistSampleStore(path string, plans map[string]SamplePlan, runs []SampleRun, failures []FailureRecord) error {
	if err := rejectSymlink(path); err != nil {
		return err
	}
	planIDs := make([]string, 0, len(plans))
	for id := range plans {
		planIDs = append(planIDs, id)
	}
	sort.Strings(planIDs)
	planList := make([]SamplePlan, 0, len(planIDs))
	for _, id := range planIDs {
		planList = append(planList, plans[id])
	}
	ps := persistedSampleStore{
		SchemaVersion: SchemaVersionSampleStore,
		Plans:         planList,
		Runs:          runs,
		Failures:      failures,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

func rejectSymlink(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	absPath = filepath.Clean(absPath)

	// Walk upward checking every existing component for symlinks, including
	// parent directories when the leaf file does not exist yet (P1-11).
	cur := absPath
	var deepestExisting string
	for {
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlinked path %q", cur), false, nil)
			}
			if deepestExisting == "" {
				deepestExisting = cur
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return lerr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if deepestExisting != "" {
		resolved, err := filepath.EvalSymlinks(deepestExisting)
		if err != nil {
			return err
		}
		if filepath.Clean(resolved) != filepath.Clean(deepestExisting) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("path %q resolves unexpectedly via symlink to %q", deepestExisting, resolved), false, nil)
		}
	}
	return nil
}

func lockFileExclusive(lockPath string) (func(), error) {
	return lockFileMode(lockPath, syscall.LOCK_EX)
}

func lockFileShared(lockPath string) (func(), error) {
	return lockFileMode(lockPath, syscall.LOCK_SH)
}

func lockFileMode(lockPath string, mode int) (func(), error) {
	if err := rejectSymlink(lockPath); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlinked lock file %q", lockPath), false, err)
		}
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), mode); err != nil {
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
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oath-sampled-*.tmp")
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

func clonePlan(p SamplePlan) SamplePlan {
	return p
}

func cloneRun(r SampleRun) SampleRun {
	cp := r
	if r.Draws != nil {
		cp.Draws = make([]string, len(r.Draws))
		copy(cp.Draws, r.Draws)
	}
	return cp
}

func cloneFailure(f FailureRecord) FailureRecord {
	cp := f
	if f.AuditRecord != nil {
		a := *f.AuditRecord
		cp.AuditRecord = &a
	}
	return cp
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
