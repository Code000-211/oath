package execution

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

func execSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestMultiGroupExecutorTenGroupsOneInfraFault(t *testing.T) {
	groups := make([]IndependentGroup, 10)
	for i := 0; i < 10; i++ {
		groups[i] = IndependentGroup{
			ID:                   fmt.Sprintf("group-%02d", i),
			Profile:              "go-default",
			Purpose:              "ci-gate",
			EffectiveInputDigest: fmt.Sprintf("digest-%02d", i),
			SubjectIDs:           []string{fmt.Sprintf("pkg/%02d", i)},
		}
	}

	exec, err := NewMultiGroupExecutor(MultiGroupConfig{
		ProjectID:            "proj-oath",
		MaxWorkers:           4,
		MaxTotalInfraRetries: 2,
	})
	if err != nil {
		t.Fatalf("NewMultiGroupExecutor: %v", err)
	}

	var (
		mu       sync.Mutex
		calls    = make(map[string]int)
		inFlight atomic.Int64
		maxSeen  atomic.Int64
	)

	report, err := exec.Run(context.Background(), groups, func(ctx context.Context, g IndependentGroup, runID string, attempt int) (*oath.RunResult, error) {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}

		mu.Lock()
		calls[g.ID]++
		mu.Unlock()

		// Group 07 suffers ONE proven transient infrastructure fault on attempt 1
		// with a partial case result that MUST NOT be stitched into attempt 2!
		if g.ID == "group-07" && attempt == 1 {
			return &oath.RunResult{
				RunID:            runID,
				InfraFault:       true,
				InfraFaultReason: "transient_runner_eviction",
				DomainVerdict:    oath.VerdictUnknown,
				ExecutionError:   oath.SomeExecutionError("runner_evicted"),
				ObservedCases: []oath.ObservedCase{
					{ID: "STITCHED_FROM_ATTEMPT_1", Status: oath.CasePass, TerminalCount: 1},
				},
			}, nil
		}

		return &oath.RunResult{
			RunID:               runID,
			StreamClosedCleanly: true,
			DomainVerdict:       oath.VerdictPass,
			ExecutionError:      oath.NullExecutionError(),
			ObservedCases: []oath.ObservedCase{
				{ID: g.ID + ":full-case-1", Status: oath.CasePass, TerminalCount: 1, Independent: true},
				{ID: g.ID + ":full-case-2", Status: oath.CasePass, TerminalCount: 1, Independent: true},
			},
		}, nil
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !report.AllPassed || report.Status != oath.StatusEligible {
		t.Fatalf("expected all passed/eligible, got status=%s reason=%s", report.Status, report.ReasonCode)
	}
	if maxSeen.Load() > 4 {
		t.Fatalf("exceeded MaxWorkers=4: observed max concurrency %d", maxSeen.Load())
	}
	if report.TotalInfraRetriesUsed != 1 || report.TotalAttemptsExecuted != 11 {
		t.Fatalf("expected 1 retry and 11 total attempts, got retries=%d attempts=%d", report.TotalInfraRetriesUsed, report.TotalAttemptsExecuted)
	}
	if len(report.RetainedGroups) != 9 || !slices.Equal(report.RetriedGroups, []string{"group-07"}) {
		t.Fatalf("expected 9 retained and only group-07 retried, got retained=%v retried=%v", report.RetainedGroups, report.RetriedGroups)
	}
	for i := 0; i < 10; i++ {
		gid := fmt.Sprintf("group-%02d", i)
		wantCalls := 1
		if gid == "group-07" {
			wantCalls = 2
		}
		if calls[gid] != wantCalls {
			t.Fatalf("%s expected %d calls, got %d", gid, wantCalls, calls[gid])
		}
	}

	g7 := report.Groups["group-07"]
	if g7.AttemptCount != 2 || len(g7.Attempts) != 2 {
		t.Fatalf("expected 2 preserved attempts for group-07, got %d", g7.AttemptCount)
	}
	if g7.Attempts[0].State != runner.AttemptSuperseded {
		t.Fatalf("expected attempt 1 superseded, got %s", g7.Attempts[0].State)
	}
	if g7.Attempts[1].State != runner.AttemptSucceeded {
		t.Fatalf("expected attempt 2 succeeded, got %s", g7.Attempts[1].State)
	}
	for _, c := range g7.ObservedCases {
		if c.ID == "STITCHED_FROM_ATTEMPT_1" {
			t.Fatal("partial result from failed attempt 1 leaked into final outcome!")
		}
	}
	if len(g7.ObservedCases) != 2 {
		t.Fatalf("expected full 2 cases from attempt 2, got %d", len(g7.ObservedCases))
	}
}

func TestMultiGroupExecutorDuplicateObservesRecordedWithoutReexecution(t *testing.T) {
	persistPath := filepath.Join(t.TempDir(), "sched.json")
	groups := []IndependentGroup{
		{ID: "g1", Profile: "go", Purpose: "ci", EffectiveInputDigest: execSHA256("g1"), SubjectIDs: []string{"a"}},
	}

	exec1, err := NewMultiGroupExecutor(MultiGroupConfig{
		ProjectID:          "proj-oath",
		MaxWorkers:         1,
		GlobalWorkerBudget: 5,
		PersistPath:        persistPath,
	})
	if err != nil {
		t.Fatalf("NewMultiGroupExecutor 1: %v", err)
	}
	var calls1 atomic.Int64
	rep1, err := exec1.Run(context.Background(), groups, func(ctx context.Context, g IndependentGroup, runID string, attempt int) (*oath.RunResult, error) {
		calls1.Add(1)
		return &oath.RunResult{
			RunID:          runID,
			DomainVerdict:  oath.VerdictPass,
			ExecutionError: oath.NullExecutionError(),
			ObservedCases:  []oath.ObservedCase{{ID: "TestOnce", Status: oath.CasePass, TerminalCount: 1}},
		}, nil
	})
	if err != nil || rep1.Status != oath.StatusEligible || calls1.Load() != 1 {
		t.Fatalf("first run failed: rep=%+v err=%v calls=%d", rep1, err, calls1.Load())
	}

	// Second executor against the SAME PersistPath MUST observe the recorded outcome
	// without invoking fn a second time (P1-03).
	exec2, err := NewMultiGroupExecutor(MultiGroupConfig{
		ProjectID:          "proj-oath",
		MaxWorkers:         1,
		GlobalWorkerBudget: 5,
		PersistPath:        persistPath,
	})
	if err != nil {
		t.Fatalf("NewMultiGroupExecutor 2: %v", err)
	}
	var calls2 atomic.Int64
	rep2, err := exec2.Run(context.Background(), groups, func(ctx context.Context, g IndependentGroup, runID string, attempt int) (*oath.RunResult, error) {
		calls2.Add(1)
		return &oath.RunResult{
			RunID:          runID,
			DomainVerdict:  oath.VerdictFail,
			ExecutionError: oath.NullExecutionError(),
		}, nil
	})
	if err != nil {
		t.Fatalf("second run err: %v", err)
	}
	if calls2.Load() != 0 {
		t.Fatalf("duplicate request MUST NOT re-execute fn; got %d calls", calls2.Load())
	}
	if rep2.Status != oath.StatusEligible || rep2.Groups["g1"].DomainVerdict != oath.VerdictPass {
		t.Fatalf("expected recorded passing outcome observed, got %+v", rep2.Groups["g1"])
	}
}

func TestMultiGroupExecutorGlobalWorkerBudgetAndNeverRetriesDomainFailure(t *testing.T) {
	// Negative GlobalWorkerBudget rejected (P2-03).
	if _, err := NewMultiGroupExecutor(MultiGroupConfig{ProjectID: "p", GlobalWorkerBudget: -1}); err == nil {
		t.Fatal("expected negative GlobalWorkerBudget to be rejected")
	}

	groups := []IndependentGroup{
		{ID: "g-pass", Profile: "go", Purpose: "ci", EffectiveInputDigest: "d-pass", SubjectIDs: []string{"a"}},
		{ID: "g-fail", Profile: "go", Purpose: "ci", EffectiveInputDigest: "d-fail", SubjectIDs: []string{"b"}},
		{ID: "g-timeout", Profile: "go", Purpose: "ci", EffectiveInputDigest: "d-to", SubjectIDs: []string{"c"}},
	}
	exec, err := NewMultiGroupExecutor(MultiGroupConfig{
		ProjectID:            "proj-oath",
		MaxWorkers:           3,
		MaxTotalInfraRetries: 5,
		GlobalWorkerBudget:   10,
	})
	if err != nil {
		t.Fatalf("NewMultiGroupExecutor: %v", err)
	}

	report, err := exec.Run(context.Background(), groups, func(ctx context.Context, g IndependentGroup, runID string, attempt int) (*oath.RunResult, error) {
		switch g.ID {
		case "g-fail":
			return &oath.RunResult{
				RunID:          runID,
				InfraFault:     true, // Even if mislabeled, DomainVerdict==VerdictFail NEVER retries!
				DomainVerdict:  oath.VerdictFail,
				ExecutionError: oath.NullExecutionError(),
				ObservedCases:  []oath.ObservedCase{{ID: "TestBad", Status: oath.CaseFail, TerminalCount: 1}},
			}, nil
		case "g-timeout":
			return &oath.RunResult{
				RunID:          runID,
				TimedOut:       true,
				InfraFault:     true, // Timeouts are NEVER relabeled as infra faults!
				DomainVerdict:  oath.VerdictTimeout,
				ExecutionError: oath.SomeExecutionError("timeout"),
			}, nil
		default:
			return &oath.RunResult{
				RunID:          runID,
				DomainVerdict:  oath.VerdictPass,
				ExecutionError: oath.NullExecutionError(),
				ObservedCases:  []oath.ObservedCase{{ID: "TestGood", Status: oath.CasePass, TerminalCount: 1}},
			}, nil
		}
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.TotalInfraRetriesUsed != 0 {
		t.Fatalf("expected 0 retries for domain fail & timeout, got %d", report.TotalInfraRetriesUsed)
	}
	if report.Groups["g-fail"].AttemptCount != 1 || report.Groups["g-fail"].Status != oath.StatusFailed {
		t.Fatalf("domain failure must stay binding on attempt 1: %+v", report.Groups["g-fail"])
	}
	if report.Groups["g-timeout"].AttemptCount != 1 || report.Groups["g-timeout"].Status != oath.StatusInconclusive {
		t.Fatalf("timeout must stay inconclusive without retry: %+v", report.Groups["g-timeout"])
	}
}

func TestSelectiveReuseDeciderWideningEdgesAndSharedDeps(t *testing.T) {
	decider := NewSelectiveReuseDecider()
	pol := &oath.Policy{AllowSelectiveReuse: true}

	proofAC := execSHA256("proof-ac")
	proofBC := execSHA256("proof-bc")
	proofAB := execSHA256("proof-ab")

	oldDeps := DependencyGraph{
		"subj-A": {"lib-common"},
		"subj-B": {"lib-b"},
		"subj-C": {"lib-c"},
		"lib-c":  {"lib-c-leaf"},
	}
	newDeps := DependencyGraph{
		"subj-A": {"lib-common"},
		"subj-B": {"lib-b"},
		"subj-C": {"lib-c"},
		"lib-c":  {"lib-c-leaf"},
	}
	groups := []ReuseGroup{
		{ID: "A", Subjects: []string{"subj-A"}},
		{ID: "B", Subjects: []string{"subj-B"}},
		{ID: "C", Subjects: []string{"subj-C"}},
	}

	// R35: A changes; independence of B from A is UNPROVEN; C is proven independent of BOTH A and B!
	plan, err := decider.Decide(SelectiveReuseInput{
		Policy:          pol,
		OldDeps:         oldDeps,
		NewDeps:         newDeps,
		ChangedSubjects: []string{"subj-A"},
		ProvenIndependentPairs: []IndependentPair{
			{GroupA: "A", GroupB: "C", ProofDigest: proofAC},
			{GroupA: "B", GroupB: "C", ProofDigest: proofBC},
			// Note: (A, B) has empty ProofDigest -> NOT proven!
			{GroupA: "A", GroupB: "B", ProofDigest: ""},
		},
		Groups: groups,
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if !plan.Decisions["A"].MustRecheck || !plan.Decisions["B"].MustRecheck {
		t.Fatalf("R35 violation: both A and B must be rechecked when independence is unproven, got %+v", plan.Decisions)
	}
	if !plan.Decisions["C"].CanReuse || plan.Decisions["C"].MustRecheck {
		t.Fatalf("expected proven-independent unchanged group C to be reusable, got %+v", plan.Decisions["C"])
	}

	// Non-64-hex ProofDigest MUST be rejected (P1-04).
	planBadProof, err := decider.Decide(SelectiveReuseInput{
		Policy:          pol,
		OldDeps:         oldDeps,
		NewDeps:         newDeps,
		ChangedSubjects: []string{"subj-A"},
		ProvenIndependentPairs: []IndependentPair{
			{GroupA: "A", GroupB: "C", ProofDigest: "not-a-hex-digest"},
		},
		Groups: groups,
	})
	if err != nil || !planBadProof.Decisions["C"].MustRecheck {
		t.Fatalf("expected non-64-hex ProofDigest to be ignored (forcing recheck of C), got %+v err=%v", planBadProof, err)
	}

	// NUL byte in group ID MUST be rejected (P2-03).
	if _, err := decider.Decide(SelectiveReuseInput{
		Policy: pol,
		Groups: []ReuseGroup{{ID: "bad\x00id", Subjects: []string{"s"}}},
	}); err == nil {
		t.Fatal("expected NUL byte in group ID to be rejected")
	}

	// Diamond/mutual edge mutation with IDENTICAL reachable node set MUST trigger recheck (P1-04)!
	diamondOld := DependencyGraph{
		"S": {"X", "Y"},
		"X": {"Y"},
	}
	diamondNew := DependencyGraph{
		"S": {"X", "Y"},
		"Y": {"X"},
	}
	planEdge, err := decider.Decide(SelectiveReuseInput{
		Policy:  pol,
		OldDeps: diamondOld,
		NewDeps: diamondNew,
		Groups:  []ReuseGroup{{ID: "D", Subjects: []string{"S"}}},
	})
	if err != nil || !planEdge.Decisions["D"].MustRecheck {
		t.Fatalf("expected diamond edge reversal to force recheck even with identical node set, got %+v err=%v", planEdge, err)
	}

	// IndependentPair between two groups sharing a transitive dependency MUST NOT be honored (P1-04)!
	sharedDeps := DependencyGraph{
		"s1": {"shared-lib"},
		"s2": {"shared-lib"},
	}
	planShared, err := decider.Decide(SelectiveReuseInput{
		Policy:          pol,
		OldDeps:         sharedDeps,
		NewDeps:         sharedDeps,
		ChangedSubjects: []string{"s1"},
		ProvenIndependentPairs: []IndependentPair{
			{GroupA: "G1", GroupB: "G2", ProofDigest: execSHA256("fake-proof-shared")},
		},
		Groups: []ReuseGroup{
			{ID: "G1", Subjects: []string{"s1"}},
			{ID: "G2", Subjects: []string{"s2"}},
		},
	})
	if err != nil || !planShared.Decisions["G2"].MustRecheck {
		t.Fatalf("expected shared transitive dep to override claimed IndependentPair, got %+v err=%v", planShared, err)
	}

	// R05: Transitive dependency edge change on C invalidates C even when subj-C itself is unchanged.
	mutatedDeps := DependencyGraph{
		"subj-A": {"lib-common"},
		"subj-B": {"lib-b"},
		"subj-C": {"lib-c"},
		"lib-c":  {"lib-c-leaf-v2"},
	}
	plan2, err := decider.Decide(SelectiveReuseInput{
		Policy:  pol,
		OldDeps: oldDeps,
		NewDeps: mutatedDeps,
		ProvenIndependentPairs: []IndependentPair{
			{GroupA: "A", GroupB: "C", ProofDigest: proofAC},
			{GroupA: "B", GroupB: "C", ProofDigest: proofBC},
			{GroupA: "A", GroupB: "B", ProofDigest: proofAB},
		},
		Groups: groups,
	})
	if err != nil {
		t.Fatalf("Decide dep change: %v", err)
	}
	if !plan2.Decisions["C"].MustRecheck {
		t.Fatalf("expected C to require recheck on transitive dependency change, got %+v", plan2.Decisions["C"])
	}
	if !plan2.Decisions["A"].CanReuse || !plan2.Decisions["B"].CanReuse {
		t.Fatalf("expected proven-independent unchanged groups A and B to remain reusable, got %+v", plan2.Decisions)
	}

	// Policy with AllowSelectiveReuse == false rechecks ALL groups.
	planDisabled, err := decider.Decide(SelectiveReuseInput{
		Policy:          &oath.Policy{AllowSelectiveReuse: false},
		OldDeps:         oldDeps,
		NewDeps:         newDeps,
		ChangedSubjects: []string{"subj-A"},
		Groups:          groups,
	})
	if err != nil || len(planDisabled.RecheckGroups) != 3 || len(planDisabled.ReusableGroups) != 0 {
		t.Fatalf("expected all groups rechecked when selective reuse disabled, got %+v err=%v", planDisabled, err)
	}
}
