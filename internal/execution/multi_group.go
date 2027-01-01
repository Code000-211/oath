// Package execution implements Phase 4 multi-group partial retry orchestration
// (R34) and conservative selective-reuse planning (R35, R05, R11, R17).
package execution

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

// defaultGlobalWorkerBudget provides a finite non-zero default when callers
// omit MultiGroupConfig.GlobalWorkerBudget.
const defaultGlobalWorkerBudget = 1024

// IndependentGroup declares one independent execution group for R34.
type IndependentGroup struct {
	ID                   string
	Profile              string
	Purpose              string
	EffectiveInputDigest string
	SubjectIDs           []string
	Dependencies         []string
}

// AttemptRecord preserves the complete, closed record of one whole-group attempt.
type AttemptRecord struct {
	RunID            string
	AttemptNumber    int
	State            runner.AttemptState
	InfraFault       bool
	InfraFaultReason string
	DomainVerdict    oath.DomainVerdict
	ObservedCases    []oath.ObservedCase
	ExecutionError   oath.NullableError
}

// GroupExecOutcome summarizes the authoritative execution outcome for one group.
// Partial results are NEVER stitched across attempts: ObservedCases always comes
// strictly from FinalAttempt.
type GroupExecOutcome struct {
	GroupID        string
	AttemptCount   int
	Attempts       []AttemptRecord
	FinalAttempt   *AttemptRecord
	Status         oath.GateStatus
	ReasonCode     string
	DomainVerdict  oath.DomainVerdict
	ObservedCases  []oath.ObservedCase
	ExecutionError oath.NullableError
	Retried        bool
}

// MultiGroupConfig configures shared global budgets for MultiGroupExecutor.
type MultiGroupConfig struct {
	ProjectID            string
	MaxWorkers           int
	MaxTotalInfraRetries int
	MaxRetriesPerGroup   int
	GlobalWorkerBudget   int
	PersistPath          string
}

// MultiGroupReport aggregates outcomes across all predeclared independent groups.
type MultiGroupReport struct {
	Groups                map[string]*GroupExecOutcome
	RetainedGroups        []string
	RetriedGroups         []string
	FailedGroups          []string
	InconclusiveGroups    []string
	TotalInfraRetriesUsed int
	TotalAttemptsExecuted int
	AllPassed             bool
	Status                oath.GateStatus
	ReasonCode            string
}

// GroupRunnerFunc executes one full group attempt and returns its RunResult.
type GroupRunnerFunc func(ctx context.Context, group IndependentGroup, runID string, attempt int) (*oath.RunResult, error)

// MultiGroupExecutor orchestrates N predeclared independent groups within one
// shared global resource budget (R34).
type MultiGroupExecutor struct {
	cfg       MultiGroupConfig
	scheduler *runner.GroupScheduler
}

// NewMultiGroupExecutor constructs a MultiGroupExecutor backed by runner.GroupScheduler.
func NewMultiGroupExecutor(cfg MultiGroupConfig) (*MultiGroupExecutor, error) {
	if cfg.ProjectID == "" {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution,
			"project_id is required for MultiGroupExecutor", false, nil)
	}
	if cfg.MaxWorkers < 1 {
		cfg.MaxWorkers = 1
	}
	if cfg.MaxTotalInfraRetries < 0 {
		cfg.MaxTotalInfraRetries = 0
	}
	if cfg.MaxRetriesPerGroup < 0 {
		cfg.MaxRetriesPerGroup = 0
	}
	if cfg.GlobalWorkerBudget < 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"global_worker_budget must not be negative", false, nil)
	}
	if cfg.GlobalWorkerBudget == 0 {
		cfg.GlobalWorkerBudget = defaultGlobalWorkerBudget
	}

	var (
		sched *runner.GroupScheduler
		err   error
	)
	perGroup := cfg.MaxRetriesPerGroup
	if perGroup == 0 {
		perGroup = cfg.MaxTotalInfraRetries
	}
	if cfg.PersistPath != "" {
		sched, err = runner.NewPersistentGroupScheduler(cfg.PersistPath, perGroup, cfg.GlobalWorkerBudget)
		if err != nil {
			return nil, err
		}
	} else {
		sched = runner.NewGroupScheduler(perGroup, cfg.GlobalWorkerBudget)
	}
	return &MultiGroupExecutor{
		cfg:       cfg,
		scheduler: sched,
	}, nil
}

// Run executes every predeclared group concurrently within cfg.MaxWorkers.
// When a group encounters a proven transient infrastructure fault, that failed
// attempt is closed and preserved, and ONLY that group is repeated in full
// (never stitching partial results across attempts) within cfg.MaxTotalInfraRetries.
// Genuine domain failures are NEVER retried and remain binding.
// Duplicate requests (e.g., against a persistent scheduler) observe the recorded
// authoritative outcome WITHOUT re-executing fn.
func (e *MultiGroupExecutor) Run(ctx context.Context, groups []IndependentGroup, fn GroupRunnerFunc) (*MultiGroupReport, error) {
	if len(groups) == 0 {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonZeroTestSuite,
			"at least one independent group is required", false, nil)
	}
	if fn == nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution,
			"group runner callback must not be nil", false, nil)
	}
	seenIDs := make(map[string]bool, len(groups))
	for _, g := range groups {
		if g.ID == "" || g.EffectiveInputDigest == "" {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution,
				"every independent group requires non-empty ID and EffectiveInputDigest", false, nil)
		}
		if seenIDs[g.ID] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateTerminalEvent,
				fmt.Sprintf("duplicate independent group ID %q", g.ID), false, nil)
		}
		seenIDs[g.ID] = true
	}

	sem := make(chan struct{}, e.cfg.MaxWorkers)
	var (
		mu            sync.Mutex
		globalRetries atomic.Int64
		totalAttempts atomic.Int64
		outcomes      = make(map[string]*GroupExecOutcome, len(groups))
		wg            sync.WaitGroup
		perGroupMax   = e.cfg.MaxRetriesPerGroup
	)
	if perGroupMax == 0 {
		perGroupMax = e.cfg.MaxTotalInfraRetries
	}

	for _, g := range groups {
		wg.Add(1)
		group := g
		go func() {
			defer wg.Done()
			outcome := e.runOneGroup(ctx, group, sem, perGroupMax, &globalRetries, &totalAttempts, fn)
			mu.Lock()
			outcomes[group.ID] = outcome
			mu.Unlock()
		}()
	}
	wg.Wait()

	report := &MultiGroupReport{
		Groups:                outcomes,
		TotalInfraRetriesUsed: int(globalRetries.Load()),
		TotalAttemptsExecuted: int(totalAttempts.Load()),
		AllPassed:             true,
		Status:                oath.StatusEligible,
		ReasonCode:            oath.ReasonOK,
	}

	groupIDs := make([]string, 0, len(outcomes))
	for id := range outcomes {
		groupIDs = append(groupIDs, id)
	}
	sort.Strings(groupIDs)

	for _, id := range groupIDs {
		oc := outcomes[id]
		if oc.Retried {
			report.RetriedGroups = append(report.RetriedGroups, id)
		}
		switch oc.Status {
		case oath.StatusEligible:
			if !oc.Retried {
				report.RetainedGroups = append(report.RetainedGroups, id)
			}
		case oath.StatusFailed:
			report.AllPassed = false
			report.FailedGroups = append(report.FailedGroups, id)
		default:
			report.AllPassed = false
			report.InconclusiveGroups = append(report.InconclusiveGroups, id)
		}
	}

	if len(report.FailedGroups) > 0 {
		report.Status = oath.StatusFailed
		report.ReasonCode = oath.ReasonRequiredCaseFailed
	} else if len(report.InconclusiveGroups) > 0 {
		report.Status = oath.StatusInconclusive
		report.ReasonCode = oath.ReasonInfraFault
		for _, id := range report.InconclusiveGroups {
			if outcomes[id].ReasonCode != "" {
				report.ReasonCode = outcomes[id].ReasonCode
				break
			}
		}
	}

	return report, nil
}

func (e *MultiGroupExecutor) runOneGroup(
	ctx context.Context,
	g IndependentGroup,
	sem chan struct{},
	perGroupMax int,
	globalRetries *atomic.Int64,
	totalAttempts *atomic.Int64,
	fn GroupRunnerFunc,
) *GroupExecOutcome {
	key := runner.GroupKey{
		ProjectID:            e.cfg.ProjectID,
		EffectiveInputDigest: g.EffectiveInputDigest,
		Profile:              g.Profile,
		Purpose:              g.Purpose,
		Group:                g.ID,
	}
	out := &GroupExecOutcome{
		GroupID:        g.ID,
		Status:         oath.StatusInconclusive,
		ReasonCode:     oath.ReasonIncompleteExecution,
		DomainVerdict:  oath.VerdictUnknown,
		ExecutionError: oath.SomeExecutionError("not_executed"),
	}

	attemptNum := 1
	runID := fmt.Sprintf("%s-a%d", g.ID, attemptNum)
	plannedRunID, dup, err := e.scheduler.Plan(key, runID, "multi-group-executor")
	if err != nil {
		out.Status = oath.StatusFailed
		out.ReasonCode = oath.ReasonRequiredCaseFailed
		out.ExecutionError = oath.SomeExecutionError(err.Error())
		if ge, ok := err.(*oath.GateError); ok {
			out.Status = ge.Status
			out.ReasonCode = ge.ReasonCode
		}
		return out
	}
	// Duplicate request: observe the registered/authoritative outcome WITHOUT re-executing fn.
	if dup {
		return e.observeExistingOutcome(key, g.ID, plannedRunID)
	}

	retriesUsed := 0
	for {
		// Acquire shared worker slot respecting context cancellation.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			out.Status = oath.StatusInconclusive
			out.ReasonCode = oath.ReasonIncompleteExecution
			out.ExecutionError = oath.SomeExecutionError("context_cancelled")
			return out
		}

		totalAttempts.Add(1)
		res, runErr := fn(ctx, g, runID, attemptNum)
		<-sem

		if runErr != nil && res == nil {
			res = &oath.RunResult{
				RunID:          runID,
				InfraFault:     false,
				DomainVerdict:  oath.VerdictUnknown,
				ExecutionError: oath.SomeExecutionError(runErr.Error()),
			}
		}
		if res == nil {
			res = &oath.RunResult{
				RunID:          runID,
				DomainVerdict:  oath.VerdictUnknown,
				ExecutionError: oath.SomeExecutionError("nil_run_result"),
			}
		}
		res.RunID = runID

		if compErr := e.scheduler.CompleteAttempt(key, runID, res); compErr != nil {
			out.Status = oath.StatusInconclusive
			out.ReasonCode = oath.ReasonAuthoritativeConflict
			out.DomainVerdict = oath.VerdictUnknown
			out.ObservedCases = nil
			out.ExecutionError = oath.SomeExecutionError(compErr.Error())
			if ge, ok := compErr.(*oath.GateError); ok {
				out.Status = ge.Status
				out.ReasonCode = ge.ReasonCode
			}
			return out
		}

		snap, _ := e.scheduler.Snapshot(key)
		state := runner.AttemptInconclusive
		authRes := res
		if snap != nil {
			for _, a := range snap.Attempts {
				if a.RunID == runID {
					state = a.State
					if a.Result != nil {
						authRes = a.Result
					}
					break
				}
			}
		}

		rec := AttemptRecord{
			RunID:            runID,
			AttemptNumber:    attemptNum,
			State:            state,
			InfraFault:       authRes.InfraFault,
			InfraFaultReason: authRes.InfraFaultReason,
			DomainVerdict:    authRes.DomainVerdict,
			ObservedCases:    cloneObservedCases(authRes.ObservedCases),
			ExecutionError:   authRes.ExecutionError,
		}
		out.Attempts = append(out.Attempts, rec)
		out.AttemptCount = len(out.Attempts)
		last := out.Attempts[len(out.Attempts)-1]
		out.FinalAttempt = &last
		out.DomainVerdict = authRes.DomainVerdict
		// NEVER stitch partial results across attempts: ObservedCases always comes strictly from FinalAttempt.
		out.ObservedCases = cloneObservedCases(authRes.ObservedCases)
		out.ExecutionError = authRes.ExecutionError

		switch state {
		case runner.AttemptSucceeded:
			out.Status = oath.StatusEligible
			out.ReasonCode = oath.ReasonOK
			return out

		case runner.AttemptDomainFailed:
			// Genuine domain failures are NEVER retried as infrastructure faults.
			out.Status = oath.StatusFailed
			out.ReasonCode = oath.ReasonRequiredCaseFailed
			return out

		case runner.AttemptInfraFailed:
			// Retry ONLY proven transient infrastructure faults within shared global budget.
			if retriesUsed >= perGroupMax || !reserveGlobalRetry(globalRetries, int64(e.cfg.MaxTotalInfraRetries)) {
				out.Status = oath.StatusInconclusive
				out.ReasonCode = oath.ReasonInfraFault
				return out
			}
			nextAttempt := attemptNum + 1
			nextRunID := fmt.Sprintf("%s-a%d", g.ID, nextAttempt)
			if err := e.scheduler.RetryInfraFault(key, runID, nextRunID, "multi-group-executor"); err != nil {
				globalRetries.Add(-1)
				out.Status = oath.StatusInconclusive
				out.ReasonCode = oath.ReasonInfraFault
				return out
			}
			// Reflect authoritative scheduler state: failed attempt is now superseded.
			out.Attempts[len(out.Attempts)-1].State = runner.AttemptSuperseded
			out.Retried = true
			retriesUsed++
			attemptNum = nextAttempt
			runID = nextRunID
			continue

		default:
			// Timeouts and unknown/incomplete executions are never retried as infra faults.
			out.Status = oath.StatusInconclusive
			out.ReasonCode = oath.ReasonIncompleteExecution
			return out
		}
	}
}

func (e *MultiGroupExecutor) observeExistingOutcome(key runner.GroupKey, groupID, plannedRunID string) *GroupExecOutcome {
	out := &GroupExecOutcome{
		GroupID:        groupID,
		Status:         oath.StatusInconclusive,
		ReasonCode:     oath.ReasonIncompleteExecution,
		DomainVerdict:  oath.VerdictUnknown,
		ExecutionError: oath.SomeExecutionError("duplicate_observed"),
	}
	snap, ok := e.scheduler.Snapshot(key)
	if !ok || snap == nil {
		return out
	}

	var target *runner.ExecutionAttempt
	for _, a := range snap.Attempts {
		rec := AttemptRecord{
			RunID:         a.RunID,
			AttemptNumber: a.AttemptNumber,
			State:         a.State,
		}
		if a.Result != nil {
			rec.InfraFault = a.Result.InfraFault
			rec.InfraFaultReason = a.Result.InfraFaultReason
			rec.DomainVerdict = a.Result.DomainVerdict
			rec.ObservedCases = cloneObservedCases(a.Result.ObservedCases)
			rec.ExecutionError = a.Result.ExecutionError
		}
		out.Attempts = append(out.Attempts, rec)
		if a.RunID == plannedRunID {
			target = a
		}
	}
	if target == nil && snap.ActiveRunID != "" {
		for _, a := range snap.Attempts {
			if a.RunID == snap.ActiveRunID {
				target = a
				break
			}
		}
	}
	out.AttemptCount = len(out.Attempts)
	if out.AttemptCount > 1 {
		out.Retried = true
	}
	if target == nil {
		return out
	}
	for i := range out.Attempts {
		if out.Attempts[i].RunID == target.RunID {
			last := out.Attempts[i]
			out.FinalAttempt = &last
			out.DomainVerdict = last.DomainVerdict
			out.ObservedCases = cloneObservedCases(last.ObservedCases)
			out.ExecutionError = last.ExecutionError
			break
		}
	}
	switch target.State {
	case runner.AttemptSucceeded:
		out.Status = oath.StatusEligible
		out.ReasonCode = oath.ReasonOK
	case runner.AttemptDomainFailed:
		out.Status = oath.StatusFailed
		out.ReasonCode = oath.ReasonRequiredCaseFailed
	case runner.AttemptInfraFailed:
		out.Status = oath.StatusInconclusive
		out.ReasonCode = oath.ReasonInfraFault
	case runner.AttemptFrozenConflict:
		out.Status = oath.StatusInconclusive
		out.ReasonCode = oath.ReasonAuthoritativeConflict
	default:
		out.Status = oath.StatusInconclusive
		out.ReasonCode = oath.ReasonIncompleteExecution
	}
	return out
}

func reserveGlobalRetry(counter *atomic.Int64, limit int64) bool {
	for {
		cur := counter.Load()
		if cur >= limit {
			return false
		}
		if counter.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func cloneObservedCases(in []oath.ObservedCase) []oath.ObservedCase {
	if len(in) == 0 {
		return nil
	}
	cp := make([]oath.ObservedCase, len(in))
	copy(cp, in)
	return cp
}
