package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	defaultHistoryLimit = 50
	maxHistoryLimit     = 1000
)

type historyPersistentFailure struct {
	ProjectID            string   `json:"project_id"`
	EffectiveInputDigest string   `json:"effective_input_digest"`
	OriginatingRunID     string   `json:"originating_run_id"`
	RelatedRunIDs        []string `json:"related_run_ids,omitempty"`
	DigestVersion        int      `json:"digest_version,omitempty"`
	OriginatingCommit    string   `json:"originating_commit,omitempty"`
	MigratedFromDigest   string   `json:"migrated_from_digest,omitempty"`
}

// historyAttemptSummary carries strictly bounded, non-sensitive execution attempt
// metadata (R44, R52): RawStdout, RawStderr, raw InfraFaultReason, and raw case
// diagnostics are NEVER emitted by `oath history`.
type historyAttemptSummary struct {
	RunID         string              `json:"run_id"`
	AttemptNumber int                 `json:"attempt_number"`
	Owner         string              `json:"owner,omitempty"`
	State         runner.AttemptState `json:"state"`
	DomainVerdict oath.DomainVerdict  `json:"domain_verdict,omitempty"`
	TimedOut      bool                `json:"timed_out,omitempty"`
	InfraFault    bool                `json:"infra_fault,omitempty"`
}

type historySchedulerGroup struct {
	ProjectID            string                  `json:"project_id"`
	EffectiveInputDigest string                  `json:"effective_input_digest"`
	Profile              string                  `json:"profile,omitempty"`
	Purpose              string                  `json:"purpose,omitempty"`
	Group                string                  `json:"group,omitempty"`
	ActiveRunID          string                  `json:"active_run_id,omitempty"`
	Frozen               bool                    `json:"frozen,omitempty"`
	FreezeReason         string                  `json:"freeze_reason,omitempty"`
	PersistentDomainFail bool                    `json:"persistent_domain_fail,omitempty"`
	AuthoritativeVerdict oath.DomainVerdict      `json:"authoritative_verdict,omitempty"`
	InfraRetriesUsed     int                     `json:"infra_retries_used,omitempty"`
	Attempts             []historyAttemptSummary `json:"attempts,omitempty"`
}

type historySummary struct {
	Scope              string                     `json:"scope"`
	Status             oath.GateStatus            `json:"status"`
	Reason             string                     `json:"reason"`
	TotalEvaluations   int                        `json:"total_evaluations"`
	Returned           int                        `json:"returned"`
	Truncated          bool                       `json:"truncated,omitempty"`
	Evaluations        []oath.GateEvaluation      `json:"evaluations"`
	PersistentFailures []historyPersistentFailure `json:"persistent_failures,omitempty"`
	SchedulerGroups    []historySchedulerGroup    `json:"scheduler_groups,omitempty"`
}

// cmdHistory implements strictly read-only inspection of durable R43 blocked
// GateEvaluation history (--binding-store) and R44 persistent domain failures
// (--scheduler-state). It invokes zero Git processes, performs zero writes,
// creates zero lock files, and never reads raw R52 audit blobs.
func cmdHistory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	bindingStorePath := fs.String("binding-store", "", "durable BindingStore JSON path to inspect R43 evaluation history")
	schedulerStatePath := fs.String("scheduler-state", "", "persistent GroupScheduler JSON path to inspect R44 persistent domain failures")
	refFilter := fs.String("ref", "", "filter evaluations by exact target_ref")
	baseFilter := fs.String("base", "", "filter evaluations by exact base_commit")
	candFilter := fs.String("candidate", "", "filter evaluations by exact candidate_commit")
	statusFilter := fs.String("status", "", "filter evaluations by exact status (failed, review_required, stale, inconclusive, policy_violation)")
	limitFlag := fs.Int("limit", defaultHistoryLimit, "maximum number of most recent evaluations to return (1..1000)")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}
	if fs.NArg() > 0 {
		logDiag(stderr, *quiet, "history rejects positional arguments: %v", fs.Args())
		return emitHistoryError(*jsonOut, *quiet, stdout, stderr, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
	}
	if *limitFlag <= 0 || *limitFlag > maxHistoryLimit {
		logDiag(stderr, *quiet, "--limit must be between 1 and %d, got %d", maxHistoryLimit, *limitFlag)
		return emitHistoryError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema)
	}

	bsPath := strings.TrimSpace(*bindingStorePath)
	schedPath := strings.TrimSpace(*schedulerStatePath)
	if bsPath == "" && schedPath == "" {
		logDiag(stderr, *quiet, "at least one of --binding-store or --scheduler-state is required")
		return emitHistoryError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema)
	}

	refWant := strings.TrimSpace(*refFilter)
	baseWant := strings.TrimSpace(*baseFilter)
	candWant := strings.TrimSpace(*candFilter)
	statusWant := strings.TrimSpace(*statusFilter)

	summary := historySummary{
		Scope:       "history",
		Status:      oath.StatusEligible,
		Reason:      oath.ReasonOK,
		Evaluations: []oath.GateEvaluation{},
	}

	if bsPath != "" {
		allEvals, _, err := publish.LoadBindingStoreSnapshot(bsPath)
		if err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "read --binding-store %q: %v", bsPath, err)
			return emitHistoryError(*jsonOut, *quiet, stdout, stderr, st, rc)
		}
		filtered := make([]oath.GateEvaluation, 0, len(allEvals))
		for _, ev := range allEvals {
			if refWant != "" && ev.TargetRef != refWant {
				continue
			}
			if baseWant != "" && ev.BaseCommit != baseWant {
				continue
			}
			if candWant != "" && ev.CandidateCommit != candWant {
				continue
			}
			if statusWant != "" && string(ev.Status) != statusWant {
				continue
			}
			filtered = append(filtered, ev)
		}
		summary.TotalEvaluations = len(filtered)
		if len(filtered) > *limitFlag {
			summary.Truncated = true
			filtered = filtered[len(filtered)-*limitFlag:]
		}
		summary.Returned = len(filtered)
		summary.Evaluations = filtered
	}

	if schedPath != "" {
		records, pfs, err := runner.LoadSchedulerSnapshot(schedPath)
		if err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "read --scheduler-state %q: %v", schedPath, err)
			return emitHistoryError(*jsonOut, *quiet, stdout, stderr, st, rc)
		}

		for _, pf := range pfs {
			summary.PersistentFailures = append(summary.PersistentFailures, historyPersistentFailure{
				ProjectID:            pf.ProjectID,
				EffectiveInputDigest: pf.EffectiveInputDigest,
				OriginatingRunID:     pf.OriginatingRunID,
				RelatedRunIDs:        append([]string(nil), pf.RelatedRunIDs...),
				DigestVersion:        pf.DigestVersion,
				OriginatingCommit:    pf.OriginatingCommit,
				MigratedFromDigest:   pf.MigratedFromDigest,
			})
		}

		for _, rec := range records {
			if rec == nil {
				continue
			}
			freezeReason := ""
			if rec.FreezeReason != "" {
				freezeReason = oath.SafeReasonCode(rec.FreezeReason)
			}
			attempts := make([]historyAttemptSummary, 0, len(rec.Attempts))
			for _, a := range rec.Attempts {
				if a == nil {
					continue
				}
				as := historyAttemptSummary{
					RunID:         a.RunID,
					AttemptNumber: a.AttemptNumber,
					Owner:         a.Owner,
					State:         a.State,
				}
				if a.Result != nil {
					as.DomainVerdict = a.Result.DomainVerdict
					as.TimedOut = a.Result.TimedOut
					as.InfraFault = a.Result.InfraFault
				}
				attempts = append(attempts, as)
			}
			summary.SchedulerGroups = append(summary.SchedulerGroups, historySchedulerGroup{
				ProjectID:            rec.Key.ProjectID,
				EffectiveInputDigest: rec.Key.EffectiveInputDigest,
				Profile:              rec.Key.Profile,
				Purpose:              rec.Key.Purpose,
				Group:                rec.Key.Group,
				ActiveRunID:          rec.ActiveRunID,
				Frozen:               rec.Frozen,
				FreezeReason:         freezeReason,
				PersistentDomainFail: rec.PersistentDomainFail,
				AuthoritativeVerdict: rec.AuthoritativeVerdict,
				InfraRetriesUsed:     rec.InfraRetriesUsed,
				Attempts:             attempts,
			})
		}
	}

	if *jsonOut {
		if err := emitJSON(stdout, summary); err != nil {
			logDiag(stderr, *quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
		return int(oath.ExitSuccess)
	}
	if !*quiet {
		fmt.Fprintf(stdout, "history: evaluations=%d/%d persistent_failures=%d scheduler_groups=%d\n",
			summary.Returned, summary.TotalEvaluations, len(summary.PersistentFailures), len(summary.SchedulerGroups))
		for _, ev := range summary.Evaluations {
			baseShort := shortHex(ev.BaseCommit, 12)
			candShort := shortHex(ev.CandidateCommit, 12)
			line := fmt.Sprintf("  %s  status=%s reason=%s ref=%s %s..%s findings=%d",
				ev.EvaluatedAt.UTC().Format("2006-01-02T15:04:05Z"),
				ev.Status, ev.ReasonCode, ev.TargetRef, baseShort, candShort, len(ev.Findings))
			if ev.AuditRecordDigest != "" {
				line += " audit=" + shortHex(ev.AuditRecordDigest, 12)
			}
			fmt.Fprintln(stdout, line)
		}
		for _, pf := range summary.PersistentFailures {
			fmt.Fprintf(stdout, "  persistent_failure project=%s input=%s run=%s\n",
				pf.ProjectID, shortHex(pf.EffectiveInputDigest, 12), pf.OriginatingRunID)
		}
	}
	return int(oath.ExitSuccess)
}

func emitHistoryError(jsonOut, quiet bool, stdout, stderr io.Writer, status oath.GateStatus, reason string) int {
	safeReason := oath.SafeReasonCode(reason)
	if jsonOut {
		_ = emitJSON(stdout, historySummary{
			Scope:       "history",
			Status:      status,
			Reason:      safeReason,
			Evaluations: []oath.GateEvaluation{},
		})
	} else if !quiet {
		fmt.Fprintf(stdout, "history: status=%s reason=%s\n", status, safeReason)
	}
	return int(oath.ExitCodeForStatus(status))
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
