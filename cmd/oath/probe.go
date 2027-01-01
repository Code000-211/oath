package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/pkg/oath"
)

type probeSummary struct {
	Scope                 string              `json:"scope"`
	Mode                  oath.DeploymentMode `json:"mode"`
	Status                oath.GateStatus     `json:"status"`
	Reason                string              `json:"reason"`
	Retryable             bool                `json:"retryable"`
	Qualified             bool                `json:"qualified"`
	TargetRef             string              `json:"target_ref"`
	BaseCommit            string              `json:"base_commit,omitempty"`
	GitVersion            string              `json:"git_version,omitempty"`
	GitMeetsMinimum       bool                `json:"git_meets_minimum"`
	SupportsMergeTree     bool                `json:"supports_merge_tree"`
	SupportsAtomicPush    bool                `json:"supports_atomic_push"`
	SoleParentEnforceable bool                `json:"sole_parent_enforceable"`
	CompetingWritePaths   []string            `json:"competing_write_paths,omitempty"`
	Blockers              []string            `json:"blockers,omitempty"`
}

func cmdProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	repoDir := fs.String("repo", ".", "path to Git repository")
	targetRef := fs.String("ref", defaultTargetRef, "target protected ref to probe")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}

	ctx := context.Background()
	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		logDiag(stderr, *quiet, "open repo: %v", err)
		sum := probeSummary{
			Scope:     "probe",
			Mode:      oath.ModeObserve,
			Status:    oath.StatusInconclusive,
			Reason:    oath.ReasonInfraFault,
			TargetRef: *targetRef,
			Blockers:  []string{err.Error()},
		}
		if *jsonOut {
			_ = emitJSON(stdout, sum)
		}
		return int(oath.ExitIncomplete)
	}

	pub := publish.NewPublisher(gp, nil, 0)
	qual, err := pub.QualifySetup(ctx, *targetRef, nil, false)
	if err != nil && (qual == nil || qual.Probe == nil) {
		logDiag(stderr, *quiet, "probe failed: %v", err)
		sum := probeSummary{
			Scope:     "probe",
			Mode:      oath.ModeObserve,
			Status:    oath.StatusInconclusive,
			Reason:    oath.ReasonInfraFault,
			Retryable: true,
			TargetRef: *targetRef,
		}
		if qual != nil {
			sum.Blockers = qual.Blockers
			sum.Reason = oath.SafeReasonCode(qual.ReasonCode)
		}
		if *jsonOut {
			_ = emitJSON(stdout, sum)
		}
		return int(oath.ExitIncomplete)
	}

	status := oath.StatusEligible
	reason := oath.ReasonOK
	if qual.Probe == nil || !qual.Probe.GitMeetsMinimum {
		status = oath.StatusInconclusive
		reason = oath.ReasonWriterNotQualified
	}
	sum := probeSummary{
		Scope:           "probe",
		Mode:            qual.RecommendedMode,
		Status:          status,
		Reason:          reason,
		Qualified:       qual.Qualified,
		TargetRef:       qual.TargetRef,
		Blockers:        qual.Blockers,
	}
	if qual.Probe != nil {
		sum.BaseCommit = qual.Probe.BaseCommit
		sum.GitVersion = qual.Probe.GitVersion
		sum.GitMeetsMinimum = qual.Probe.GitMeetsMinimum
		sum.SupportsMergeTree = qual.Probe.SupportsMergeTree
		sum.SupportsAtomicPush = qual.Probe.SupportsAtomicPush
		sum.SoleParentEnforceable = qual.Probe.SoleParentEnforceable
		sum.CompetingWritePaths = qual.Probe.CompetingWritePaths
	}

	if *jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, *quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !*quiet {
		fmt.Fprintf(stdout, "probe: target=%s git=%s meets_min=%v recommended_mode=%s qualified=%v\n",
			sum.TargetRef, sum.GitVersion, sum.GitMeetsMinimum, sum.Mode, sum.Qualified)
		for _, b := range sum.Blockers {
			fmt.Fprintf(stdout, "  blocker: %s\n", b)
		}
	}
	return int(oath.ExitCodeForStatus(status))
}
