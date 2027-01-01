package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/attempt"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/pkg/oath"
)

type attemptSummary struct {
	Scope        string                   `json:"scope"`
	Action       string                   `json:"action"`
	Status       oath.GateStatus          `json:"status"`
	Reason       string                   `json:"reason"`
	Retryable    bool                     `json:"retryable"`
	Workspace    string                   `json:"workspace,omitempty"`
	BaseCommit   string                   `json:"base_commit,omitempty"`
	IndexPath    string                   `json:"index_path,omitempty"`
	Count        int                      `json:"count,omitempty"`
	RebuiltCount int                      `json:"rebuilt_count,omitempty"`
	Checkpoint   *attempt.CheckpointRecord `json:"checkpoint,omitempty"`
	Checkpoints  []attempt.CheckpointRecord `json:"checkpoints,omitempty"`
}

func cmdAttempt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("attempt", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	repoDir := fs.String("repo", ".", "path to Git repository")
	baseRev := fs.String("base", "", "base commit/rev for checkpoint capture (defaults to HEAD)")
	workspace := fs.String("workspace", "", "workspace name (defaults to default for capture)")
	indexPath := fs.String("index", "", "optional path to rebuildable DerivedIndex JSON")
	rebuild := fs.Bool("rebuild", false, "rebuild DerivedIndex strictly from Git refs/oath/attempts/...")
	list := fs.Bool("list", false, "list checkpoints from Git refs/oath/attempts/...")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}
	if len(fs.Args()) > 0 {
		logDiag(stderr, *quiet, "unexpected positional arguments: %v", fs.Args())
		return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
			Scope:  "attempt",
			Action: "invalid",
			Status: oath.StatusPolicyViolation,
			Reason: oath.ReasonPolicyViolation,
		})
	}

	if *rebuild && *list {
		logDiag(stderr, *quiet, "specify at most one of --rebuild or --list")
		return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
			Scope:  "attempt",
			Action: "invalid",
			Status: oath.StatusInconclusive,
			Reason: oath.ReasonInvalidSignatureOrSchema,
		})
	}

	action := "capture"
	if *rebuild {
		action = "rebuild"
	} else if *list {
		action = "list"
	}

	ctx := context.Background()
	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		logDiag(stderr, *quiet, "open repo: %v", err)
		return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
			Scope:     "attempt",
			Action:    action,
			Status:    oath.StatusInconclusive,
			Reason:    oath.ReasonInfraFault,
			Retryable: true,
		})
	}

	var idx *attempt.DerivedIndex
	if strings.TrimSpace(*indexPath) != "" {
		idx, err = attempt.NewDerivedIndex(*indexPath, 5*time.Second)
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "open derived index %q: %v", *indexPath, err)
			return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
				Scope:     "attempt",
				Action:    action,
				Status:    st,
				Reason:    rc,
				Retryable: retry,
				IndexPath: *indexPath,
			})
		}
		defer idx.Close()
	}

	mgr, err := attempt.NewCheckpointManager(gp.RepoRoot(), idx)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, *quiet, "open checkpoint manager: %v", err)
		return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
			Scope:     "attempt",
			Action:    action,
			Status:    st,
			Reason:    rc,
			Retryable: retry,
			IndexPath: *indexPath,
		})
	}

	switch {
	case *rebuild:
		if idx == nil {
			logDiag(stderr, *quiet, "--rebuild requires --index <path>")
			return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
				Scope:  "attempt",
				Action: action,
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		rebuilt, err := mgr.RebuildIndex(ctx)
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "rebuild index: %v", err)
			return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
				Scope:     "attempt",
				Action:    action,
				Status:    st,
				Reason:    rc,
				Retryable: retry,
				IndexPath: *indexPath,
			})
		}
		return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
			Scope:        "attempt",
			Action:       action,
			Status:       oath.StatusEligible,
			Reason:       oath.ReasonOK,
			IndexPath:    *indexPath,
			RebuiltCount: rebuilt,
		})

	case *list:
		recs, err := mgr.ListFromRefs(ctx, strings.TrimSpace(*workspace))
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "list checkpoints: %v", err)
			return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
				Scope:     "attempt",
				Action:    action,
				Status:    st,
				Reason:    rc,
				Retryable: retry,
				Workspace: *workspace,
				IndexPath: *indexPath,
			})
		}
		return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
			Scope:       "attempt",
			Action:      action,
			Status:      oath.StatusEligible,
			Reason:      oath.ReasonOK,
			Workspace:   *workspace,
			IndexPath:   *indexPath,
			Count:       len(recs),
			Checkpoints: recs,
		})

	default:
		ws := strings.TrimSpace(*workspace)
		if ws == "" {
			ws = "default"
		}
		baseRef := strings.TrimSpace(*baseRev)
		if baseRef == "" {
			baseRef = "HEAD"
		}
		baseOID, err := gp.RevParse(ctx, baseRef)
		if err != nil {
			logDiag(stderr, *quiet, "resolve base %q: %v", baseRef, err)
			return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
				Scope:     "attempt",
				Action:    action,
				Status:    oath.StatusInconclusive,
				Reason:    oath.ReasonBaselineUnavailable,
				Workspace: ws,
				IndexPath: *indexPath,
			})
		}
		rec, err := mgr.Capture(ctx, ws, baseOID, attempt.DefaultCaptureOptions())
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "capture checkpoint: %v", err)
			return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
				Scope:      "attempt",
				Action:     action,
				Status:     st,
				Reason:     rc,
				Retryable:  retry,
				Workspace:  ws,
				BaseCommit: baseOID,
				IndexPath:  *indexPath,
			})
		}
		return emitAttemptResult(*jsonOut, *quiet, stdout, stderr, attemptSummary{
			Scope:      "attempt",
			Action:     action,
			Status:     oath.StatusEligible,
			Reason:     oath.ReasonOK,
			Workspace:  ws,
			BaseCommit: baseOID,
			IndexPath:  *indexPath,
			Count:      1,
			Checkpoint: rec,
		})
	}
}

func emitAttemptResult(jsonOut, quiet bool, stdout, stderr io.Writer, sum attemptSummary) int {
	if jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "attempt (%s): status=%s reason=%s", sum.Action, sum.Status, sum.Reason)
		if sum.Checkpoint != nil {
			fmt.Fprintf(stdout, " oid=%s", sum.Checkpoint.CommitOID)
		} else if sum.Action == "rebuild" {
			fmt.Fprintf(stdout, " rebuilt=%d", sum.RebuiltCount)
		} else if sum.Action == "list" {
			fmt.Fprintf(stdout, " count=%d", sum.Count)
		}
		fmt.Fprintln(stdout)
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}
