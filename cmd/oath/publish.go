package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/forge"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

type publishSummary struct {
	Scope          string              `json:"scope"`
	Mode           oath.DeploymentMode `json:"mode"`
	Status         oath.GateStatus     `json:"status"`
	Reason         string              `json:"reason"`
	Retryable      bool                `json:"retryable"`
	TargetRef      string              `json:"target_ref,omitempty"`
	BaseCommit     string              `json:"base_commit,omitempty"`
	Candidate      string              `json:"candidate_commit,omitempty"`
	ReceiptDigest  string              `json:"receipt_digest,omitempty"`
	BindingCreated bool                `json:"binding_created"`
	Landed         bool                `json:"landed"`
	AtomicPush     bool                `json:"atomic_push"`
	Remote         string              `json:"remote,omitempty"`
	LedgerRef      string              `json:"ledger_ref,omitempty"`
}

func cmdPublish(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	repoDir := fs.String("repo", ".", "path to Git repository")
	refFlag := fs.String("ref", "", "target protected ref (defaults to receipt target_ref)")
	receiptPath := fs.String("receipt", "", "path to AdmissionReceipt JSON file")
	bindingStorePath := fs.String("binding-store", "", "durable BindingStore JSON path")
	remoteFlag := fs.String("remote", "", "remote name or path (required with --atomic-push)")
	atomicPush := fs.Bool("atomic-push", false, "publish atomically to --remote via git push --atomic --force-with-lease")
	ledgerRef := fs.String("ledger-ref", "", "optional protected ledger branch under refs/heads/*")
	ledgerPrev := fs.String("ledger-prev", "", "expected remote ledger OID (all-zeros for initial creation)")
	ledgerNext := fs.String("ledger-next", "", "new ledger commit OID")
	trustEpochFlag := fs.Uint64("trust-epoch", 0, "expected active trust epoch (defaults to receipt trust_epoch)")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}

	trustEpochSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "trust-epoch" {
			trustEpochSet = true
		}
	})

	if strings.TrimSpace(*receiptPath) == "" {
		logDiag(stderr, *quiet, "--receipt is required")
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusInconclusive,
			Reason:     oath.ReasonInvalidSignatureOrSchema,
			AtomicPush: *atomicPush,
		})
	}

	rawReceipt, err := readFileBounded(*receiptPath, maxInputFileBytes)
	if err != nil {
		logDiag(stderr, *quiet, "read --receipt %q: %v", *receiptPath, err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusInconclusive,
			Reason:     oath.ReasonInvalidSignatureOrSchema,
			AtomicPush: *atomicPush,
		})
	}

	rec, err := receipt.ValidateAdmissionReceipt(rawReceipt)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "validate receipt: %v", err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			AtomicPush: *atomicPush,
		})
	}

	receiptDigest, err := receipt.SHA256Canonical(rec)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "hash canonical receipt: %v", err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			AtomicPush: *atomicPush,
		})
	}

	targetRef := strings.TrimSpace(*refFlag)
	if targetRef == "" {
		targetRef = rec.TargetRef
	}
	if targetRef == "" {
		targetRef = defaultTargetRef
	}

	activeEpoch := rec.TrustEpoch
	if trustEpochSet {
		activeEpoch = oath.Counter(*trustEpochFlag)
	}

	ctx := context.Background()
	now := time.Now().UTC()

	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		logDiag(stderr, *quiet, "open repo: %v", err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:         "publish",
			Mode:          oath.ModeEnforced,
			Status:        oath.StatusInconclusive,
			Reason:        oath.ReasonInfraFault,
			Retryable:     true,
			TargetRef:     targetRef,
			BaseCommit:    rec.BaseCommit,
			Candidate:     rec.CandidateCommit,
			ReceiptDigest: receiptDigest,
			AtomicPush:    *atomicPush,
		})
	}

	store, err := publish.NewBindingStore(*bindingStorePath)
	if err != nil {
		logDiag(stderr, *quiet, "open binding store %q: %v", *bindingStorePath, err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:         "publish",
			Mode:          oath.ModeEnforced,
			Status:        oath.StatusInconclusive,
			Reason:        oath.ReasonInfraFault,
			Retryable:     true,
			TargetRef:     targetRef,
			BaseCommit:    rec.BaseCommit,
			Candidate:     rec.CandidateCommit,
			ReceiptDigest: receiptDigest,
			AtomicPush:    *atomicPush,
		})
	}

	if *atomicPush {
		return runAtomicPushPublish(
			ctx, *jsonOut, *quiet, stdout, stderr,
			gp, store, targetRef, rec, receiptDigest, activeEpoch, now,
			strings.TrimSpace(*remoteFlag),
			strings.TrimSpace(*ledgerRef),
			strings.TrimSpace(*ledgerPrev),
			strings.TrimSpace(*ledgerNext),
		)
	}

	pub := publish.NewPublisher(gp, store, activeEpoch)
	res, err := pub.PublishTransition(ctx, targetRef, rec, receiptDigest, rec.View, activeEpoch, now)
	sum := publishSummary{
		Scope:         "publish",
		Mode:          oath.ModeEnforced,
		TargetRef:     targetRef,
		BaseCommit:    rec.BaseCommit,
		Candidate:     rec.CandidateCommit,
		ReceiptDigest: receiptDigest,
		AtomicPush:    false,
	}
	if res != nil {
		sum.Status = res.Status
		sum.Reason = oath.SafeReasonCode(res.ReasonCode)
		sum.Retryable = res.Retryable
		sum.BindingCreated = res.BindingCreated
		sum.Landed = res.Landed
	}
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		if sum.Status == "" {
			sum.Status = st
		}
		if sum.Reason == "" || sum.Reason == oath.ReasonOK {
			sum.Reason = rc
		}
		sum.Retryable = sum.Retryable || retry
		logDiag(stderr, *quiet, "publish transition failed: %v", err)
	}
	return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
}

func runAtomicPushPublish(
	ctx context.Context,
	jsonOut, quiet bool,
	stdout, stderr io.Writer,
	gp *gitplumb.Client,
	store *publish.BindingStore,
	targetRef string,
	rec *oath.AdmissionReceipt,
	receiptDigest string,
	activeEpoch oath.Counter,
	now time.Time,
	remote, ledgerRef, ledgerPrev, ledgerNext string,
) int {
	sum := publishSummary{
		Scope:         "publish",
		Mode:          oath.ModeEnforced,
		TargetRef:     targetRef,
		BaseCommit:    rec.BaseCommit,
		Candidate:     rec.CandidateCommit,
		ReceiptDigest: receiptDigest,
		AtomicPush:    true,
		Remote:        remote,
		LedgerRef:     ledgerRef,
	}

	if remote == "" || strings.HasPrefix(remote, "-") {
		logDiag(stderr, quiet, "--atomic-push requires a valid non-empty --remote")
		sum.Status = oath.StatusInconclusive
		sum.Reason = oath.ReasonInvalidSignatureOrSchema
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}
	if ledgerRef != "" && !strings.HasPrefix(ledgerRef, "refs/heads/") {
		logDiag(stderr, quiet, "--ledger-ref %q must start with refs/heads/", ledgerRef)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonPolicyViolation
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}
	if rec.TargetRef != targetRef {
		logDiag(stderr, quiet, "receipt target_ref %q does not match %q", rec.TargetRef, targetRef)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonObservableInputsMismatch
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}
	if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
		logDiag(stderr, quiet, "admission receipt has expired")
		sum.Status = oath.StatusFailed
		sum.Reason = oath.ReasonWaiverExpired
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}
	if rec.TrustEpoch != activeEpoch {
		logDiag(stderr, quiet, "trust epoch mismatch (active=%d, receipt=%d)", activeEpoch, rec.TrustEpoch)
		sum.Status = oath.StatusStale
		sum.Reason = oath.ReasonAssignmentAdvanced
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}
	if rec.View.ViewDigest == "" {
		logDiag(stderr, quiet, "receipt view_digest is empty")
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonInvalidSignatureOrSchema
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}

	actualTree, err := gp.CommitTree(ctx, rec.CandidateCommit)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, quiet, "read candidate commit tree: %v", err)
		sum.Status, sum.Reason, sum.Retryable = st, rc, retry
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}
	if actualTree != rec.CandidateTree {
		logDiag(stderr, quiet, "candidate commit tree %s != receipt candidate_tree %s", actualTree, rec.CandidateTree)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonObservableInputsMismatch
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}

	if !isZeroHexOID(rec.BaseCommit) {
		parents, err := gp.CommitParents(ctx, rec.CandidateCommit)
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, quiet, "read candidate commit parents: %v", err)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
		}
		if len(parents) != 1 || parents[0] != rec.BaseCommit {
			logDiag(stderr, quiet, "candidate %s must have exact sole parent %s, got %v", rec.CandidateCommit, rec.BaseCommit, parents)
			sum.Status = oath.StatusPolicyViolation
			sum.Reason = oath.ReasonSpecMismatch
			return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
		}
	}

	// Pre-publish check: reject already-consumed one-use waivers BEFORE binding or pushing.
	for _, wid := range rec.WaiverRefs {
		if wid != "" && store.IsWaiverConsumed(wid) {
			logDiag(stderr, quiet, "waiver %q was already consumed by a previous publication", wid)
			sum.Status = oath.StatusPolicyViolation
			sum.Reason = oath.ReasonWaiverAlreadyConsumed
			return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
		}
	}

	// Write-once eligible binding before pushing.
	key := oath.ReceiptBindingKey{
		ProjectID:       rec.ProjectID,
		TargetRef:       targetRef,
		BaseCommit:      rec.BaseCommit,
		CandidateCommit: rec.CandidateCommit,
	}
	_, created, err := store.BindEligible(key, rec, receiptDigest)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonReceiptAlreadyBound)
		logDiag(stderr, quiet, "bind eligible receipt: %v", err)
		sum.Status, sum.Reason, sum.Retryable = st, rc, retry
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}
	sum.BindingCreated = created

	pusher := &forge.AtomicPushPublisher{
		RepoDir:           gp.RepoRoot(),
		AllowFileProtocol: isLocalGitRemote(remote),
	}
	err = pusher.PushAtomic(ctx, forge.AtomicPushRequest{
		Remote:        remote,
		TargetRef:     targetRef,
		BaseOID:       rec.BaseCommit,
		CandOID:       rec.CandidateCommit,
		LedgerRef:     ledgerRef,
		LedgerPrevOID: ledgerPrev,
		LedgerNextOID: ledgerNext,
	})
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, quiet, "atomic push failed: %v", err)
		sum.Status, sum.Reason, sum.Retryable = st, rc, retry
		return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
	}

	for _, wid := range rec.WaiverRefs {
		if wid == "" {
			continue
		}
		if err := store.MarkWaiverConsumed(wid); err != nil {
			logDiag(stderr, quiet, "mark waiver %q consumed: %v", wid, err)
			sum.Status = oath.StatusInconclusive
			sum.Reason = oath.ReasonInfraFault
			sum.Retryable = true
			return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
		}
	}

	sum.Status = oath.StatusLanded
	sum.Reason = oath.ReasonOK
	sum.Landed = true
	return emitPublishResult(jsonOut, quiet, stdout, stderr, sum)
}

func isZeroHexOID(oid string) bool {
	if oid == "" {
		return true
	}
	for _, c := range oid {
		if c != '0' {
			return false
		}
	}
	return true
}

func isLocalGitRemote(remote string) bool {
	if strings.HasPrefix(remote, "file://") {
		return true
	}
	if strings.Contains(remote, "://") {
		return false
	}
	if _, err := os.Stat(remote); err == nil {
		return true
	}
	return false
}

func emitPublishResult(jsonOut, quiet bool, stdout, stderr io.Writer, sum publishSummary) int {
	if jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "publish: status=%s reason=%s target=%s landed=%v",
			sum.Status, sum.Reason, sum.TargetRef, sum.Landed)
		if sum.ReceiptDigest != "" && len(sum.ReceiptDigest) >= 12 {
			fmt.Fprintf(stdout, " receipt=%s", sum.ReceiptDigest[:12])
		}
		fmt.Fprintln(stdout)
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}
