package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/forge"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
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
	refFlag := fs.String("ref", "", "target protected ref (defaults to policy target_ref or receipt target_ref)")
	receiptPath := fs.String("receipt", "", "path to DSSE-signed AdmissionReceipt envelope JSON file")
	bindingStorePath := fs.String("binding-store", "", "required durable BindingStore JSON path")
	remoteFlag := fs.String("remote", "", "remote name or path (required with --atomic-push)")
	atomicPush := fs.Bool("atomic-push", false, "publish atomically to --remote via git push --atomic --force-with-lease")
	ledgerRef := fs.String("ledger-ref", "", "optional protected ledger branch under refs/heads/*")
	ledgerPrev := fs.String("ledger-prev", "", "expected remote ledger OID (all-zeros for initial creation)")
	ledgerNext := fs.String("ledger-next", "", "new ledger commit OID")
	trustEpochFlag := fs.Uint64("trust-epoch", 0, "optional expected active trust epoch (must match protected policy)")
	regressionPtrPath := fs.String("regression-pointer", "", "optional DSSE-signed RegressionSetPointer envelope JSON path")
	allowFileProto := fs.Bool("allow-file-protocol", false, "explicitly allow file:// protocol for local bare remotes")

	// Live GitHub GraphQL updateRefs publisher + optional live review-assignment re-check (R42, R49).
	ghUpdateRefs := fs.Bool("github-update-refs", false, "publish atomically via GitHub GraphQL updateRefs (verified exact-C)")
	ghOwner := fs.String("github-owner", "", "GitHub repository owner (for --github-update-refs or --github-pr)")
	ghRepo := fs.String("github-repo", "", "GitHub repository name (for --github-update-refs or --github-pr)")
	ghAPIURL := fs.String("github-api-url", "", "GitHub REST API base URL (defaults to https://api.github.com)")
	ghGraphQLURL := fs.String("github-graphql-url", "", "GitHub GraphQL endpoint URL (defaults to https://api.github.com/graphql)")
	ghTokenEnv := fs.String("github-token-env", "GITHUB_TOKEN", "environment variable holding GitHub publisher token")
	ghPR := fs.Int("github-pr", 0, "optional GitHub PR number to re-verify live review assignments before publishing (R42)")
	assignmentsPath := fs.String("assignments", "", "optional live AssignmentSnapshot JSON path to re-verify before publishing (R42)")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}
	if len(fs.Args()) > 0 {
		logDiag(stderr, *quiet, "unexpected positional arguments: %v", fs.Args())
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonPolicyViolation,
			AtomicPush: *atomicPush,
		})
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

	// P0-11: Durable --binding-store is unconditionally required (never run in memory).
	if strings.TrimSpace(*bindingStorePath) == "" {
		logDiag(stderr, *quiet, "--binding-store is required for durable write-once binding and waiver replay protection")
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonPolicyViolation,
			AtomicPush: *atomicPush,
		})
	}

	// P0-11: Strictly decode --receipt as a DSSEEnvelope (never accept raw unsigned AdmissionReceipt JSON).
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
	var env oath.DSSEEnvelope
	if err := receipt.DecodeStrictJSON(rawReceipt, &env); err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "receipt must be a DSSE-signed envelope: %v", err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			AtomicPush: *atomicPush,
		})
	}
	if env.PayloadType != oath.DSSEPayloadTypeInToto || len(env.Signatures) == 0 {
		logDiag(stderr, *quiet, "receipt envelope must have payloadType %q and at least one signature", oath.DSSEPayloadTypeInToto)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonInvalidSignatureOrSchema,
			AtomicPush: *atomicPush,
		})
	}

	// Determine targetRef before opening trust anchors; never trust payload fields prior to verification.
	targetRef := strings.TrimSpace(*refFlag)
	if targetRef == "" {
		targetRef = peekReceiptTargetRef(&env)
	}
	if targetRef == "" {
		targetRef = defaultTargetRef
	}

	// P0-11: Enforce refs/heads/* + full git check-ref-format validity on BOTH targetRef
	// and ledgerRef BEFORE loading/binding anything so invalid refs never burn a binding slot.
	if !strings.HasPrefix(targetRef, "refs/heads/") || !gitplumb.IsValidGitRefName(targetRef) {
		logDiag(stderr, *quiet, "target ref %q must be a valid refs/heads/* branch name", targetRef)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonPolicyViolation,
			TargetRef:  targetRef,
			AtomicPush: *atomicPush,
		})
	}
	cleanLedgerRef := strings.TrimSpace(*ledgerRef)
	cleanLedgerPrev := strings.TrimSpace(*ledgerPrev)
	cleanLedgerNext := strings.TrimSpace(*ledgerNext)
	if cleanLedgerRef != "" {
		if !strings.HasPrefix(cleanLedgerRef, "refs/heads/") || !gitplumb.IsValidGitRefName(cleanLedgerRef) {
			logDiag(stderr, *quiet, "--ledger-ref %q must be a valid refs/heads/* branch name", cleanLedgerRef)
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
				Scope:      "publish",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusPolicyViolation,
				Reason:     oath.ReasonPolicyViolation,
				TargetRef:  targetRef,
				AtomicPush: *atomicPush,
				LedgerRef:  cleanLedgerRef,
			})
		}
		// NEW-P2-01: Validate ledger ref semantic constraints before creating any binding or consuming waivers.
		if cleanLedgerRef == targetRef {
			logDiag(stderr, *quiet, "--ledger-ref %q must be distinct from target ref %q", cleanLedgerRef, targetRef)
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
				Scope:      "publish",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusPolicyViolation,
				Reason:     oath.ReasonPolicyViolation,
				TargetRef:  targetRef,
				AtomicPush: *atomicPush,
				LedgerRef:  cleanLedgerRef,
			})
		}
		if !isLowerHexOID(cleanLedgerNext) || isZeroHexOID(cleanLedgerNext) {
			logDiag(stderr, *quiet, "--ledger-next %q must be a non-zero 40/64-hex commit OID when --ledger-ref is set", cleanLedgerNext)
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
				Scope:      "publish",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusPolicyViolation,
				Reason:     oath.ReasonPolicyViolation,
				TargetRef:  targetRef,
				AtomicPush: *atomicPush,
				LedgerRef:  cleanLedgerRef,
			})
		}
		if cleanLedgerPrev != "" && (!isLowerHexOID(cleanLedgerPrev) || cleanLedgerPrev == cleanLedgerNext) {
			logDiag(stderr, *quiet, "--ledger-prev %q must be a valid 40/64-hex OID distinct from --ledger-next", cleanLedgerPrev)
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
				Scope:      "publish",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusPolicyViolation,
				Reason:     oath.ReasonPolicyViolation,
				TargetRef:  targetRef,
				AtomicPush: *atomicPush,
				LedgerRef:  cleanLedgerRef,
			})
		}
	} else if cleanLedgerPrev != "" || cleanLedgerNext != "" {
		logDiag(stderr, *quiet, "--ledger-prev/--ledger-next require --ledger-ref")
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonPolicyViolation,
			TargetRef:  targetRef,
			AtomicPush: *atomicPush,
		})
	}

	ctx := context.Background()
	now := time.Now().UTC()
	polEngine := policy.NewEngine()

	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		logDiag(stderr, *quiet, "open repo: %v", err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusInconclusive,
			Reason:     oath.ReasonInfraFault,
			Retryable:  true,
			TargetRef:  targetRef,
			AtomicPush: *atomicPush,
		})
	}

	// Resolve protected base B from the live targetRef (never from untrusted receipt JSON).
	protectedBaseOID, err := gp.RevParse(ctx, targetRef)
	if err != nil {
		logDiag(stderr, *quiet, "resolve protected target ref %q: %v", targetRef, err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusInconclusive,
			Reason:     oath.ReasonBaselineUnavailable,
			TargetRef:  targetRef,
			AtomicPush: *atomicPush,
		})
	}

	// P0-11: Load policy, allowed_signers, and revocations strictly from protected base B.
	pol, _, err := loadProtectedPolicy(ctx, gp, polEngine, protectedBaseOID, "", oath.ModeEnforced)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonBaselineUnavailable)
		logDiag(stderr, *quiet, "load protected policy from %s: %v", protectedBaseOID, err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			TargetRef:  targetRef,
			BaseCommit: protectedBaseOID,
			AtomicPush: *atomicPush,
		})
	}
	allowedSigners, err := loadAllowedSigners(ctx, gp, protectedBaseOID, "", oath.ModeEnforced)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "load protected allowed_signers from %s: %v", protectedBaseOID, err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			TargetRef:  targetRef,
			BaseCommit: protectedBaseOID,
			AtomicPush: *atomicPush,
		})
	}

	// P0-11: Cryptographically verify DSSE AdmissionReceipt envelope under oath-admission-v1
	// against protected base B's allowed_signers + revocations with strict role allowlist.
	rec, _, err := verifyAdmissionReceiptEnvelope(&env, allowedSigners)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "verify admission receipt envelope: %v", err)
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, publishSummary{
			Scope:      "publish",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			TargetRef:  targetRef,
			BaseCommit: protectedBaseOID,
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
			TargetRef:  targetRef,
			BaseCommit: protectedBaseOID,
			AtomicPush: *atomicPush,
		})
	}

	sum := publishSummary{
		Scope:         "publish",
		Mode:          oath.ModeEnforced,
		TargetRef:     targetRef,
		BaseCommit:    rec.BaseCommit,
		Candidate:     rec.CandidateCommit,
		ReceiptDigest: receiptDigest,
		AtomicPush:    *atomicPush,
		Remote:        strings.TrimSpace(*remoteFlag),
		LedgerRef:     cleanLedgerRef,
	}

	// Enforce project_id, target_ref, and active trust_epoch from protected base B's policy.
	if rec.ProjectID != pol.ProjectID {
		logDiag(stderr, *quiet, "receipt project_id %q != protected policy project_id %q", rec.ProjectID, pol.ProjectID)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonObservableInputsMismatch
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if rec.TargetRef != targetRef {
		logDiag(stderr, *quiet, "receipt target_ref %q does not match %q", rec.TargetRef, targetRef)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonObservableInputsMismatch
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if pol.TargetRef != "" && targetRef != pol.TargetRef {
		logDiag(stderr, *quiet, "target_ref %q does not match protected policy target_ref %q", targetRef, pol.TargetRef)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonPolicyViolation
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}

	activeEpoch := pol.TrustEpoch
	if trustEpochSet && oath.Counter(*trustEpochFlag) != activeEpoch {
		logDiag(stderr, *quiet, "--trust-epoch %d does not match active policy trust_epoch %d", *trustEpochFlag, activeEpoch)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonPolicyViolation
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if rec.TrustEpoch != activeEpoch {
		logDiag(stderr, *quiet, "trust epoch mismatch (active=%d, receipt=%d)", activeEpoch, rec.TrustEpoch)
		sum.Status = oath.StatusStale
		sum.Reason = oath.ReasonAssignmentAdvanced
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
		logDiag(stderr, *quiet, "admission receipt has expired")
		sum.Status = oath.StatusFailed
		sum.Reason = oath.ReasonWaiverExpired
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}

	// Recompute live AuthoritativeView from protected base B (and optional verified regression pointer).
	liveView := oath.AuthoritativeView{
		Mode:       "git_only",
		BaseCommit: protectedBaseOID,
	}
	if strings.TrimSpace(*regressionPtrPath) != "" {
		ptrEnv, ptrErr := loadDSSEEnvelopeFile(*regressionPtrPath)
		if ptrErr != nil {
			st, rc, retry := gateErrDetails(ptrErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "load --regression-pointer: %v", ptrErr)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		bound, bindErr := policy.VerifyAndBindRegressionPointerForPolicy(ptrEnv, allowedSigners, liveView, pol, now)
		if bindErr != nil {
			st, rc, retry := gateErrDetails(bindErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "verify --regression-pointer: %v", bindErr)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		liveView = bound.View
	} else {
		vd, vdErr := policy.ComputeAuthoritativeViewDigest(liveView)
		if vdErr != nil {
			logDiag(stderr, *quiet, "compute authoritative view digest: %v", vdErr)
			sum.Status = oath.StatusInconclusive
			sum.Reason = oath.ReasonInfraFault
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		liveView.ViewDigest = vd
	}

	// Verify live head B, live ViewDigest, candidate tree, and exact sole parent [B] BEFORE binding.
	if protectedBaseOID != rec.BaseCommit {
		logDiag(stderr, *quiet, "target ref head %s advanced past receipt base %s", protectedBaseOID, rec.BaseCommit)
		sum.Status = oath.StatusStale
		sum.Reason = oath.ReasonHeadAdvanced
		sum.Retryable = true
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if liveView.ViewDigest == "" || rec.View.ViewDigest != liveView.ViewDigest {
		logDiag(stderr, *quiet, "live authoritative view_digest %s != receipt view_digest %s", liveView.ViewDigest, rec.View.ViewDigest)
		sum.Status = oath.StatusStale
		sum.Reason = oath.ReasonAssignmentAdvanced
		sum.Retryable = true
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	actualTree, err := gp.CommitTree(ctx, rec.CandidateCommit)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, *quiet, "read candidate commit tree: %v", err)
		sum.Status, sum.Reason, sum.Retryable = st, rc, retry
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if actualTree != rec.CandidateTree {
		logDiag(stderr, *quiet, "candidate commit tree %s != receipt candidate_tree %s", actualTree, rec.CandidateTree)
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonObservableInputsMismatch
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if !isZeroHexOID(rec.BaseCommit) {
		parents, err := gp.CommitParents(ctx, rec.CandidateCommit)
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "read candidate commit parents: %v", err)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		if len(parents) != 1 || parents[0] != rec.BaseCommit {
			logDiag(stderr, *quiet, "candidate %s must have exact sole parent %s, got %v", rec.CandidateCommit, rec.BaseCommit, parents)
			sum.Status = oath.StatusPolicyViolation
			sum.Reason = oath.ReasonSpecMismatch
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
	}

	if *atomicPush && *ghUpdateRefs {
		logDiag(stderr, *quiet, "cannot combine --atomic-push and --github-update-refs")
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonPolicyViolation
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if *atomicPush {
		if sum.Remote == "" || strings.HasPrefix(sum.Remote, "-") {
			logDiag(stderr, *quiet, "--atomic-push requires a valid non-empty --remote")
			sum.Status = oath.StatusInconclusive
			sum.Reason = oath.ReasonInvalidSignatureOrSchema
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
	}
	if *ghUpdateRefs {
		if strings.TrimSpace(*ghOwner) == "" || strings.TrimSpace(*ghRepo) == "" {
			logDiag(stderr, *quiet, "--github-update-refs requires --github-owner and --github-repo")
			sum.Status = oath.StatusPolicyViolation
			sum.Reason = oath.ReasonInvalidSignatureOrSchema
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
	}

	// R42: Optional live review-assignment re-verification BEFORE binding or publishing.
	// Detects assignment changes/withdrawals that occurred between gate evaluation and publish.
	if strings.TrimSpace(*assignmentsPath) != "" && *ghPR > 0 {
		logDiag(stderr, *quiet, "cannot combine --assignments and --github-pr (P2-2)")
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonPolicyViolation
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	if strings.TrimSpace(*assignmentsPath) != "" || *ghPR > 0 {
		var liveSnap oath.AssignmentSnapshot
		if strings.TrimSpace(*assignmentsPath) != "" {
			receiptSvc := receipt.NewService()
			loadedSnap, _, loadErr := loadAssignments(*assignmentsPath, receiptSvc)
			if loadErr != nil {
				st, rc, retry := gateErrDetails(loadErr, oath.StatusInconclusive, oath.ReasonAssignmentMissing)
				logDiag(stderr, *quiet, "re-verify --assignments %q: %v", *assignmentsPath, loadErr)
				sum.Status, sum.Reason, sum.Retryable = st, rc, retry
				return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
			}
			liveSnap = loadedSnap
		} else {
			ghClient := &forge.GitHubClient{
				BaseURL: strings.TrimSpace(*ghAPIURL),
				Token:   os.Getenv(strings.TrimSpace(*ghTokenEnv)),
				Owner:   strings.TrimSpace(*ghOwner),
				Repo:    strings.TrimSpace(*ghRepo),
			}
			fetched, fetchErr := ghClient.FetchPullRequestAssignmentsForTransition(ctx, *ghPR, targetRef, rec.BaseCommit, rec.CandidateCommit, allowedSigners, forge.TransitionAssignmentOptions{
				ProjectID:        rec.ProjectID,
				ParentSpecDigest: rec.ExpectedSpecDigest,
			})
			if fetchErr != nil {
				st, rc, retry := gateErrDetails(fetchErr, oath.StatusInconclusive, oath.ReasonAssignmentMissing)
				logDiag(stderr, *quiet, "re-verify GitHub PR #%d assignments: %v", *ghPR, fetchErr)
				sum.Status, sum.Reason, sum.Retryable = st, rc, retry
				return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
			}
			liveSnap = fetched
		}
		liveDigest, lErr := receipt.SHA256Canonical(liveSnap)
		recSnapDigest, rErr := receipt.SHA256Canonical(rec.AssignmentSnapshot)
		if lErr != nil || rErr != nil {
			logDiag(stderr, *quiet, "canonicalize assignment snapshot for R42 comparison failed: live=%v rec=%v", lErr, rErr)
			sum.Status = oath.StatusInconclusive
			sum.Reason = oath.ReasonInfraFault
			sum.Retryable = true
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		if !liveSnap.AuthoritativeLookup || liveDigest != recSnapDigest {
			logDiag(stderr, *quiet, "live assignment snapshot changed since admission receipt (R42)")
			sum.Status = oath.StatusStale
			sum.Reason = oath.ReasonAssignmentAdvanced
			sum.Retryable = true
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
	}

	store, err := publish.NewBindingStore(*bindingStorePath)
	if err != nil {
		logDiag(stderr, *quiet, "open binding store %q: %v", *bindingStorePath, err)
		sum.Status = oath.StatusInconclusive
		sum.Reason = oath.ReasonInfraFault
		sum.Retryable = true
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}

	// Phase 1 of unified 2-phase one-use waiver lifecycle (R47, R50, P1-12):
	// Atomically check & exclusively reserve waivers + bind write-once eligible transition
	// under cross-process Flock BEFORE updating the ref. Waivers are committed consumed
	// strictly AFTER confirmed publication (or crash reconciliation proving landing).
	key := oath.ReceiptBindingKey{
		ProjectID:       rec.ProjectID,
		TargetRef:       targetRef,
		BaseCommit:      rec.BaseCommit,
		CandidateCommit: rec.CandidateCommit,
	}
	_, created, err := store.ReserveBindingAndWaivers(key, rec, receiptDigest, rec.WaiverRefs)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonReceiptAlreadyBound)
		logDiag(stderr, *quiet, "reserve binding and waivers: %v", err)
		sum.Status, sum.Reason, sum.Retryable = st, rc, retry
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
	sum.BindingCreated = created

	if *ghUpdateRefs {
		ghClient := &forge.GitHubClient{
			BaseURL:    strings.TrimSpace(*ghAPIURL),
			GraphQLURL: strings.TrimSpace(*ghGraphQLURL),
			Token:      os.Getenv(strings.TrimSpace(*ghTokenEnv)),
			Owner:      strings.TrimSpace(*ghOwner),
			Repo:       strings.TrimSpace(*ghRepo),
		}
		updRes, updErr := ghClient.PublishUpdateRefs(ctx, forge.UpdateRefsRequest{
			TargetRef:     targetRef,
			BaseOID:       rec.BaseCommit,
			CandOID:       rec.CandidateCommit,
			LedgerRef:     cleanLedgerRef,
			LedgerPrevOID: cleanLedgerPrev,
			LedgerNextOID: cleanLedgerNext,
		})
		if updErr != nil || updRes == nil || !updRes.VerifiedExact {
			st, rc, retry := gateErrDetails(updErr, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "github updateRefs failed: %v", updErr)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
	} else if *atomicPush {
		pusher := &forge.AtomicPushPublisher{
			RepoDir:           gp.RepoRoot(),
			AllowFileProtocol: isLocalGitRemote(ctx, gp.RepoRoot(), sum.Remote, *allowFileProto),
		}
		err = pusher.PushAtomic(ctx, forge.AtomicPushRequest{
			Remote:        sum.Remote,
			TargetRef:     targetRef,
			BaseOID:       rec.BaseCommit,
			CandOID:       rec.CandidateCommit,
			LedgerRef:     cleanLedgerRef,
			LedgerPrevOID: strings.TrimSpace(*ledgerPrev),
			LedgerNextOID: strings.TrimSpace(*ledgerNext),
		})
		if err != nil {
			// Leave in-flight reservation intact on ambiguous push failure until reconciliation
			// proves remote state (preventing concurrent waiver replay across processes).
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "atomic push failed: %v", err)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
	} else {
		if err := gp.ConditionalUpdateRef(ctx, targetRef, rec.CandidateCommit, rec.BaseCommit); err != nil {
			if postHead, revErr := gp.RevParse(ctx, targetRef); revErr == nil {
				if postHead == rec.CandidateCommit {
					if cErr := store.CommitWaiversConsumed(key, receiptDigest, rec.WaiverRefs); cErr != nil {
						logDiag(stderr, *quiet, "transition landed but failed to persist waiver consumption: %v", cErr)
						sum.Status = oath.StatusInconclusive
						sum.Reason = oath.ReasonInfraFault
						sum.Landed = true
						sum.Retryable = true
						return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
					}
					sum.Status = oath.StatusLanded
					sum.Reason = oath.ReasonOK
					sum.Landed = true
					return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
				}
				if postHead == rec.BaseCommit {
					// Proven NOT landed (ref remained at base B): safe to release in-flight reservation.
					_ = store.ReleaseWaiverReservations(key, receiptDigest, rec.WaiverRefs)
					st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
					logDiag(stderr, *quiet, "conditional ref update failed while ref remained at base: %v", err)
					sum.Status, sum.Reason, sum.Retryable = st, rc, retry
					return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
				}
				isAnc, ancErr := gp.IsAncestor(ctx, rec.CandidateCommit, postHead)
				if ancErr == nil && isAnc {
					if cErr := store.CommitWaiversConsumed(key, receiptDigest, rec.WaiverRefs); cErr != nil {
						logDiag(stderr, *quiet, "transition landed (ancestor of head) but failed to persist waiver consumption: %v", cErr)
						sum.Status = oath.StatusInconclusive
						sum.Reason = oath.ReasonInfraFault
						sum.Landed = true
						sum.Retryable = true
						return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
					}
					sum.Status = oath.StatusLanded
					sum.Reason = oath.ReasonOK
					sum.Landed = true
					return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
				}
				if ancErr == nil && !isAnc {
					// Proven NOT landed on local ref (moved to unrelated commit): release reservation cleanly (P1-3).
					_ = store.ReleaseWaiverReservations(key, receiptDigest, rec.WaiverRefs)
					sum.Status = oath.StatusStale
					sum.Reason = oath.ReasonHeadAdvanced
					sum.Retryable = true
					logDiag(stderr, *quiet, "target ref moved during conditional update; run crash reconciliation")
					return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
				}
				// ancErr != nil: ambiguous — preserve in-flight waiver reservation until reconciliation!
			}
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "conditional ref update outcome ambiguous; run crash reconciliation: %v", err)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
	}

	// Phase 2a: Durably commit reserved waivers as consumed strictly after confirmed publication (R47).
	if err := store.CommitWaiversConsumed(key, receiptDigest, rec.WaiverRefs); err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, *quiet, "commit consumed waivers after publish: %v", err)
		sum.Status, sum.Reason, sum.Retryable = st, rc, retry
		return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
	}

	sum.Status = oath.StatusLanded
	sum.Reason = oath.ReasonOK
	sum.Landed = true
	return emitPublishResult(*jsonOut, *quiet, stdout, stderr, sum)
}

// peekReceiptTargetRef extracts only target_ref from an unverified envelope payload so
// `oath publish` can locate the protected target branch when --ref is omitted.
// No field extracted here is trusted until signature verification succeeds against B.
func peekReceiptTargetRef(env *oath.DSSEEnvelope) string {
	if env == nil || env.Payload == "" {
		return ""
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return ""
	}
	var stmt struct {
		Predicate struct {
			TargetRef string `json:"target_ref"`
		} `json:"predicate"`
	}
	if err := receipt.DecodeExternalJSON(payloadBytes, &stmt); err != nil {
		return ""
	}
	return strings.TrimSpace(stmt.Predicate.TargetRef)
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

func isLowerHexOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	for i := 0; i < len(oid); i++ {
		c := oid[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isLocalGitRemote(ctx context.Context, repoRoot, remote string, allowFileProto bool) bool {
	if allowFileProto {
		return true
	}
	if strings.HasPrefix(remote, "file://") {
		return true
	}
	if strings.Contains(remote, "://") {
		return false
	}
	if _, err := os.Stat(remote); err == nil {
		return true
	}
	// P1-12: Resolve named Git remotes via hardened `git remote get-url`.
	if remoteURL, ok := resolveGitRemoteURL(ctx, repoRoot, remote); ok {
		if strings.HasPrefix(remoteURL, "file://") {
			return true
		}
		if !strings.Contains(remoteURL, "://") {
			if _, err := os.Stat(remoteURL); err == nil {
				return true
			}
		}
	}
	return false
}

func resolveGitRemoteURL(ctx context.Context, repoRoot, remote string) (string, bool) {
	if remote == "" || strings.HasPrefix(remote, "-") || strings.ContainsAny(remote, "\x00\n\r") {
		return "", false
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return "", false
	}
	args := []string{
		"-C", repoRoot,
		"--no-replace-objects",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.excludesFile=/dev/null",
		"remote", "get-url", "--", remote,
	}
	cmd := exec.CommandContext(ctx, gitBin, args...)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", false
	}
	url := strings.TrimSpace(out.String())
	if url == "" {
		return "", false
	}
	return url, true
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
