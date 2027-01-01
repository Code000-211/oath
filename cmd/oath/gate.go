package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/adapter/gotest"
	"github.com/Code000-211/oath/internal/forge"
	"github.com/Code000-211/oath/internal/gate"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

func cmdGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	modeFlag := fs.String("mode", string(oath.ModeObserve), "deployment mode: B1 (observation) or B2 (enforced)")
	repoDir := fs.String("repo", ".", "path to Git repository")
	refFlag := fs.String("ref", "", "target protected ref (defaults to policy target_ref or refs/heads/main)")
	baseRev := fs.String("base", "", "base commit/rev B")
	candRev := fs.String("candidate", "", "candidate commit/rev C (defaults to HEAD)")
	policyPath := fs.String("policy", "", "bootstrap/observation policy path (cannot weaken or override B in B2)")
	inventoryPath := fs.String("inventory", "", "accepted inventory JSON path")
	assignmentsPath := fs.String("assignments", "", "review store or AssignmentSnapshot JSON path")
	outcomesDir := fs.String("outcomes-dir", "", "directory of DSSE-signed VerifierOutcome JSON envelopes")
	signersPath := fs.String("allowed-signers", "", "OpenSSH allowed_signers path (bootstrap B1 only; rejected in B2)")
	waiversDir := fs.String("waivers-dir", "", "directory of detached DSSE-signed Waiver JSON envelopes")
	oraclesPath := fs.String("oracles", "", "qualified OracleControl JSON array path (defaults to .oath/oracles.json on B)")
	bindingStorePath := fs.String("binding-store", "", "durable BindingStore JSON path for consumed-waiver replay prevention and R43 evaluation history")
	schedulerStatePath := fs.String("scheduler-state", "", "optional read-only persistent GroupScheduler JSON path used strictly as a blocking source for R44 persistent domain failures (never grants admission)")
	auditDir := fs.String("audit-dir", "", "optional private directory for quarantined R52 raw diagnostics/logs (must be outside repo, mode 0700)")
	consumeWaivers := fs.Bool("consume-waivers", false, "mark accepted waivers consumed in --binding-store on eligible outcome")
	expectedObsDigest := fs.String("expected-observable-digest", "", "optional expected observable_inputs_digest for implementation outcomes")
	gotestJSONPath := fs.String("gotest-json", "", "raw go test -json stream path (B1 observation advisory only)")
	runTests := fs.Bool("run-tests", false, "run go test -json -count=1 locally (B1 observation advisory only)")
	noCache := fs.Bool("no-cache", false, "bypass result caches and force -count=1")
	outReceipt := fs.String("out-receipt", "", "write AdmissionReceipt JSON (or DSSE-signed envelope when --receipt-key is set) here when eligible")
	receiptKeySpec := fs.String("receipt-key", "", "optional ed25519 private key file path (0600/0400) to emit a DSSE-signed AdmissionReceipt envelope via --out-receipt")
	receiptKeyID := fs.String("receipt-key-id", "", "optional SSHSIG key ID for --receipt-key")
	regressionPtrPath := fs.String("regression-pointer", "", "optional DSSE-signed RegressionSetPointer envelope JSON path")
	outEval := fs.String("out-eval", "", "write GateEvaluation JSON here (when not eligible)")
	platformFlag := fs.String("platform", defaultPlatform(), "target platform (os/arch)")
	liveHeadFlag := fs.String("live-head", "", "optional explicit live head OID for staleness check")

	// Live GitHub PR assignment resolution (R37-R42) so CI workflows do not need manual snapshot files.
	ghOwner := fs.String("github-owner", "", "GitHub repository owner for authoritative PR review assignment fetch")
	ghRepo := fs.String("github-repo", "", "GitHub repository name for authoritative PR review assignment fetch")
	ghPR := fs.Int("github-pr", 0, "GitHub pull request number for authoritative review assignment fetch")
	ghAPIURL := fs.String("github-api-url", "", "GitHub REST API base URL (defaults to https://api.github.com)")
	ghTokenEnv := fs.String("github-token-env", "GITHUB_TOKEN", "environment variable holding GitHub API token")
	outAssignments := fs.String("out-assignments", "", "optional path to persist fetched AssignmentSnapshot JSON")

	// Explicit 3-path profile enrollment flags wired to polEngine.ValidateEnrollment (R13, R14).
	baselineRanOnB := fs.Bool("baseline-ran-on-b", false, "attest that baseline inventory ran on protected base B (R13/R14)")
	baselineLost := fs.Bool("baseline-lost", false, "mark predecessor baseline as lost (blocks greenfield enrollment, R13/R14)")
	baselineTimedOut := fs.Bool("baseline-timed-out", false, "mark baseline execution on B as timed out (blocks enrollment, R13/R14)")
	newArea := fs.Bool("new-area", false, "request Path-2 enrollment for genuinely new area absent on B (R13/R14)")
	hasPredecessor := fs.Bool("has-predecessor", false, "indicate predecessor or inherited obligations exist for the profile (R13/R14)")
	impossibilityEvidence := fs.String("impossibility-evidence", "", "signed/documented technical impossibility evidence for non-B enrollment (R13/R14)")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}

	var persistCfg gatePersistConfig
	emitGateEarly := func(
		jsonOut, quiet bool,
		stdout, stderr io.Writer,
		mode oath.DeploymentMode,
		status oath.GateStatus,
		reason string,
		retryable bool,
		projectID, targetRef, baseOID, candOID, candTree, policyDigest string,
		outEval string,
		findings []oath.DiagnosticFinding,
		diagMsg string,
	) int {
		return emitGateEarlyWithPersist(
			persistCfg,
			jsonOut, quiet, stdout, stderr,
			mode, status, reason, retryable,
			projectID, targetRef, baseOID, candOID, candTree, policyDigest,
			outEval, findings, diagMsg,
		)
	}

	var mode oath.DeploymentMode
	switch oath.DeploymentMode(*modeFlag) {
	case oath.ModeObserve:
		mode = oath.ModeObserve
	case oath.ModeEnforced:
		mode = oath.ModeEnforced
	default:
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			oath.ModeObserve, oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, false,
			"", "", "", "", "", "",
			*outEval, nil,
			fmt.Sprintf("invalid --mode %q (must be B1 or B2)", *modeFlag),
		)
	}

	ctx := context.Background()
	now := time.Now().UTC()
	receiptSvc := receipt.NewService()
	polEngine := policy.NewEngine()

	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusInconclusive, oath.ReasonInfraFault, true,
			"", *refFlag, *baseRev, *candRev, "", "",
			*outEval, nil,
			fmt.Sprintf("open repo: %v", err),
		)
	}

	// Validate optional separate R52 raw audit directory strictly outside the repo working tree.
	if trimmedAudit := strings.TrimSpace(*auditDir); trimmedAudit != "" {
		if isPathInsideDir(trimmedAudit, gp.RepoRoot()) {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusPolicyViolation, oath.ReasonPolicyViolation, false,
				"", *refFlag, *baseRev, *candRev, "", "",
				*outEval, nil,
				fmt.Sprintf("--audit-dir %q must be outside repository working tree %q (R52)", trimmedAudit, gp.RepoRoot()),
			)
		}
		if vErr := receipt.ValidateAuditDirPath(trimmedAudit); vErr != nil {
			st, rc, retry := gateErrDetails(vErr, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				"", *refFlag, *baseRev, *candRev, "", "",
				*outEval, nil,
				fmt.Sprintf("invalid --audit-dir %q: %v", trimmedAudit, vErr),
			)
		}
		persistCfg.auditDir = trimmedAudit
	}

	candRef := *candRev
	if candRef == "" {
		candRef = "HEAD"
	}
	candOID, err := gp.RevParse(ctx, candRef)
	if err != nil {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, false,
			"", *refFlag, *baseRev, "", "", "",
			*outEval, nil,
			fmt.Sprintf("resolve candidate %q: %v", candRef, err),
		)
	}

	targetRef := *refFlag
	if targetRef == "" {
		targetRef = defaultTargetRef
	}

	baseOID := ""
	if *baseRev != "" {
		baseOID, err = gp.RevParse(ctx, *baseRev)
		if err != nil {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, false,
				"", targetRef, "", candOID, "", "",
				*outEval, nil,
				fmt.Sprintf("resolve base %q: %v", *baseRev, err),
			)
		}
	} else {
		baseOID, err = gp.RevParse(ctx, targetRef)
		if err != nil {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, false,
				"", targetRef, "", candOID, "", "",
				*outEval, nil,
				fmt.Sprintf("resolve base from target ref %q: %v", targetRef, err),
			)
		}
	}

	// Strictly load policy from protected base B (never allowing candidate policy to authorize itself — R01).
	pol, polSource, err := loadProtectedPolicy(ctx, gp, polEngine, baseOID, *policyPath, mode)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonBaselineUnavailable)
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, st, rc, retry,
			"", targetRef, baseOID, candOID, "", "",
			*outEval, nil,
			fmt.Sprintf("load policy: %v", err),
		)
	}
	if polSource == "bootstrap" {
		logDiag(stderr, *quiet, "using explicit bootstrap --policy in mode B1 (no .oath/policy.json on B)")
	}
	if *refFlag == "" && pol.TargetRef != "" {
		targetRef = pol.TargetRef
	}

	// Open optional durable BindingStore early so BOTH consumed-waiver checks (P0-12)
	// AND durable R43 non-eligible GateEvaluation history cover all post-policy blocks
	// on candidate C without consuming the write-once eligible binding slot.
	var bindingStore *publish.BindingStore
	var consumedWaiverIDs map[string]bool
	if *bindingStorePath != "" {
		bindingStore, err = publish.NewBindingStore(*bindingStorePath)
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
			if st == oath.StatusInconclusive && rc == oath.ReasonInfraFault {
				retry = true
			}
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, "", pol.Digest,
				*outEval, nil,
				fmt.Sprintf("open --binding-store %q: %v", *bindingStorePath, err),
			)
		}
		// Use the consumed-waiver snapshot already loaded by NewBindingStore without
		// triggering a redundant disk read or scanning the append-only .evals.jsonl journal.
		consumedWaiverIDs = bindingStore.LoadedConsumedWaivers()
		persistCfg.bindingStore = bindingStore
	}

	// Build canonical source manifest for C and diff B -> C (preserve GateError status/reason, P1-17).
	candManifest, err := gp.BuildSourceManifest(ctx, candOID, pol.AllowSubmodules, pol.AllowLFS)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, st, rc, retry,
			pol.ProjectID, targetRef, baseOID, candOID, "", pol.Digest,
			*outEval, nil,
			fmt.Sprintf("build candidate source manifest: %v", err),
		)
	}
	baseManifest, err := gp.BuildSourceManifest(ctx, baseOID, pol.AllowSubmodules, pol.AllowLFS)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, st, rc, retry,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			fmt.Sprintf("build base source manifest: %v", err),
		)
	}
	diffEntries, err := gp.DiffTree(ctx, baseOID, candOID)
	if err != nil {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusInconclusive, oath.ReasonInfraFault, true,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			fmt.Sprintf("diff tree B -> C: %v", err),
		)
	}

	// Parse candidate policy if .oath/policy.json changed on C (P0-12 & P0-R2 hard floor protection).
	// Never swallow ReadBlobAt errors: deleting .oath/policy.json or replacing it with a symlink MUST fail closed!
	proposedPolicyDigest := pol.Digest
	var proposedPolicy *oath.Policy
	candPolRaw, candPolErr := gp.ReadBlobAt(ctx, candOID, policyRelPath)
	if candPolErr == nil {
		candPol, parseErr := polEngine.ParsePolicy(candPolRaw)
		if parseErr != nil {
			st, rc, retry := gateErrDetails(parseErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("parse candidate .oath/policy.json: %v", parseErr),
			)
		}
		if candPol.Digest != "" {
			proposedPolicyDigest = candPol.Digest
		}
		if candPol.Digest != pol.Digest {
			proposedPolicy = candPol
		}
	} else if errors.Is(candPolErr, os.ErrNotExist) {
		if polSource == "base" {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusPolicyViolation, oath.ReasonHardFloorViolation, false,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				"candidate deleted protected .oath/policy.json (hard floors cannot be removed)",
			)
		}
	} else {
		st, rc, retry := gateErrDetails(candPolErr, oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision)
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, st, rc, retry,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			fmt.Sprintf("read candidate .oath/policy.json failed (symlink or invalid object): %v", candPolErr),
		)
	}

	parentSpecDigest := computeSpecDigest(polEngine, pol, baseManifest)
	candSpecDigest := computeSpecDigest(polEngine, pol, candManifest)

	// Load optional read-only --scheduler-state strictly as a BLOCKING source ONLY (R44).
	// Symlink, corrupt JSON, or unsupported schema violations (StatusPolicyViolation) fail
	// closed immediately with exit 5. Missing/unreadable state errors (StatusInconclusive)
	// are retained and enforced AFTER gate.Evaluate so higher-precedence StatusPolicyViolation
	// (exit 5), StatusStale (exit 4), and StatusFailed (exit 1) are never downgraded while
	// missing/unreadable --scheduler-state still NEVER grants admission (ISSUE1-P1-1).
	var (
		schedRecords            []*runner.GroupRecord
		schedPersistentFailures []runner.PersistentFailureRecord
		schedLoadErr            error
	)
	if schedPath := strings.TrimSpace(*schedulerStatePath); schedPath != "" {
		var sErr error
		schedRecords, schedPersistentFailures, sErr = runner.LoadSchedulerSnapshot(schedPath)
		if sErr != nil {
			var ge *oath.GateError
			if errors.As(sErr, &ge) && ge.Status == oath.StatusPolicyViolation {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, ge.Status, ge.ReasonCode, false,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("read --scheduler-state %q (read-only blocking source): %v", schedPath, sErr),
				)
			}
			schedLoadErr = sErr
		}
	}

	view := oath.AuthoritativeView{
		Mode:       "git_only",
		BaseCommit: baseOID,
	}
	view.ViewDigest = computeViewDigest(view)

	// Load allowed_signers AND .oath/revocations strictly from protected B (P0-01).
	allowedSigners, err := loadAllowedSigners(ctx, gp, baseOID, *signersPath, mode)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, st, rc, retry,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			fmt.Sprintf("load allowed_signers: %v", err),
		)
	}
	reqSigners := configuredRequiredSigners(allowedSigners)

	// Load qualified OracleControl records from .oath/oracles.json on B or --oracles (P0-15).
	oracleControls, err := loadOracles(ctx, gp, receiptSvc, baseOID, *oraclesPath, mode)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonOracleNotQualified)
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, st, rc, retry,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			fmt.Sprintf("load oracles: %v", err),
		)
	}

	// Load optional DSSE-signed RegressionSetPointer and bind into AuthoritativeView (P1-06).
	if *regressionPtrPath != "" {
		ptrEnv, ptrErr := loadDSSEEnvelopeFile(*regressionPtrPath)
		if ptrErr != nil {
			st, rc, retry := gateErrDetails(ptrErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("load --regression-pointer %q: %v", *regressionPtrPath, ptrErr),
			)
		}
		bound, bindErr := policy.VerifyAndBindRegressionPointerForPolicy(ptrEnv, allowedSigners, view, pol, now)
		if bindErr != nil {
			st, rc, retry := gateErrDetails(bindErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("verify --regression-pointer %q: %v", *regressionPtrPath, bindErr),
			)
		}
		view = bound.View
	}

	if mode == oath.ModeEnforced && (*gotestJSONPath != "" || *runTests) {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation, false,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			"--gotest-json and --run-tests are not permitted as enforced B2 evidence; provide signed Tier 2+ DSSE envelopes via --outcomes-dir",
		)
	}

	// Load accepted inventory strictly anchored to protected base B (P0-4):
	// 1. Always reject any --inventory path inside the repository working tree.
	// 2. Always check committed `.oath/inventory.json` on protected base B first;
	//    in Mode B2, reject any --inventory override when protected base B commits an inventory.
	if *inventoryPath != "" && isPathInsideDir(*inventoryPath, gp.RepoRoot()) {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusPolicyViolation, oath.ReasonPolicyViolation, false,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			fmt.Sprintf("--inventory %q must not point inside repository working tree %q (P0-4)", *inventoryPath, gp.RepoRoot()),
		)
	}

	acceptedInv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       pol.DefaultProfile,
		Platform:      *platformFlag,
	}
	hasBaseInventory := false
	invLoaded := false

	baseInvRaw, baseInvErr := gp.ReadBlobAt(ctx, baseOID, ".oath/inventory.json")
	if baseInvErr != nil && !errors.Is(baseInvErr, os.ErrNotExist) {
		st, rc, retry := gateErrDetails(baseInvErr, oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision)
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, st, rc, retry,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			fmt.Sprintf("read protected .oath/inventory.json on base %s failed: %v", baseOID, baseInvErr),
		)
	}
	if baseInvErr == nil {
		hasBaseInventory = true
		if *inventoryPath != "" && mode == oath.ModeEnforced {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusPolicyViolation, oath.ReasonPolicyViolation, false,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("--inventory override rejected in Mode B2 because protected base %s commits .oath/inventory.json (P0-4)", baseOID),
			)
		}
		if *inventoryPath == "" || mode == oath.ModeEnforced {
			if err := receiptSvc.DecodeStrictJSON(baseInvRaw, &acceptedInv); err != nil {
				st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("decode protected .oath/inventory.json on base %s: %v", baseOID, err),
				)
			}
			invLoaded = len(acceptedInv.Cases) > 0
		}
	}
	if *inventoryPath != "" && (!hasBaseInventory || mode != oath.ModeEnforced) {
		rawInv, err := readFileBounded(*inventoryPath, maxInputFileBytes)
		if err != nil {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, false,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("read --inventory %q: %v", *inventoryPath, err),
			)
		}
		if err := receiptSvc.DecodeStrictJSON(rawInv, &acceptedInv); err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("decode --inventory %q: %v", *inventoryPath, err),
			)
		}
		invLoaded = len(acceptedInv.Cases) > 0
	}

	// Hardened 3-path profile enrollment validation (R13/R14, P1-8):
	// Reject contradictory flag combinations, reject --new-area when B already has an inventory,
	// reject --baseline-ran-on-b without an actual non-empty inventory, and enforce ValidateEnrollment
	// in Mode B2 whenever neither base B nor an external starting inventory exists.
	impEv := strings.TrimSpace(*impossibilityEvidence)
	hasEnrollFlags := *baselineRanOnB || *baselineLost || *baselineTimedOut || *newArea || *hasPredecessor || impEv != ""
	if *baselineRanOnB && (*newArea || *baselineLost || *baselineTimedOut || impEv != "") {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusPolicyViolation, oath.ReasonPolicyViolation, false,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			"contradictory R13/R14 enrollment flags: --baseline-ran-on-b cannot be combined with --new-area, --baseline-lost, --baseline-timed-out, or --impossibility-evidence",
		)
	}
	if hasBaseInventory && (*newArea || impEv != "") {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusPolicyViolation, oath.ReasonPolicyViolation, false,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			"enrollment flag --new-area/--impossibility-evidence invalid: protected base B already commits .oath/inventory.json",
		)
	}
	if *baselineRanOnB && !invLoaded {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, false,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			"--baseline-ran-on-b requires a non-empty baseline inventory on protected base B or external starting inventory",
		)
	}
	if hasEnrollFlags {
		var indepInv *oath.Inventory
		if invLoaded {
			cp := acceptedInv
			indepInv = &cp
		}
		enrollReq := oath.EnrollmentRequest{
			Profile:                 defaultProfileOrFallback(pol),
			RootManifestAbsentOnB:   *newArea && !hasBaseInventory,
			HasPredecessorOrHistory: *hasPredecessor || hasBaseInventory,
			HasInheritedObligations: *hasPredecessor || hasBaseInventory,
			BaselineLost:            *baselineLost,
			TechnicalImpossibility:  impEv != "",
			ImpossibilityEvidence:   impEv,
			BaselineRanOnB:          *baselineRanOnB && invLoaded,
			BaselineTimedOut:        *baselineTimedOut,
			IndependentInventory:    indepInv,
		}
		if _, enrErr := polEngine.ValidateEnrollment(enrollReq); enrErr != nil {
			st, rc, retry := gateErrDetails(enrErr, oath.StatusInconclusive, oath.ReasonBaselineUnavailable)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("profile enrollment blocked (R13/R14): %v", enrErr),
			)
		}
	}

	// Load assignment snapshot (from --assignments file OR live GitHub PR review API).
	var resolver *review.Resolver
	snap := oath.AssignmentSnapshot{AuthoritativeLookup: false}
	wantGHAssign := strings.TrimSpace(*ghOwner) != "" || strings.TrimSpace(*ghRepo) != "" || *ghPR > 0
	if *assignmentsPath != "" && wantGHAssign {
		return emitGateEarly(
			*jsonOut, *quiet, stdout, stderr,
			mode, oath.StatusPolicyViolation, oath.ReasonPolicyViolation, false,
			pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
			*outEval, nil,
			"cannot combine --assignments with --github-owner/--github-repo/--github-pr",
		)
	}
	if *assignmentsPath != "" {
		loadedSnap, loadedResolver, err := loadAssignments(*assignmentsPath, receiptSvc)
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonAssignmentInvalid)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("load --assignments %q: %v", *assignmentsPath, err),
			)
		}
		snap = loadedSnap
		resolver = loadedResolver
		// P1-R3: In Mode B2, cryptographically verify AuthorizationProof on approved /
		// lifecycle-transitioned assignments against protected B's allowed_signers.
		if mode == oath.ModeEnforced {
			for _, rec := range snap.Assignments {
				switch rec.State {
				case oath.AssignmentApproved, oath.AssignmentReturnedToParent, oath.AssignmentWithdrawn, oath.AssignmentSuperseded:
					if proofErr := review.VerifyAssignmentApprovalProof(rec, allowedSigners, now); proofErr != nil {
						st, rc, retry := gateErrDetails(proofErr, oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid)
						return emitGateEarly(
							*jsonOut, *quiet, stdout, stderr,
							mode, st, rc, retry,
							pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
							*outEval, nil,
							fmt.Sprintf("verify assignment authorization_proof for %q: %v", rec.Key.ChangeID, proofErr),
						)
					}
				}
			}
		}
	} else if wantGHAssign {
		ghClient := &forge.GitHubClient{
			BaseURL: strings.TrimSpace(*ghAPIURL),
			Token:   os.Getenv(strings.TrimSpace(*ghTokenEnv)),
			Owner:   strings.TrimSpace(*ghOwner),
			Repo:    strings.TrimSpace(*ghRepo),
		}
		ghSnap, ghErr := ghClient.FetchPullRequestAssignmentsForTransition(ctx, *ghPR, targetRef, baseOID, candOID, allowedSigners, forge.TransitionAssignmentOptions{
			ProjectID:        pol.ProjectID,
			ParentSpecDigest: parentSpecDigest,
		})
		if ghErr != nil {
			st, rc, retry := gateErrDetails(ghErr, oath.StatusInconclusive, oath.ReasonAssignmentMissing)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("fetch GitHub PR #%d assignments: %v", *ghPR, ghErr),
			)
		}
		snap = ghSnap
		resolver = review.NewResolver(nil)
		if *outAssignments != "" {
			if rawSnap, mErr := json.MarshalIndent(snap, "", "  "); mErr == nil {
				_ = writeFileAtomic(*outAssignments, append(rawSnap, '\n'), 0o600)
			}
		}
		// Enforce personal cryptographic SSHSIG when RequirePersonalSig is set in Mode B2.
		if mode == oath.ModeEnforced && pol.RequirePersonalSig {
			for _, rec := range snap.Assignments {
				switch rec.State {
				case oath.AssignmentApproved, oath.AssignmentReturnedToParent, oath.AssignmentWithdrawn, oath.AssignmentSuperseded:
					if proofErr := review.VerifyAssignmentApprovalProof(rec, allowedSigners, now); proofErr != nil {
						st, rc, retry := gateErrDetails(proofErr, oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid)
						return emitGateEarly(
							*jsonOut, *quiet, stdout, stderr,
							mode, st, rc, retry,
							pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
							*outEval, nil,
							fmt.Sprintf("verify GitHub assignment personal signature for %q: %v", rec.Key.ChangeID, proofErr),
						)
					}
				}
			}
		}
	} else {
		resolver = review.NewResolver(nil)
	}

	// Load and cryptographically verify DSSE VerifierOutcome envelopes from --outcomes-dir.
	var outcomes []*oath.VerifierOutcome
	verifiedSigners := make(map[string]oath.SignerIdentity)
	if *outcomesDir != "" {
		files, err := listJSONFilesSorted(*outcomesDir)
		if err != nil {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusInconclusive, oath.ReasonInfraFault, false,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("list --outcomes-dir %q: %v", *outcomesDir, err),
			)
		}
		for _, fp := range files {
			env, err := loadDSSEEnvelopeFile(fp)
			if err != nil {
				st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("invalid outcome envelope %q: %v", fp, err),
				)
			}
			stmt, signer, err := receiptSvc.VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, allowedSigners, []string{"verifier", "publisher"})
			if err != nil {
				st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("verify outcome envelope %q: %v", fp, err),
				)
			}
			if stmt.PredicateType != oath.PredicateTypeVerifierOutcome {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, false,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("outcome envelope %q has unexpected predicateType %q", fp, stmt.PredicateType),
				)
			}
			vo, err := receiptSvc.ValidateVerifierOutcome(stmt.Predicate, pol.Salt, *expectedObsDigest)
			if err != nil {
				st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("validate verifier outcome %q: %v", fp, err),
				)
			}
			// P0-04: Bind in-toto statement subject digest to exact manifest digest.
			wantSubject := vo.ManifestDigest
			if vo.SubjectKind == oath.SubjectKindImplementation {
				wantSubject = candManifest.Digest
				if vo.ManifestDigest != candManifest.Digest {
					return emitGateEarly(
						*jsonOut, *quiet, stdout, stderr,
						mode, oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, false,
						pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
						*outEval, nil,
						fmt.Sprintf("outcome %q manifest_digest does not match candidate manifest", fp),
					)
				}
			}
			if !statementHasSubjectSHA256(stmt, wantSubject) {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, false,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("outcome envelope %q subject does not bind manifest sha256 %s", fp, wantSubject),
				)
			}
			outcomes = append(outcomes, vo)
			if signer != nil {
				verifiedSigners[vo.RunID] = *signer
			}
		}
	}

	// Optional raw --gotest-json or --run-tests (strictly advisory/unverified Tier 1 observation).
	if *gotestJSONPath != "" || *runTests {
		if mode == oath.ModeEnforced {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation, false,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				"--gotest-json and --run-tests are not permitted as enforced B2 evidence; provide signed Tier 2+ DSSE envelopes via --outcomes-dir",
			)
		}
		sup := runner.NewSupervisor(gotest.NewAdapter())
		spec := oath.RunSpec{
			ProjectID:      pol.ProjectID,
			RunID:          fmt.Sprintf("b1-obs-%d", now.UnixNano()),
			ShardID:        "obs-0",
			WorkDir:        gp.RepoRoot(),
			Platform:       *platformFlag,
			Profile:        pol.DefaultProfile,
			Purpose:        "b1_observation",
			Group:          "observation",
			TrustDomain:    "local-observation",
			IsolationTier:  oath.Tier1,
			IsolationProps: oath.IsolationProperties{},
			NoCache:        *noCache,
			Timeout:        5 * time.Minute,
		}
		var runRes *oath.RunResult
		var runErr error
		if *gotestJSONPath != "" {
			f, openErr := os.Open(*gotestJSONPath)
			if openErr != nil {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusInconclusive, oath.ReasonIncompleteExecution, false,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("open --gotest-json %q: %v", *gotestJSONPath, openErr),
				)
			}
			// Honest advisory parse: ExternalSupervisor is false so raw stream cannot masquerade as independent observation.
			adp := gotest.NewAdapter()
			parseRes, parseErr := adp.ParseStream(f, oath.GoTestParseOptions{
				Platform:             *platformFlag,
				Purpose:              "b1_observation",
				IndependentObserver:  false,
				PreDeclaredPlatforms: pol.PreDeclaredPlatformMap,
			})
			_ = f.Close()
			if parseErr != nil || parseRes == nil || !parseRes.StreamValid {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusInconclusive, oath.ReasonIncompleteExecution, false,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("parse --gotest-json %q failed", *gotestJSONPath),
				)
			}
			verdict := oath.VerdictPass
			if len(parseRes.BuildFailedPkgs) > 0 || len(parseRes.EarlyExitPkgs) > 0 || parseRes.ZeroCaseSuite || len(parseRes.DuplicateCases) > 0 {
				verdict = oath.VerdictFail
			}
			for _, oc := range parseRes.ObservedCases {
				if oc.Status == oath.CasePass {
					continue
				}
				if oc.Status == oath.CaseSkip && gotest.IsCasePlatformExempt(oc.ID, spec.Platform, pol.PreDeclaredPlatformMap) {
					continue
				}
				verdict = oath.VerdictFail
				break
			}
			runRes = &oath.RunResult{
				RunID:          spec.RunID,
				ObservedCases:  parseRes.ObservedCases,
				ExecutionError: oath.NullExecutionError(),
				DomainVerdict:  verdict,
			}
		} else {
			// P1-02: Materialize candidate commit C into an isolated checkout rather than
			// running go test against the ambient working tree.
			isoDir, tmpErr := os.MkdirTemp("", "oath-gate-run-*")
			if tmpErr != nil {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusInconclusive, oath.ReasonInfraFault, true,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("create isolated checkout dir: %v", tmpErr),
				)
			}
			defer os.RemoveAll(isoDir)
			if matErr := gp.MaterializeIsolatedCheckout(ctx, candOID, isoDir); matErr != nil {
				st, rc, retry := gateErrDetails(matErr, oath.StatusInconclusive, oath.ReasonInfraFault)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("materialize candidate %s: %v", candOID, matErr),
				)
			}
			spec.WorkDir = isoDir
			runRes, runErr = sup.RunGoTest(ctx, spec, []string{"./..."})
			if runErr != nil && runRes == nil {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusInconclusive, oath.ReasonInfraFault, true,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("run tests: %v", runErr),
				)
			}
		}
		if runRes != nil {
			outcomes = append(outcomes, &oath.VerifierOutcome{
				SchemaVersion:            oath.SchemaVersionVerifierOutcome,
				ProjectID:                pol.ProjectID,
				SubjectKind:              oath.SubjectKindImplementation,
				ManifestDigest:           candManifest.Digest,
				Purpose:                  spec.Purpose,
				Group:                    spec.Group,
				ObligationRevision:       "observation",
				DependencyManifestDigest: candManifest.Digest,
				PolicyDigest:             pol.Digest,
				SpecIdentity:             candSpecDigest,
				TrustEpoch:               pol.TrustEpoch,
				Salt:                     pol.Salt,
				ObservableInputsDigest:   candManifest.Digest,
				RunID:                    runRes.RunID,
				ShardID:                  spec.ShardID,
				VerifierID:               "local-gotest-advisory",
				VerifierBinaryDigest:     runRes.CommandDigest,
				CheckerID:                "gotest",
				CheckerDigest:            runRes.CommandDigest,
				InvocationDigest:         runRes.InvocationDigest,
				EnvironmentDigest:        runRes.EnvironmentDigest,
				Platform:                 *platformFlag,
				Profile:                  pol.DefaultProfile,
				ActualIsolationTier:      oath.Tier1,
				ActualIsolationProps:     oath.IsolationProperties{},
				TrustDomain:              spec.TrustDomain,
				EvidenceKind:             "go_test_json",
				OracleIndependence:       "candidate_self",
				IndependentObserver:      false,
				Complete:                 true,
				ReplayStatus:             "not_applicable",
				DomainVerdict:            runRes.DomainVerdict,
				ExecutionError:           runRes.ExecutionError,
				Implementation: &oath.ImplOutcomePayload{
					ProducingCommit:       candOID,
					CandidateTree:         candManifest.TreeOID,
					SourceManifest:        *candManifest,
					TestedObjectDigest:    candManifest.Digest,
					EffectiveConfigDigest: pol.Digest,
					ObservedCases:         runRes.ObservedCases,
				},
			})
		}
	}

	// Load and cryptographically verify detached DSSE Waiver envelopes from --waivers-dir (P0-12).
	var waivers []*oath.Waiver
	verifiedWaiverSigners := make(map[string][]oath.SignerIdentity)
	if *waiversDir != "" {
		files, err := listJSONFilesSorted(*waiversDir)
		if err != nil {
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, oath.StatusInconclusive, oath.ReasonInfraFault, false,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("list --waivers-dir %q: %v", *waiversDir, err),
			)
		}
		minQuorum := int(pol.RequiredReviewQuorum)
		if minQuorum < 1 {
			minQuorum = 1
		}
		waiverRoles := []string{"maintainer", "publisher", "owner", "security"}
		for _, fp := range files {
			env, err := loadDSSEEnvelopeFile(fp)
			if err != nil {
				st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("invalid waiver envelope %q: %v", fp, err),
				)
			}
			stmt, signers, err := receipt.VerifyEnvelopeQuorum(env, oath.SSHSIGNamespaceWaiver, allowedSigners, waiverRoles, minQuorum, now)
			if err != nil {
				st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("verify waiver envelope %q: %v", fp, err),
				)
			}
			if stmt.PredicateType != oath.PredicateTypeWaiver {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, false,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("waiver envelope %q has unexpected predicateType %q", fp, stmt.PredicateType),
				)
			}
			predSum := sha256.Sum256(stmt.Predicate)
			if !statementHasSubjectSHA256(stmt, hex.EncodeToString(predSum[:])) {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, false,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("waiver envelope %q subject does not bind waiver payload digest", fp),
				)
			}
			var w oath.Waiver
			if err := receiptSvc.DecodeStrictJSON(stmt.Predicate, &w); err != nil {
				st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, st, rc, retry,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("decode waiver payload %q: %v", fp, err),
				)
			}
			waivers = append(waivers, &w)
			verifiedWaiverSigners[w.WaiverID] = signers
		}
	}

	// Determine live head for staleness check (P1-17): always compare refOID != baseOID,
	// never suppressing head_advanced when refOID == candOID, and fail closed in B2.
	liveHead := *liveHeadFlag
	if liveHead == "" {
		refOID, refErr := gp.RevParse(ctx, targetRef)
		if refErr != nil {
			if mode == oath.ModeEnforced {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, true,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("resolve live target ref %q: %v", targetRef, refErr),
				)
			}
		} else if refOID != baseOID {
			liveHead = refOID
		}
	}

	ev := gate.NewEvaluator(polEngine, receiptSvc, resolver)
	out := ev.Evaluate(oath.GateInput{
		Mode:                      mode,
		Scope:                     "gate",
		ProjectID:                 pol.ProjectID,
		TargetRef:                 targetRef,
		BaseCommit:                baseOID,
		CandidateCommit:           candOID,
		View:                      view,
		Policy:                    pol,
		ProposedPolicy:            proposedPolicy,
		ProposedPolicyDigest:      proposedPolicyDigest,
		ExpectedObservableDigest:  *expectedObsDigest,
		ConfiguredRequiredSigners: reqSigners,
		ParentSpecDigest:          parentSpecDigest,
		CandidateSpecDigest:       candSpecDigest,
		Diff:                      diffEntries,
		SourceManifest:            candManifest,
		AcceptedInventory:         acceptedInv,
		AssignmentSnapshot:        snap,
		VerifierOutcomes:          outcomes,
		VerifiedSigners:           verifiedSigners,
		VerifiedWaiverSigners:     verifiedWaiverSigners,
		Waivers:                   waivers,
		ConsumedWaiverIDs:         consumedWaiverIDs,
		OracleControls:            oracleControls,
		Platform:                  *platformFlag,
		Now:                       now,
		LiveHeadCommit:            liveHead,
	})

	// P1-8 / R13-R14: Never allow Mode B2 to admit StatusEligible without either a
	// protected base-B inventory, an independently supplied starting inventory, or
	// an already-validated enrollment path (preserves higher-precedence stale/policy statuses).
	if mode == oath.ModeEnforced && out.Status == oath.StatusEligible && !hasBaseInventory && !invLoaded && !hasEnrollFlags {
		enrollReq := oath.EnrollmentRequest{
			Profile: defaultProfileOrFallback(pol),
		}
		if _, enrErr := polEngine.ValidateEnrollment(enrollReq); enrErr != nil {
			st, rc, retry := gateErrDetails(enrErr, oath.StatusInconclusive, oath.ReasonBaselineUnavailable)
			return emitGateEarly(
				*jsonOut, *quiet, stdout, stderr,
				mode, st, rc, retry,
				pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
				*outEval, nil,
				fmt.Sprintf("profile enrollment blocked (R13/R14): %v", enrErr),
			)
		}
	}

	// R44 read-only blocking enforcement from --scheduler-state (NEVER grants admission!).
	// Preserves higher-precedence StatusPolicyViolation (exit 5) and StatusStale (exit 4).
	if strings.TrimSpace(*schedulerStatePath) != "" &&
		out.Status != oath.StatusPolicyViolation &&
		out.Status != oath.StatusStale {
		ensureEvalForBlock := func() {
			if out.Evaluation != nil {
				return
			}
			idSum := sha256.Sum256([]byte(pol.ProjectID + "|" + targetRef + "|" + baseOID + "|" + candOID + "|sched-block|" + now.Format(time.RFC3339Nano)))
			out.Evaluation = &oath.GateEvaluation{
				SchemaVersion:      oath.SchemaVersionGateEvaluation,
				EvalID:             "eval-" + hex.EncodeToString(idSum[:12]),
				ProjectID:          pol.ProjectID,
				TargetRef:          targetRef,
				BaseCommit:         baseOID,
				CandidateCommit:    candOID,
				CandidateTree:      candManifest.TreeOID,
				View:               view,
				ActivePolicyDigest: pol.Digest,
				ExpectedSpecDigest: parentSpecDigest,
				ActualSpecDigest:   candSpecDigest,
				EvaluatedAt:        now,
			}
		}

		if schedLoadErr != nil {
			// ISSUE1-P1-1: Missing or unreadable required --scheduler-state MUST NOT grant
			// admission, while preserving higher-precedence StatusFailed (exit 1).
			if out.Status != oath.StatusFailed {
				logDiag(stderr, *quiet, "read --scheduler-state %q failed (blocking admission): %v", *schedulerStatePath, schedLoadErr)
				out.Status = oath.StatusInconclusive
				out.ReasonCode = oath.ReasonIncompleteExecution
				out.ExitCode = oath.ExitIncomplete
				out.Receipt = nil
				ensureEvalForBlock()
				out.Evaluation.Status = oath.StatusInconclusive
				out.Evaluation.ReasonCode = oath.ReasonIncompleteExecution
				out.Evaluation.Retryable = false
				out.Evaluation.OpenObligations = append(out.Evaluation.OpenObligations, oath.OpenObligation{
					ID:         "scheduler_state",
					Kind:       "scheduler_state_unavailable",
					ReasonCode: oath.ReasonIncompleteExecution,
					Detail:     "required_scheduler_state_unavailable",
				})
				f := oath.DiagnosticFinding{
					ReasonCode: oath.ReasonIncompleteExecution,
					Retryable:  false,
				}
				out.Evaluation.Findings = append([]oath.DiagnosticFinding{f}, out.Evaluation.Findings...)
				out.Findings = out.Evaluation.Findings
				out.CLISummary.Status = oath.StatusInconclusive
				out.CLISummary.Reason = oath.ReasonIncompleteExecution
				out.CLISummary.Retryable = false
				out.CLISummary.ReceiptHash = ""
				out.CLISummary.Findings = out.Evaluation.Findings
			}
		} else {
			candTreeContentDigest, treeErr := gitplumb.ComputeTreeContentDigest(candManifest)
			if treeErr != nil {
				return emitGateEarly(
					*jsonOut, *quiet, stdout, stderr,
					mode, oath.StatusInconclusive, oath.ReasonInfraFault, true,
					pol.ProjectID, targetRef, baseOID, candOID, candManifest.TreeOID, pol.Digest,
					*outEval, nil,
					fmt.Sprintf("compute candidate tree content digest for --scheduler-state check: %v", treeErr),
				)
			}
			var (
				matchedV2PF        *runner.PersistentFailureRecord
				unresolvedLegacyPF *runner.PersistentFailureRecord
			)
			for i := range schedPersistentFailures {
				pf := &schedPersistentFailures[i]
				if pf.ProjectID != pol.ProjectID {
					continue
				}
				// Treat both DigestVersion < 2 (legacy b27f332) AND any V2 record lacking
				// required tree/policy/spec matching metadata as unresolved fail-closed (ISSUE1-P2-1).
				if pf.DigestVersion < 2 || pf.TreeContentDigest == "" || pf.PolicyDigest == "" || pf.SpecIdentity == "" {
					if unresolvedLegacyPF == nil {
						unresolvedLegacyPF = pf
					}
					continue
				}
				if matchesGatePersistentFailure(*pf, pol, candTreeContentDigest, candSpecDigest, *platformFlag) {
					matchedV2PF = pf
					break
				}
			}

			switch {
			case matchedV2PF != nil:
				ob := oath.OpenObligation{
					ID:         matchedV2PF.OriginatingRunID,
					Kind:       "persistent_domain_failure",
					ReasonCode: oath.ReasonRequiredCaseFailed,
					Detail:     "originating_run_id=" + matchedV2PF.OriginatingRunID,
				}
				if out.Status != oath.StatusFailed {
					out.Status = oath.StatusFailed
					out.ReasonCode = oath.ReasonRequiredCaseFailed
					out.ExitCode = oath.ExitFailed
					out.Receipt = nil
					ensureEvalForBlock()
					out.Evaluation.Status = oath.StatusFailed
					out.Evaluation.ReasonCode = oath.ReasonRequiredCaseFailed
					out.Evaluation.Retryable = false
					out.Evaluation.OpenObligations = append(out.Evaluation.OpenObligations, ob)
					f := oath.DiagnosticFinding{
						ReasonCode: oath.ReasonRequiredCaseFailed,
						CaseID:     matchedV2PF.OriginatingRunID,
						Retryable:  false,
					}
					out.Evaluation.Findings = append([]oath.DiagnosticFinding{f}, out.Evaluation.Findings...)
					out.Findings = out.Evaluation.Findings
					out.CLISummary.Status = oath.StatusFailed
					out.CLISummary.Reason = oath.ReasonRequiredCaseFailed
					out.CLISummary.Retryable = false
					out.CLISummary.CaseID = matchedV2PF.OriginatingRunID
					out.CLISummary.ReceiptHash = ""
					out.CLISummary.Findings = out.Evaluation.Findings
				} else if out.Evaluation != nil {
					hasLink := false
					for _, existing := range out.Evaluation.OpenObligations {
						if existing.ID == matchedV2PF.OriginatingRunID {
							hasLink = true
							break
						}
					}
					if !hasLink {
						out.Evaluation.OpenObligations = append(out.Evaluation.OpenObligations, ob)
					}
				}

			case unresolvedLegacyPF != nil && out.Status != oath.StatusFailed:
				out.Status = oath.StatusInconclusive
				out.ReasonCode = oath.ReasonIncompleteExecution
				out.ExitCode = oath.ExitIncomplete
				out.Receipt = nil
				ensureEvalForBlock()
				out.Evaluation.Status = oath.StatusInconclusive
				out.Evaluation.ReasonCode = oath.ReasonIncompleteExecution
				out.Evaluation.Retryable = false
				out.Evaluation.OpenObligations = append(out.Evaluation.OpenObligations, oath.OpenObligation{
					ID:         unresolvedLegacyPF.OriginatingRunID,
					Kind:       "legacy_persistent_failure",
					ReasonCode: oath.ReasonIncompleteExecution,
					Detail:     "unresolved_legacy_v1_originating_run_id=" + unresolvedLegacyPF.OriginatingRunID,
				})
				f := oath.DiagnosticFinding{
					ReasonCode: oath.ReasonIncompleteExecution,
					CaseID:     unresolvedLegacyPF.OriginatingRunID,
					Retryable:  false,
				}
				out.Evaluation.Findings = append([]oath.DiagnosticFinding{f}, out.Evaluation.Findings...)
				out.Findings = out.Evaluation.Findings
				out.CLISummary.Status = oath.StatusInconclusive
				out.CLISummary.Reason = oath.ReasonIncompleteExecution
				out.CLISummary.Retryable = false
				out.CLISummary.CaseID = unresolvedLegacyPF.OriginatingRunID
				out.CLISummary.ReceiptHash = ""
				out.CLISummary.Findings = out.Evaluation.Findings

			case out.Status == oath.StatusEligible:
				for _, rec := range schedRecords {
					if rec == nil || !rec.Frozen || rec.Key.ProjectID != pol.ProjectID {
						continue
					}
					// Match exact candidate commit group OR legacy non-"commit:" frozen groups (ISSUE1-P2-2).
					if rec.Key.Group != "commit:"+candOID && strings.HasPrefix(rec.Key.Group, "commit:") {
						continue
					}
					freezeRC := oath.SafeReasonCode(rec.FreezeReason)
					if freezeRC == oath.ReasonPolicyViolation && rec.FreezeReason == "" {
						freezeRC = oath.ReasonAuthoritativeConflict
					}
					out.Status = oath.StatusInconclusive
					out.ReasonCode = freezeRC
					out.ExitCode = oath.ExitIncomplete
					out.Receipt = nil
					ensureEvalForBlock()
					out.Evaluation.Status = oath.StatusInconclusive
					out.Evaluation.ReasonCode = freezeRC
					out.Evaluation.Retryable = false
					out.Evaluation.OpenObligations = append(out.Evaluation.OpenObligations, oath.OpenObligation{
						ID:         rec.ActiveRunID,
						Kind:       "frozen_execution_group",
						ReasonCode: freezeRC,
						Detail:     "originating_run_id=" + rec.ActiveRunID,
					})
					f := oath.DiagnosticFinding{
						ReasonCode: freezeRC,
						CaseID:     rec.ActiveRunID,
						Retryable:  false,
					}
					out.Evaluation.Findings = []oath.DiagnosticFinding{f}
					out.Findings = out.Evaluation.Findings
					out.CLISummary.Status = oath.StatusInconclusive
					out.CLISummary.Reason = freezeRC
					out.CLISummary.Retryable = false
					out.CLISummary.CaseID = rec.ActiveRunID
					out.CLISummary.ReceiptHash = ""
					out.CLISummary.Findings = out.Evaluation.Findings
					break
				}
			}
		}
	}

	summary := out.CLISummary

	if out.Status == oath.StatusEligible && out.Receipt != nil {
		if out.Receipt.ProposedPolicyDigest == "" {
			out.Receipt.ProposedPolicyDigest = proposedPolicyDigest
		}
		if *consumeWaivers && bindingStore != nil {
			for _, wid := range out.Receipt.WaiverRefs {
				if cErr := bindingStore.MarkWaiverConsumed(wid); cErr != nil {
					logDiag(stderr, *quiet, "mark waiver %q consumed: %v", wid, cErr)
					return int(oath.ExitIncomplete)
				}
			}
		}
		hash, hashErr := receiptSvc.SHA256Canonical(out.Receipt)
		if hashErr == nil {
			summary.ReceiptHash = hash
		}
		if *outReceipt != "" {
			var outBytes []byte
			if *receiptKeySpec != "" {
				rPriv, kErr := loadEd25519PrivateKey(*receiptKeySpec)
				if kErr != nil {
					logDiag(stderr, *quiet, "load --receipt-key: %v", kErr)
					return int(oath.ExitIncomplete)
				}
				env, sErr := signAdmissionReceiptEnvelope(out.Receipt, *receiptKeyID, rPriv)
				if sErr != nil {
					logDiag(stderr, *quiet, "sign admission receipt DSSE envelope: %v", sErr)
					return int(oath.ExitIncomplete)
				}
				envRaw, mErr := json.MarshalIndent(env, "", "  ")
				if mErr != nil {
					logDiag(stderr, *quiet, "marshal receipt DSSE envelope: %v", mErr)
					return int(oath.ExitIncomplete)
				}
				outBytes = append(envRaw, '\n')
			} else {
				raw, mErr := json.MarshalIndent(out.Receipt, "", "  ")
				if mErr != nil {
					logDiag(stderr, *quiet, "marshal receipt: %v", mErr)
					return int(oath.ExitIncomplete)
				}
				outBytes = append(raw, '\n')
			}
			if wErr := writeFileAtomic(*outReceipt, outBytes, 0o600); wErr != nil {
				logDiag(stderr, *quiet, "write --out-receipt %q: %v", *outReceipt, wErr)
				return int(oath.ExitIncomplete)
			}
		}
	} else if out.Evaluation != nil {
		// R52: Quarantine raw/sensitive diagnostics strictly inside separate --audit-dir
		// BEFORE sanitizing out.Evaluation for durable BindingStore history and --out-eval.
		persistStatus := out.Status
		persistReason := out.ReasonCode
		persistFailed := false
		if persistCfg.auditDir != "" {
			auditPayload := buildGateAuditPayload(mode, out, outcomes)
			auditDigest, auditErr := writeGateAuditRecord(persistCfg.auditDir, out.ReasonCode, auditPayload)
			if auditErr != nil {
				st, rc, _ := gateErrDetails(auditErr, oath.StatusInconclusive, oath.ReasonInfraFault)
				logDiag(stderr, *quiet, "write R52 audit record to --audit-dir %q: %v", persistCfg.auditDir, auditErr)
				persistFailed = true
				if st == oath.StatusPolicyViolation {
					persistStatus = oath.StatusPolicyViolation
					persistReason = rc
				} else if persistStatus != oath.StatusPolicyViolation {
					persistStatus = oath.StatusInconclusive
					persistReason = rc
				}
			} else {
				out.Evaluation.AuditRecordDigest = auditDigest
			}
		}

		// R52: Enforce identical sanitization across BindingStore, --out-eval, and stdout summary
		// (including resyncing summary.CaseID per P2-P2-1).
		sanitizedEval := receipt.SanitizeGateEvaluation(*out.Evaluation)
		*out.Evaluation = sanitizedEval
		summary.Findings = sanitizedEval.Findings
		if len(sanitizedEval.Findings) > 0 {
			summary.CaseID = sanitizedEval.Findings[0].CaseID
		} else {
			summary.CaseID = ""
		}

		// R43: Durably persist non-eligible GateEvaluation referencing reused candidate C
		// into protected BindingStore history without consuming the write-once eligible slot.
		if !persistFailed && persistCfg.bindingStore != nil {
			if recErr := persistCfg.bindingStore.RecordEvaluation(out.Evaluation); recErr != nil {
				st, rc, _ := gateErrDetails(recErr, oath.StatusInconclusive, oath.ReasonInfraFault)
				logDiag(stderr, *quiet, "persist blocked GateEvaluation to --binding-store: %v", recErr)
				if st == oath.StatusPolicyViolation {
					persistFailed = true
					persistStatus = oath.StatusPolicyViolation
					persistReason = rc
				} else if mode == oath.ModeEnforced {
					persistFailed = true
					if persistStatus != oath.StatusPolicyViolation {
						persistStatus = oath.StatusInconclusive
						persistReason = rc
					}
				}
			}
		}

		if persistFailed {
			// P2-P1-4: Preserve --json single-object stdout contract even on persistence/symlink failure.
			summary.Status = persistStatus
			summary.Reason = oath.SafeReasonCode(persistReason)
			if persistStatus == oath.StatusPolicyViolation {
				summary.CaseID = ""
				summary.Findings = []oath.DiagnosticFinding{{ReasonCode: summary.Reason}}
			}
			out.ExitCode = oath.ExitCodeForStatus(persistStatus)
		} else if *outEval != "" {
			raw, mErr := json.MarshalIndent(out.Evaluation, "", "  ")
			if mErr != nil {
				logDiag(stderr, *quiet, "marshal evaluation: %v", mErr)
				return int(oath.ExitIncomplete)
			}
			if wErr := writeFileAtomic(*outEval, append(raw, '\n'), 0o600); wErr != nil {
				logDiag(stderr, *quiet, "write --out-eval %q: %v", *outEval, wErr)
				return int(oath.ExitIncomplete)
			}
		}
	}

	if *jsonOut {
		if err := emitJSON(stdout, summary); err != nil {
			logDiag(stderr, *quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !*quiet {
		fmt.Fprintf(stdout, "gate (mode=%s): status=%s reason=%s", summary.Mode, summary.Status, summary.Reason)
		if summary.CaseID != "" {
			fmt.Fprintf(stdout, " case=%s", summary.CaseID)
		}
		if summary.ReceiptHash != "" {
			fmt.Fprintf(stdout, " receipt=%s", summary.ReceiptHash[:12])
		}
		fmt.Fprintln(stdout)
	}
	return int(out.ExitCode)
}

func matchesGatePersistentFailure(
	pf runner.PersistentFailureRecord,
	pol *oath.Policy,
	candTreeContentDigest, candSpecDigest, platform string,
) bool {
	if pf.DigestVersion < 2 || pol == nil || pf.ProjectID != pol.ProjectID {
		return false
	}
	if pf.TreeContentDigest == "" || pf.TreeContentDigest != candTreeContentDigest {
		return false
	}
	if pf.PolicyDigest == "" || pf.PolicyDigest != pol.Digest {
		return false
	}
	if pf.SpecIdentity == "" || pf.SpecIdentity != candSpecDigest {
		return false
	}
	if pf.Platform != "" && platform != "" && pf.Platform != platform {
		return false
	}
	if pf.Profile != "" {
		if len(pol.RequiredProfiles) > 0 {
			if !slices.Contains(pol.RequiredProfiles, pf.Profile) && pf.Profile != pol.DefaultProfile {
				return false
			}
		} else if pol.DefaultProfile != "" && pf.Profile != pol.DefaultProfile {
			return false
		}
	}
	if pf.VerifierID != "" && len(pol.RequiredVerifiers) > 0 {
		if !slices.Contains(pol.RequiredVerifiers, pf.VerifierID) {
			return false
		}
	}
	return true
}

func loadAssignments(path string, receiptSvc *receipt.Service) (oath.AssignmentSnapshot, *review.Resolver, error) {
	raw, err := readFileBounded(path, maxInputFileBytes)
	if err != nil {
		return oath.AssignmentSnapshot{}, nil, err
	}
	if err := receipt.RejectDuplicateKeys(raw); err != nil {
		return oath.AssignmentSnapshot{}, nil, err
	}
	var peek map[string]json.RawMessage
	if err := json.Unmarshal(raw, &peek); err != nil {
		return oath.AssignmentSnapshot{}, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid assignments JSON", false, err)
	}
	// Direct AssignmentSnapshot format?
	if _, hasLookup := peek["authoritative_lookup"]; hasLookup {
		var snap oath.AssignmentSnapshot
		if err := receiptSvc.DecodeStrictJSON(raw, &snap); err != nil {
			return oath.AssignmentSnapshot{}, nil, err
		}
		return snap, review.NewResolver(nil), nil
	}
	// review.Store format.
	store, err := review.NewStore(path)
	if err != nil {
		return oath.AssignmentSnapshot{}, nil, err
	}
	sum := sha256.Sum256(raw)
	snap := store.Snapshot("snap-"+hex.EncodeToString(sum[:8]), nil)
	return snap, review.NewResolver(store), nil
}

type gatePersistConfig struct {
	bindingStore *publish.BindingStore
	auditDir     string
}

type gateAuditOutcomeDiag struct {
	RunID          string                 `json:"run_id"`
	VerifierID     string                 `json:"verifier_id,omitempty"`
	Profile        string                 `json:"profile,omitempty"`
	Purpose        string                 `json:"purpose,omitempty"`
	DomainVerdict  oath.DomainVerdict     `json:"domain_verdict,omitempty"`
	Complete       bool                   `json:"complete"`
	ExecutionError oath.NullableError     `json:"execution_error"`
	FailedCases    []gateAuditCaseDiag    `json:"failed_cases,omitempty"`
}

type gateAuditCaseDiag struct {
	ID         string                 `json:"id"`
	Status     oath.CaseOutcomeStatus `json:"status"`
	Diagnostic string                 `json:"diagnostic,omitempty"`
}

type gateAuditPayload struct {
	SchemaVersion      string                   `json:"schema_version"`
	Scope              string                   `json:"scope"`
	Mode               oath.DeploymentMode      `json:"mode"`
	EvalID             string                   `json:"eval_id,omitempty"`
	ProjectID          string                   `json:"project_id,omitempty"`
	TargetRef          string                   `json:"target_ref,omitempty"`
	BaseCommit         string                   `json:"base_commit,omitempty"`
	CandidateCommit    string                   `json:"candidate_commit,omitempty"`
	Status             oath.GateStatus          `json:"status"`
	ReasonCode         string                   `json:"reason_code"`
	DiagnosticMessage  string                   `json:"diagnostic_message,omitempty"`
	ProhibitedFindings []oath.DiagnosticFinding `json:"prohibited_findings,omitempty"`
	ReviewReasons      []oath.OpenDecision      `json:"review_reasons,omitempty"`
	TouchedControls    []string                 `json:"touched_controls,omitempty"`
	TouchedSpecs       []string                 `json:"touched_specs,omitempty"`
	EscapingSymlinks   []string                 `json:"escaping_symlinks,omitempty"`
	PlatformCollisions []string                 `json:"platform_collisions,omitempty"`
	OpenObligations    []oath.OpenObligation    `json:"open_obligations,omitempty"`
	OpenDecisions      []oath.OpenDecision      `json:"open_decisions,omitempty"`
	Findings           []oath.DiagnosticFinding `json:"findings,omitempty"`
	OutcomeDiagnostics []gateAuditOutcomeDiag   `json:"outcome_diagnostics,omitempty"`
	EvaluatedAt        time.Time                `json:"evaluated_at"`
}

func buildGateAuditPayload(mode oath.DeploymentMode, out *oath.GateOutput, outcomes []*oath.VerifierOutcome) gateAuditPayload {
	p := gateAuditPayload{
		SchemaVersion: "oath.audit-payload/v1",
		Scope:         "gate",
		Mode:          mode,
		Status:        out.Status,
		ReasonCode:    oath.SafeReasonCode(out.ReasonCode),
		Findings:      out.Findings,
		EvaluatedAt:   time.Now().UTC(),
	}
	if out.Evaluation != nil {
		p.EvalID = out.Evaluation.EvalID
		p.ProjectID = out.Evaluation.ProjectID
		p.TargetRef = out.Evaluation.TargetRef
		p.BaseCommit = out.Evaluation.BaseCommit
		p.CandidateCommit = out.Evaluation.CandidateCommit
		p.OpenObligations = out.Evaluation.OpenObligations
		p.OpenDecisions = out.Evaluation.OpenDecisions
		if !out.Evaluation.EvaluatedAt.IsZero() {
			p.EvaluatedAt = out.Evaluation.EvaluatedAt
		}
	}
	if out.DiffClass != nil {
		p.ProhibitedFindings = out.DiffClass.ProhibitedFindings
		p.ReviewReasons = out.DiffClass.ReviewReasons
		p.TouchedControls = out.DiffClass.ControlPathsTouched
		p.TouchedSpecs = out.DiffClass.SpecPathsTouched
		p.EscapingSymlinks = out.DiffClass.EscapingSymlinks
		p.PlatformCollisions = out.DiffClass.PlatformCollisions
	}
	for _, o := range outcomes {
		if o == nil {
			continue
		}
		var failedCases []gateAuditCaseDiag
		if o.Implementation != nil {
			for _, oc := range o.Implementation.ObservedCases {
				if oc.Status != oath.CasePass {
					failedCases = append(failedCases, gateAuditCaseDiag{
						ID:         oc.ID,
						Status:     oc.Status,
						Diagnostic: oc.Diagnostic,
					})
				}
			}
		}
		if o.DomainVerdict != oath.VerdictPass || !o.Complete || !o.ExecutionError.IsExplicitNull() || len(failedCases) > 0 {
			p.OutcomeDiagnostics = append(p.OutcomeDiagnostics, gateAuditOutcomeDiag{
				RunID:          o.RunID,
				VerifierID:     o.VerifierID,
				Profile:        o.Profile,
				Purpose:        o.Purpose,
				DomainVerdict:  o.DomainVerdict,
				Complete:       o.Complete,
				ExecutionError: o.ExecutionError,
				FailedCases:    failedCases,
			})
		}
	}
	return p
}

func writeGateAuditRecord(auditDir, reasonCode string, payload any) (string, error) {
	if strings.TrimSpace(auditDir) == "" {
		return "", nil
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "marshal audit payload", false, err)
	}
	raw = append(raw, '\n')
	rec, err := receipt.WriteAuditEntry(auditDir, raw, receipt.DefaultMaxAuditBytes, reasonCode, receipt.DefaultAuditRetention)
	if err != nil {
		return "", err
	}
	return rec.IntegrityDigest, nil
}

func emitGateEarlyWithPersist(
	persistCfg gatePersistConfig,
	jsonOut, quiet bool,
	stdout, stderr io.Writer,
	mode oath.DeploymentMode,
	status oath.GateStatus,
	reason string,
	retryable bool,
	projectID, targetRef, baseOID, candOID, candTree, policyDigest string,
	outEval string,
	findings []oath.DiagnosticFinding,
	diagMsg string,
) int {
	logDiag(stderr, quiet, "%s", diagMsg)
	safeReason := oath.SafeReasonCode(reason)
	if len(findings) == 0 {
		findings = []oath.DiagnosticFinding{{ReasonCode: safeReason, Retryable: retryable}}
	}

	now := time.Now().UTC()
	idSum := sha256.Sum256([]byte(projectID + "|" + targetRef + "|" + baseOID + "|" + candOID + "|" + string(status) + "|" + safeReason + "|" + now.Format(time.RFC3339Nano)))
	evalID := "eval-" + hex.EncodeToString(idSum[:12])

	auditDigest := ""
	if persistCfg.auditDir != "" {
		rawPayload := gateAuditPayload{
			SchemaVersion:     "oath.audit-payload/v1",
			Scope:             "gate",
			Mode:              mode,
			EvalID:            evalID,
			ProjectID:         projectID,
			TargetRef:         targetRef,
			BaseCommit:        baseOID,
			CandidateCommit:   candOID,
			Status:            status,
			ReasonCode:        safeReason,
			DiagnosticMessage: diagMsg,
			Findings:          findings,
			EvaluatedAt:       now,
		}
		d, auditErr := writeGateAuditRecord(persistCfg.auditDir, safeReason, rawPayload)
		if auditErr != nil {
			st, rc, _ := gateErrDetails(auditErr, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, quiet, "write R52 audit record to --audit-dir %q: %v", persistCfg.auditDir, auditErr)
			if st == oath.StatusPolicyViolation {
				status = oath.StatusPolicyViolation
				safeReason = rc
			} else if status != oath.StatusPolicyViolation {
				status = oath.StatusInconclusive
				safeReason = rc
			}
		} else {
			auditDigest = d
		}
	}

	view := oath.AuthoritativeView{
		Mode:       "git_only",
		BaseCommit: baseOID,
	}
	view.ViewDigest = computeViewDigest(view)
	ev := receipt.SanitizeGateEvaluation(oath.GateEvaluation{
		SchemaVersion:      oath.SchemaVersionGateEvaluation,
		EvalID:             evalID,
		ProjectID:          projectID,
		TargetRef:          targetRef,
		BaseCommit:         baseOID,
		CandidateCommit:    candOID,
		CandidateTree:      candTree,
		View:               view,
		Status:             status,
		ReasonCode:         safeReason,
		Retryable:          retryable,
		ActivePolicyDigest: policyDigest,
		Findings:           findings,
		AuditRecordDigest:  auditDigest,
		EvaluatedAt:        now,
	})

	if persistCfg.bindingStore != nil &&
		strings.TrimSpace(projectID) != "" &&
		strings.TrimSpace(targetRef) != "" &&
		strings.TrimSpace(baseOID) != "" &&
		strings.TrimSpace(candOID) != "" {
		if recErr := persistCfg.bindingStore.RecordEvaluation(&ev); recErr != nil {
			st, rc, _ := gateErrDetails(recErr, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, quiet, "persist early GateEvaluation to --binding-store: %v", recErr)
			if st == oath.StatusPolicyViolation {
				status = oath.StatusPolicyViolation
				safeReason = rc
				ev.Status = status
				ev.ReasonCode = safeReason
				ev = receipt.SanitizeGateEvaluation(ev)
			} else if mode == oath.ModeEnforced && status != oath.StatusPolicyViolation {
				status = oath.StatusInconclusive
				safeReason = rc
				ev.Status = status
				ev.ReasonCode = safeReason
			}
		}
	}

	if outEval != "" {
		if raw, err := json.MarshalIndent(&ev, "", "  "); err == nil {
			_ = writeFileAtomic(outEval, append(raw, '\n'), 0o600)
		}
	}
	summary := oath.CLISummary{
		Scope:      "gate",
		Mode:       mode,
		Status:     status,
		Reason:     safeReason,
		Retryable:  retryable,
		BaseCommit: baseOID,
		Candidate:  candOID,
		Findings:   ev.Findings,
	}
	if jsonOut {
		if err := emitJSON(stdout, summary); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "gate (mode=%s): status=%s reason=%s\n", mode, status, safeReason)
	}
	return int(oath.ExitCodeForStatus(status))
}
