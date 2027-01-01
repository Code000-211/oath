package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/adapter/gotest"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
	formaldesign "github.com/Code000-211/oath/profiles/formal-design"
)

type specProposalRequest struct {
	ProjectID        string               `json:"project_id,omitempty"`
	ParentSpecDigest string               `json:"parent_spec_digest,omitempty"`
	AffectedIDs      []string             `json:"affected_ids,omitempty"`
	Clauses          []specProposalClause `json:"clauses,omitempty"`
	Graph            *spec.ContractGraph  `json:"graph,omitempty"`
	PriorGraph       *spec.ContractGraph  `json:"prior_graph,omitempty"`
	Packages         []string             `json:"packages,omitempty"`
	ExpectedCases    []string             `json:"expected_cases,omitempty"`
}

type specProposalClause struct {
	ID      string `json:"id"`
	Op      string `json:"op,omitempty"`
	Summary string `json:"summary,omitempty"`
}

type specDerivedObligation struct {
	ID                    string           `json:"id"`
	NodeID                string           `json:"node_id"`
	SubjectKind           oath.SubjectKind `json:"subject_kind"`
	CheckKind             string           `json:"check_kind"`
	ExpectedSolverVerdict string           `json:"expected_solver_verdict,omitempty"`
	Mandatory             bool             `json:"mandatory"`
}

type specCheckSummary struct {
	Scope              string                   `json:"scope"`
	Mode               oath.DeploymentMode      `json:"mode"`
	Advisory           bool                     `json:"advisory"`
	Status             oath.GateStatus          `json:"status"`
	LocalStatus        string                   `json:"local_status"`
	ProtectedStatus    string                   `json:"protected_status"`
	Reason             string                   `json:"reason,omitempty"`
	Retryable          bool                     `json:"retryable"`
	BaseCommit         string                   `json:"base_commit,omitempty"`
	Candidate          string                   `json:"candidate_commit,omitempty"`
	SelectedPackages   []string                 `json:"selected_packages,omitempty"`
	FullScope          *bool                    `json:"full_scope,omitempty"`
	SpecRevision       string                   `json:"spec_revision"`
	AffectedIDs        []string                 `json:"affected_ids,omitempty"`
	DerivedObligations []specDerivedObligation  `json:"derived_obligations,omitempty"`
	ObservedCases      []oath.ObservedCase      `json:"observed_cases,omitempty"`
	OpenDecisions      []oath.OpenDecision      `json:"open_decisions,omitempty"`
	Findings           []oath.DiagnosticFinding `json:"findings,omitempty"`
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	noCache := fs.Bool("no-cache", false, "bypass result caches and force -count=1")
	repoDir := fs.String("repo", ".", "path to Git repository")
	baseRev := fs.String("base", "", "base commit/rev (defaults to candidate or HEAD)")
	candRev := fs.String("candidate", "", "candidate commit/rev (defaults to HEAD)")
	specSrc := fs.String("spec", "", "spec proposal input ('-' for stdin)")
	classifyOnly := fs.Bool("classify-only", false, "run non-cancellable manifest + diff classification only without materializing or executing candidate code")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}
	packages := fs.Args()
	// P2-04: reject flag-like positional arguments (e.g. "-count=0") that could override -count=1.
	for _, pkg := range packages {
		if strings.HasPrefix(pkg, "-") {
			return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "", "", nil, fmt.Sprintf("positional package argument must not start with '-': %q", pkg))
		}
	}

	ctx := context.Background()
	receiptSvc := receipt.NewService()
	polEngine := policy.NewEngine()

	if *specSrc != "" {
		if *classifyOnly {
			return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "", "", nil, "--classify-only cannot be combined with --spec")
		}
		return runCheckSpec(ctx, *specSrc, *repoDir, *baseRev, *candRev, *noCache, *jsonOut, *quiet, packages, stdin, stdout, stderr, receiptSvc)
	}

	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInfraFault, "", "", nil, fmt.Sprintf("open repo: %v", err))
	}

	candRef := *candRev
	if candRef == "" {
		candRef = "HEAD"
	}
	candOID, err := gp.RevParse(ctx, candRef)
	if err != nil {
		return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, "", "", nil, fmt.Sprintf("resolve candidate %q: %v", candRef, err))
	}

	baseOID := candOID
	if *baseRev != "" {
		baseOID, err = gp.RevParse(ctx, *baseRev)
		if err != nil {
			return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, "", candOID, nil, fmt.Sprintf("resolve base %q: %v", *baseRev, err))
		}
	}

	var pol *oath.Policy
	if rawPol, readErr := gp.ReadBlobAt(ctx, baseOID, policyRelPath); readErr == nil {
		if parsed, parseErr := polEngine.ParsePolicy(rawPol); parseErr == nil {
			pol = parsed
		}
	}

	var findings []oath.DiagnosticFinding
	status := oath.StatusEligible
	reason := oath.ReasonOK
	retryable := false

	manifest, err := gp.BuildSourceManifest(ctx, candOID, pol != nil && pol.AllowSubmodules, pol != nil && pol.AllowLFS)
	if err != nil {
		st, rc, _ := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		return emitCheckError(*jsonOut, *quiet, stdout, stderr, st, rc, baseOID, candOID, nil, fmt.Sprintf("build source manifest: %v", err))
	}

	var diffEntries []oath.GitDiffEntry
	if baseOID != candOID {
		diffEntries, err = gp.DiffTree(ctx, baseOID, candOID)
		if err != nil {
			return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInfraFault, baseOID, candOID, nil, fmt.Sprintf("diff tree: %v", err))
		}
	}

	diffRes, err := polEngine.ClassifyDiff(pol, diffEntries, manifest)
	if err != nil {
		return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInfraFault, baseOID, candOID, nil, fmt.Sprintf("classify diff: %v", err))
	}

	if diffRes.Class == oath.ChangeClassPolicyViolation {
		for _, f := range diffRes.ProhibitedFindings {
			findings = append(findings, receiptSvc.SanitizePeerFinding(f, true))
		}
		if len(findings) == 0 {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonPolicyViolation})
		}
		status = oath.StatusPolicyViolation
		reason = oath.SafeReasonCode(findings[0].ReasonCode)
		return emitCheckSummary(*jsonOut, *quiet, stdout, stderr, oath.CLISummary{
			Scope:      "check",
			Mode:       oath.ModeLocal,
			Status:     status,
			Reason:     reason,
			CaseID:     findings[0].CaseID,
			Retryable:  false,
			BaseCommit: baseOID,
			Candidate:  candOID,
			Findings:   findings,
		})
	}

	if diffRes.Class == oath.ChangeClassInconclusive {
		status = oath.StatusInconclusive
		reason = oath.ReasonZoneAmbiguous
		if len(diffRes.ReviewReasons) > 0 && diffRes.ReviewReasons[0].ReasonCode != "" {
			reason = oath.SafeReasonCode(diffRes.ReviewReasons[0].ReasonCode)
		}
		for _, d := range diffRes.ReviewReasons {
			findings = append(findings, oath.DiagnosticFinding{
				ReasonCode: oath.SafeReasonCode(d.ReasonCode),
				Path:       d.Scope,
			})
		}
		if len(findings) == 0 {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason})
		}
		return emitCheckSummary(*jsonOut, *quiet, stdout, stderr, oath.CLISummary{
			Scope:      "check",
			Mode:       oath.ModeLocal,
			Status:     status,
			Reason:     reason,
			Retryable:  false,
			BaseCommit: baseOID,
			Candidate:  candOID,
			Findings:   findings,
		})
	}

	if diffRes.Class == oath.ChangeClassReviewRequired {
		status = oath.StatusReviewRequired
		reason = oath.ReasonControlChangeUnapproved
		if len(diffRes.SpecPathsTouched) > 0 {
			reason = oath.ReasonSpecUnapprovedEdit
		}
		for _, d := range diffRes.ReviewReasons {
			findings = append(findings, oath.DiagnosticFinding{
				ReasonCode: oath.SafeReasonCode(d.ReasonCode),
				Path:       d.Scope,
			})
		}
	}

	// P0-R2-01: In --classify-only mode (used by CI preflight), stop immediately after
	// manifest + diff classification so ZERO candidate code is ever materialized or executed.
	if *classifyOnly {
		return emitCheckSummary(*jsonOut, *quiet, stdout, stderr, oath.CLISummary{
			Scope:      "check",
			Mode:       oath.ModeLocal,
			Status:     status,
			Reason:     reason,
			Retryable:  false,
			BaseCommit: baseOID,
			Candidate:  candOID,
			Findings:   findings,
		})
	}

	// Determine Go packages to execute (voluntary local advisory Tier 1).
	runDir := gp.RepoRoot()
	if *candRev != "" {
		// P1-02: When --candidate is explicitly passed, materialize candOID into an
		// isolated checkout so go test executes exact commit C rather than dirty working tree.
		isoDir, tmpErr := os.MkdirTemp("", "oath-check-run-*")
		if tmpErr != nil {
			return emitCheckError(*jsonOut, *quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInfraFault, baseOID, candOID, nil, fmt.Sprintf("create isolated checkout dir: %v", tmpErr))
		}
		defer os.RemoveAll(isoDir)
		if matErr := gp.MaterializeIsolatedCheckout(ctx, candOID, isoDir); matErr != nil {
			st, rc, _ := gateErrDetails(matErr, oath.StatusInconclusive, oath.ReasonInfraFault)
			return emitCheckError(*jsonOut, *quiet, stdout, stderr, st, rc, baseOID, candOID, nil, fmt.Sprintf("materialize candidate %s: %v", candOID, matErr))
		}
		runDir = isoDir
	}

	runPkgs := packages
	fullScope := len(packages) == 0
	if len(runPkgs) == 0 {
		if _, statErr := os.Stat(filepath.Join(runDir, "go.mod")); statErr == nil {
			runPkgs = []string{"./..."}
		}
	} else {
		for _, p := range runPkgs {
			if p == "./..." {
				fullScope = true
				break
			}
		}
	}

	if len(runPkgs) > 0 {
		sup := runner.NewSupervisor(gotest.NewAdapter())
		localCacheDir, cacheErr := resolveLocalBuildCacheDir(gp.RepoRoot(), *noCache)
		if cacheErr != nil {
			st, rc, _ := gateErrDetails(cacheErr, oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation)
			return emitCheckError(*jsonOut, *quiet, stdout, stderr, st, rc, baseOID, candOID, nil, fmt.Sprintf("local build cache rejected: %v", cacheErr))
		}
		spec := oath.RunSpec{
			ProjectID:     projectIDOrDefault(pol, filepath.Base(gp.RepoRoot())),
			RunID:         fmt.Sprintf("local-%d", time.Now().UTC().UnixNano()),
			ShardID:       "local-0",
			WorkDir:       runDir,
			Platform:      defaultPlatform(),
			Profile:       defaultProfileOrFallback(pol),
			Purpose:       "local_check",
			Group:         "local",
			TrustDomain:   "local-advisory",
			IsolationTier: oath.Tier1,
			BuildCacheDir: localCacheDir,
			NoCache:       *noCache,
			Timeout:       5 * time.Minute,
		}
		logDiag(stderr, *quiet, "running advisory local check (mode=A, tier=1, packages=%v)", runPkgs)
		res, runErr := sup.RunGoTest(ctx, spec, runPkgs)
		if runErr != nil {
			logDiag(stderr, *quiet, "local test execution error: %v", runErr)
		}
		if res != nil {
			switch res.DomainVerdict {
			case oath.VerdictPass:
				// Preserve review_required if diff touched controls/specs.
			case oath.VerdictFail:
				testReason := oath.ReasonRequiredCaseFailed
				testCaseID := ""
				for _, oc := range res.ObservedCases {
					switch oc.Status {
					case oath.CaseBuildFail:
						testReason = oath.ReasonBuildFailed
						testCaseID = oc.ID
						findings = append(findings, oath.DiagnosticFinding{ReasonCode: testReason, CaseID: oc.ID})
					case oath.CaseFail, oath.CaseXPass, oath.CaseXFail:
						testCaseID = oc.ID
						findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonRequiredCaseFailed, CaseID: oc.ID})
					case oath.CaseSkip:
						var preDeclared map[string]oath.PlatformRule
						if pol != nil {
							preDeclared = pol.PreDeclaredPlatformMap
						}
						if !gotest.IsCasePlatformExempt(oc.ID, spec.Platform, preDeclared) {
							testReason = oath.ReasonRequiredCaseSkipped
							testCaseID = oc.ID
							findings = append(findings, oath.DiagnosticFinding{ReasonCode: testReason, CaseID: oc.ID})
						}
					}
				}
				if len(res.ObservedCases) == 0 {
					testReason = oath.ReasonZeroTestSuite
					findings = append(findings, oath.DiagnosticFinding{ReasonCode: testReason})
				}
				status = oath.StatusFailed
				reason = testReason
				_ = testCaseID
			case oath.VerdictTimeout:
				status = oath.StatusInconclusive
				reason = oath.ReasonIncompleteExecution
				retryable = true
				findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Retryable: true})
			default:
				status = oath.StatusInconclusive
				reason = oath.ReasonIncompleteExecution
				if res.ExecutionError.Value != nil {
					reason = oath.SafeReasonCode(*res.ExecutionError.Value)
				}
				retryable = res.InfraFault
				findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Retryable: retryable})
			}
		} else if runErr != nil {
			status = oath.StatusInconclusive
			reason = oath.ReasonInfraFault
			retryable = true
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Retryable: true})
		}
	}

	caseID := ""
	if len(findings) > 0 {
		caseID = findings[0].CaseID
	}
	var fullScopePtr *bool
	if len(runPkgs) > 0 {
		fsVal := fullScope
		fullScopePtr = &fsVal
	}
	return emitCheckSummary(*jsonOut, *quiet, stdout, stderr, oath.CLISummary{
		Scope:            "check",
		Mode:             oath.ModeLocal,
		Status:           status,
		Reason:           reason,
		CaseID:           caseID,
		Retryable:        retryable,
		BaseCommit:       baseOID,
		Candidate:        candOID,
		SelectedPackages: runPkgs,
		FullScope:        fullScopePtr,
		OpenCount:        len(diffRes.ReviewReasons),
		Findings:         findings,
	})
}

func runCheckSpec(
	ctx context.Context,
	specSrc string,
	repoDir string,
	baseRev string,
	candRev string,
	noCache bool,
	jsonOut bool,
	quiet bool,
	packages []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	receiptSvc *receipt.Service,
) int {
	if specSrc != "-" {
		return emitCheckError(jsonOut, quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "", "", nil, "--spec currently requires '-' to read proposal JSON from stdin")
	}
	raw, err := readBounded(stdin, maxSpecStdinBytes)
	if err != nil {
		return emitCheckError(jsonOut, quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "", "", nil, fmt.Sprintf("read spec proposal from stdin: %v", err))
	}
	canon, err := receiptSvc.CanonicalizeJSON(raw)
	if err != nil {
		st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		return emitCheckError(jsonOut, quiet, stdout, stderr, st, rc, "", "", nil, fmt.Sprintf("invalid spec proposal JSON: %v", err))
	}
	var prop specProposalRequest
	if err := receiptSvc.DecodeStrictJSON(canon, &prop); err != nil {
		st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		return emitCheckError(jsonOut, quiet, stdout, stderr, st, rc, "", "", nil, fmt.Sprintf("decode spec proposal: %v", err))
	}

	sum := sha256.Sum256(canon)
	specRev := hex.EncodeToString(sum[:])

	idSet := make(map[string]bool)
	for _, id := range prop.AffectedIDs {
		if id != "" {
			idSet[id] = true
		}
	}
	for _, c := range prop.Clauses {
		if c.ID != "" {
			idSet[c.ID] = true
		}
	}

	// When a ContractGraph is supplied, derive real affected closure and
	// dependent formal-design obligations (R05, R06, R11, R17) instead of
	// merely echoing caller-supplied clause IDs.
	var derivedObls []specDerivedObligation
	if prop.Graph != nil {
		var obls []formaldesign.DerivedObligation
		if prop.PriorGraph != nil {
			closure, clErr := spec.ComputeAffectedClosure(prop.PriorGraph, prop.Graph)
			if clErr != nil {
				st, rc, _ := gateErrDetails(clErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
				return emitCheckError(jsonOut, quiet, stdout, stderr, st, rc, "", "", nil, fmt.Sprintf("compute affected closure: %v", clErr))
			}
			for _, nid := range closure.AffectedNodeIDs {
				idSet[nid] = true
			}
			for _, eid := range closure.AffectedEdgeIDs {
				idSet[eid] = true
			}
			obls, err = formaldesign.DeriveObligationsWithPrior(prop.PriorGraph, prop.Graph)
		} else {
			for _, n := range prop.Graph.Nodes {
				if n.ID != "" {
					idSet[n.ID] = true
				}
			}
			obls, err = formaldesign.DeriveObligations(prop.Graph)
		}
		if err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			return emitCheckError(jsonOut, quiet, stdout, stderr, st, rc, "", "", nil, fmt.Sprintf("derive formal obligations: %v", err))
		}
		derivedObls = make([]specDerivedObligation, 0, len(obls))
		for _, ob := range obls {
			derivedObls = append(derivedObls, specDerivedObligation{
				ID:                    ob.ID,
				NodeID:                ob.NodeID,
				SubjectKind:           ob.SubjectKind,
				CheckKind:             ob.CheckKind,
				ExpectedSolverVerdict: ob.ExpectedSolverVerdict,
				Mandatory:             ob.Mandatory,
			})
		}
	}

	affectedIDs := make([]string, 0, len(idSet))
	for id := range idSet {
		affectedIDs = append(affectedIDs, id)
	}
	sort.Strings(affectedIDs)

	var gp *gitplumb.Client
	var baseOID, candOID string
	explicitCand := strings.TrimSpace(candRev) != ""
	explicitBase := strings.TrimSpace(baseRev) != ""
	opened, gpErr := gitplumb.New(repoDir)
	if gpErr != nil {
		if explicitCand || explicitBase {
			return emitCheckError(jsonOut, quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, "", "", nil, fmt.Sprintf("open repo for explicit --base/--candidate: %v", gpErr))
		}
	} else {
		gp = opened
		resolveCand := candRev
		if resolveCand == "" {
			resolveCand = "HEAD"
		}
		if oid, err := gp.RevParse(ctx, resolveCand); err == nil {
			candOID = oid
		} else if explicitCand {
			return emitCheckError(jsonOut, quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, "", "", nil, fmt.Sprintf("resolve --candidate %q: %v", candRev, err))
		}
		if explicitBase {
			if oid, err := gp.RevParse(ctx, baseRev); err == nil {
				baseOID = oid
			} else {
				return emitCheckError(jsonOut, quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonBaselineUnavailable, "", candOID, nil, fmt.Sprintf("resolve --base %q: %v", baseRev, err))
			}
		} else {
			baseOID = candOID
		}
	}

	runPkgs := packages
	if len(runPkgs) == 0 {
		runPkgs = prop.Packages
	}
	for _, p := range runPkgs {
		if err := isAllowedPackageArg(p); err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
			return emitCheckError(jsonOut, quiet, stdout, stderr, st, rc, baseOID, candOID, nil, fmt.Sprintf("invalid spec package argument %q: %v", p, err))
		}
	}
	specFullScope := false
	for _, p := range runPkgs {
		if p == "./..." {
			specFullScope = true
			break
		}
	}
	var specFullScopePtr *bool
	localStatus := "preview_only"
	if len(runPkgs) > 0 {
		v := specFullScope
		specFullScopePtr = &v
	}

	out := specCheckSummary{
		Scope:              "check",
		Mode:               oath.ModeLocal,
		Advisory:           true,
		Status:             oath.StatusEligible,
		LocalStatus:        localStatus,
		ProtectedStatus:    "ci_pending",
		Reason:             oath.ReasonOK,
		BaseCommit:         baseOID,
		Candidate:          candOID,
		SelectedPackages:   runPkgs,
		FullScope:          specFullScopePtr,
		SpecRevision:       specRev,
		AffectedIDs:        affectedIDs,
		DerivedObligations: derivedObls,
	}

	if len(prop.Clauses) > 0 || len(derivedObls) > 0 {
		out.OpenDecisions = append(out.OpenDecisions, oath.OpenDecision{
			ID:         "spec-proposal:" + specRev[:12],
			Kind:       "meaning",
			Summary:    fmt.Sprintf("proposal contains %d clause change(s) and %d derived obligation(s); protected approval required", len(prop.Clauses), len(derivedObls)),
			ReasonCode: oath.ReasonSpecUnapprovedEdit,
		})
	}

	if len(runPkgs) > 0 {
		workDir := repoDir
		cacheRoot := repoDir
		if gp != nil {
			cacheRoot = gp.RepoRoot()
			if candRev != "" && candOID != "" {
				isoDir, tmpErr := os.MkdirTemp("", "oath-spec-check-*")
				if tmpErr != nil {
					return emitCheckError(jsonOut, quiet, stdout, stderr, oath.StatusInconclusive, oath.ReasonInfraFault, baseOID, candOID, nil, fmt.Sprintf("create isolated spec checkout: %v", tmpErr))
				}
				defer os.RemoveAll(isoDir)
				if matErr := gp.MaterializeIsolatedCheckout(ctx, candOID, isoDir); matErr != nil {
					st, rc, _ := gateErrDetails(matErr, oath.StatusInconclusive, oath.ReasonInfraFault)
					return emitCheckError(jsonOut, quiet, stdout, stderr, st, rc, baseOID, candOID, nil, fmt.Sprintf("materialize candidate %s: %v", candOID, matErr))
				}
				workDir = isoDir
			}
		}
		localCacheDir, cacheErr := resolveLocalBuildCacheDir(cacheRoot, noCache)
		if cacheErr != nil {
			st, rc, _ := gateErrDetails(cacheErr, oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation)
			return emitCheckError(jsonOut, quiet, stdout, stderr, st, rc, baseOID, candOID, nil, fmt.Sprintf("local build cache rejected: %v", cacheErr))
		}
		sup := runner.NewSupervisor(gotest.NewAdapter())
		spec := oath.RunSpec{
			ProjectID:     prop.ProjectID,
			RunID:         fmt.Sprintf("local-spec-%d", time.Now().UTC().UnixNano()),
			ShardID:       "local-0",
			WorkDir:       workDir,
			Platform:      defaultPlatform(),
			Profile:       "local-advisory",
			Purpose:       "spec_preview",
			Group:         "local",
			TrustDomain:   "local-advisory",
			IsolationTier: oath.Tier1,
			BuildCacheDir: localCacheDir,
			NoCache:       noCache,
			ExpectedScope: prop.ExpectedCases,
			Timeout:       5 * time.Minute,
		}
		res, runErr := sup.RunGoTest(ctx, spec, runPkgs)
		if res != nil {
			out.ObservedCases = res.ObservedCases
			switch res.DomainVerdict {
			case oath.VerdictPass:
				out.LocalStatus = "local_complete"
			case oath.VerdictFail:
				out.Status = oath.StatusFailed
				out.LocalStatus = "local_failed"
				out.Reason = oath.ReasonRequiredCaseFailed
				for _, oc := range res.ObservedCases {
					if oc.Status != oath.CasePass {
						out.Findings = append(out.Findings, oath.DiagnosticFinding{
							ReasonCode: oath.ReasonRequiredCaseFailed,
							CaseID:     oc.ID,
						})
					}
				}
			default:
				out.Status = oath.StatusInconclusive
				out.LocalStatus = "local_incomplete"
				out.Reason = oath.ReasonIncompleteExecution
				out.Retryable = res.InfraFault
			}
		} else if runErr != nil {
			out.Status = oath.StatusInconclusive
			out.LocalStatus = "local_incomplete"
			out.Reason = oath.ReasonInfraFault
			out.Retryable = true
		}
	}

	if jsonOut {
		if err := emitJSON(stdout, out); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "check (mode=A, advisory): status=%s local=%s protected=%s spec_rev=%s reason=%s\n",
			out.Status, out.LocalStatus, out.ProtectedStatus, out.SpecRevision[:12], out.Reason)
	}
	return int(oath.ExitCodeForStatus(out.Status))
}

// resolveLocalBuildCacheDir safely creates and validates the private Mode-A
// incremental Go compiler cache under `<repo>/.oath-local/cache/tier1/local-advisory/gocache`.
// It inspects EVERY path component with os.Lstat BEFORE creating or touching anything,
// failing closed on symlinks, non-directories, or pre-existing group/world-writable
// directories (never silently chmodding over a poisoned cache or following a symlink, P0-5).
func resolveLocalBuildCacheDir(repoRoot string, noCache bool) (string, error) {
	if noCache || strings.TrimSpace(repoRoot) == "" {
		return "", nil
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, fmt.Sprintf("resolve repo root: %v", err), false, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, fmt.Sprintf("eval repo root symlinks: %v", err), false, err)
	}

	components := []string{".oath-local", "cache", "tier1", "local-advisory", "gocache"}
	cur := realRoot
	for _, comp := range components {
		cur = filepath.Join(cur, comp)
		info, lErr := os.Lstat(cur)
		if lErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink in local cache path %q", cur), false, nil)
			}
			if !info.IsDir() {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, fmt.Sprintf("local cache component %q is not a directory", cur), false, nil)
			}
			if info.Mode().Perm()&0o022 != 0 {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, fmt.Sprintf("local cache directory %q is group/world-writable (mode %04o)", cur, info.Mode().Perm()), false, nil)
			}
			continue
		}
		if !os.IsNotExist(lErr) {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("lstat local cache path %q: %v", cur, lErr), false, lErr)
		}
		if mkErr := os.Mkdir(cur, 0o700); mkErr != nil {
			// Handle benign concurrent creation race by re-checking with Lstat.
			if !os.IsExist(mkErr) {
				return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("mkdir local cache %q: %v", cur, mkErr), false, mkErr)
			}
		}
		postInfo, postErr := os.Lstat(cur)
		if postErr != nil {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("verify created local cache %q: %v", cur, postErr), false, postErr)
		}
		if postInfo.Mode()&os.ModeSymlink != 0 || !postInfo.IsDir() || postInfo.Mode().Perm()&0o022 != 0 {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, fmt.Sprintf("local cache directory %q failed post-create safety check (mode %v)", cur, postInfo.Mode()), false, nil)
		}
	}

	realCache, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("verify resolved local cache path: %v", err), false, err)
	}
	rel, err := filepath.Rel(realRoot, realCache)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("local cache path %q escapes repository root %q", realCache, realRoot), false, nil)
	}
	if err := runner.ValidateCacheConfig(oath.Tier1, "local-advisory", realCache, false, false); err != nil {
		return "", err
	}
	return realCache, nil
}

func emitCheckError(jsonOut, quiet bool, stdout, stderr io.Writer, status oath.GateStatus, reason, baseOID, candOID string, findings []oath.DiagnosticFinding, msg string) int {
	logDiag(stderr, quiet, "%s", msg)
	safeReason := oath.SafeReasonCode(reason)
	if len(findings) == 0 {
		findings = []oath.DiagnosticFinding{{ReasonCode: safeReason}}
	}
	return emitCheckSummary(jsonOut, quiet, stdout, stderr, oath.CLISummary{
		Scope:      "check",
		Mode:       oath.ModeLocal,
		Status:     status,
		Reason:     safeReason,
		BaseCommit: baseOID,
		Candidate:  candOID,
		Findings:   findings,
	})
}

func emitCheckSummary(jsonOut, quiet bool, stdout, stderr io.Writer, sum oath.CLISummary) int {
	if jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "check (mode=A, advisory): status=%s reason=%s", sum.Status, sum.Reason)
		if sum.CaseID != "" {
			fmt.Fprintf(stdout, " case=%s", sum.CaseID)
		}
		fmt.Fprintln(stdout)
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}

func projectIDOrDefault(pol *oath.Policy, fallback string) string {
	if pol != nil && pol.ProjectID != "" {
		return pol.ProjectID
	}
	return fallback
}

func defaultProfileOrFallback(pol *oath.Policy) string {
	if pol != nil && pol.DefaultProfile != "" {
		return pol.DefaultProfile
	}
	return "local"
}
