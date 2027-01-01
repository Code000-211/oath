package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/internal/sandbox"
	"github.com/Code000-211/oath/pkg/oath"
)

type attestSummary struct {
	Scope                  string              `json:"scope"`
	Mode                   oath.DeploymentMode `json:"mode"`
	Status                 oath.GateStatus     `json:"status"`
	Reason                 string              `json:"reason"`
	Retryable              bool                `json:"retryable"`
	ProjectID              string              `json:"project_id,omitempty"`
	BaseCommit             string              `json:"base_commit,omitempty"`
	Candidate              string              `json:"candidate,omitempty"`
	CandidateTree          string              `json:"candidate_tree,omitempty"`
	ManifestDigest         string              `json:"manifest_digest,omitempty"`
	SpecIdentity           string              `json:"spec_identity,omitempty"`
	ObservableInputsDigest string              `json:"observable_inputs_digest,omitempty"`
	PolicyDigest           string              `json:"policy_digest,omitempty"`
	RunID                  string              `json:"run_id,omitempty"`
	VerifierID             string              `json:"verifier_id,omitempty"`
	Profile                string              `json:"profile,omitempty"`
	Purpose                string              `json:"purpose,omitempty"`
	ActualIsolationTier    oath.IsolationTier  `json:"actual_isolation_tier,omitempty"`
	DomainVerdict          oath.DomainVerdict  `json:"domain_verdict,omitempty"`
	Complete               bool                `json:"complete"`
	NoCache                bool                `json:"no_cache"`
	Reused                 bool                `json:"reused,omitempty"`
	OutPath                string              `json:"out_path,omitempty"`
	AuditRecordDigest      string              `json:"audit_record_digest,omitempty"`
}

func cmdAttest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	repoDir := fs.String("repo", ".", "path to Git repository")
	baseRev := fs.String("base", "", "base commit/rev B (defaults to policy target_ref or refs/heads/main)")
	candRev := fs.String("candidate", "", "candidate commit/rev C (defaults to HEAD)")
	policyPath := fs.String("policy", "", "rejected in enforced attest mode (.oath/policy.json must be committed on protected base B)")
	keySpec := fs.String("key", "", "ed25519 private key file path (owner-only 0600/0400, PKCS#8 PEM or hex; raw argv keys rejected)")
	keyID := fs.String("key-id", "", "optional SSHSIG key ID")
	verifierID := fs.String("verifier-id", "", "verifier identifier (defaults to policy required verifier or gotest-tier2)")
	profileFlag := fs.String("profile", "", "verification profile (defaults to policy default_profile or go-core)")
	purposeFlag := fs.String("purpose", "", "verification purpose (defaults to contract)")
	inventoryPath := fs.String("inventory", "", "optional accepted inventory JSON path (auto-loads .oath/inventory.json from protected base B when omitted)")
	claimMapPath := fs.String("claim-map", "", "optional JSON path mapping case IDs to claim IDs (R32; merged with inventory claim_ids)")
	var expectedPkgFlags stringListFlag
	fs.Var(&expectedPkgFlags, "expected-package", "pre-declared authorized Go package search scope for dynamic subtest discovery (R33, repeatable)")
	var expectedScopeFlags stringListFlag
	fs.Var(&expectedScopeFlags, "expected-scope", "pre-declared inherited required case ID for R33 completeness (repeatable)")
	outPath := fs.String("out", "", "output path for signed DSSE VerifierOutcome envelope JSON")
	schedulerStatePath := fs.String("scheduler-state", "", "optional persistent GroupScheduler JSON path to coalesce duplicate runs and track retries (R34/R44)")
	resultCacheDir := fs.String("result-cache", "", "optional private directory for cryptographically verified R62 DSSE outcome reuse (must be outside repo, mode 0700)")
	auditDir := fs.String("audit-dir", "", "optional private directory for quarantined R52 raw failure diagnostics/logs (must be outside repo, mode 0700)")
	noCache := fs.Bool("no-cache", false, "bypass verified outcome reuse caches and force cold Tier-2 execution (R62)")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}

	// P0-10: Enforce module-relative package arguments only (reject leading '-', stdlib/external
	// package names like "errors", absolute paths, and ".." traversal).
	packages := fs.Args()
	for _, pkg := range packages {
		if err := isAllowedPackageArg(pkg); err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
			logDiag(stderr, *quiet, "invalid package argument: %v", err)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:     "attest",
				Mode:      oath.ModeEnforced,
				Status:    st,
				Reason:    rc,
				Retryable: retry,
				NoCache:   *noCache,
			})
		}
	}

	if strings.TrimSpace(*keySpec) == "" {
		logDiag(stderr, *quiet, "--key is required to sign the VerifierOutcome DSSE envelope outside the sandbox")
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:   "attest",
			Mode:    oath.ModeEnforced,
			Status:  oath.StatusInconclusive,
			Reason:  oath.ReasonInvalidSignatureOrSchema,
			NoCache: *noCache,
		})
	}
	privKey, err := loadEd25519PrivateKey(*keySpec)
	if err != nil {
		logDiag(stderr, *quiet, "load signing key: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:   "attest",
			Mode:    oath.ModeEnforced,
			Status:  oath.StatusInconclusive,
			Reason:  oath.ReasonInvalidSignatureOrSchema,
			NoCache: *noCache,
		})
	}

	ctx := context.Background()
	now := time.Now().UTC()
	polEngine := policy.NewEngine()

	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		logDiag(stderr, *quiet, "open repo: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:     "attest",
			Mode:      oath.ModeEnforced,
			Status:    oath.StatusInconclusive,
			Reason:    oath.ReasonInfraFault,
			Retryable: true,
			NoCache:   *noCache,
		})
	}

	validAuditDir := ""
	if trimmedAudit := strings.TrimSpace(*auditDir); trimmedAudit != "" {
		if isPathInsideDir(trimmedAudit, gp.RepoRoot()) {
			logDiag(stderr, *quiet, "--audit-dir %q must be outside repository working tree %q (R52)", trimmedAudit, gp.RepoRoot())
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:   "attest",
				Mode:    oath.ModeEnforced,
				Status:  oath.StatusPolicyViolation,
				Reason:  oath.ReasonPolicyViolation,
				NoCache: *noCache,
			})
		}
		if vErr := receipt.ValidateAuditDirPath(trimmedAudit); vErr != nil {
			st, rc, retry := gateErrDetails(vErr, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
			logDiag(stderr, *quiet, "invalid --audit-dir %q: %v", trimmedAudit, vErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:     "attest",
				Mode:      oath.ModeEnforced,
				Status:    st,
				Reason:    rc,
				Retryable: retry,
				NoCache:   *noCache,
			})
		}
		validAuditDir = trimmedAudit
	}

	validResultCacheDir := ""
	if trimmedCache := strings.TrimSpace(*resultCacheDir); trimmedCache != "" {
		if isPathInsideDir(trimmedCache, gp.RepoRoot()) {
			logDiag(stderr, *quiet, "--result-cache %q must be outside repository working tree %q (R62)", trimmedCache, gp.RepoRoot())
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:   "attest",
				Mode:    oath.ModeEnforced,
				Status:  oath.StatusPolicyViolation,
				Reason:  oath.ReasonCacheIsolationViolation,
				NoCache: *noCache,
			})
		}
		if vErr := receipt.ValidateAuditDirPath(trimmedCache); vErr != nil {
			st, rc, retry := gateErrDetails(vErr, oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation)
			logDiag(stderr, *quiet, "invalid --result-cache %q: %v", trimmedCache, vErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:     "attest",
				Mode:      oath.ModeEnforced,
				Status:    st,
				Reason:    rc,
				Retryable: retry,
				NoCache:   *noCache,
			})
		}
		validResultCacheDir = trimmedCache
	}

	candRef := *candRev
	if candRef == "" {
		candRef = "HEAD"
	}
	candOID, err := gp.RevParse(ctx, candRef)
	if err != nil {
		logDiag(stderr, *quiet, "resolve candidate %q: %v", candRef, err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:   "attest",
			Mode:    oath.ModeEnforced,
			Status:  oath.StatusInconclusive,
			Reason:  oath.ReasonBaselineUnavailable,
			NoCache: *noCache,
		})
	}

	baseRef := *baseRev
	if baseRef == "" {
		baseRef = defaultTargetRef
	}
	baseOID, err := gp.RevParse(ctx, baseRef)
	if err != nil {
		logDiag(stderr, *quiet, "resolve base %q: %v", baseRef, err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:     "attest",
			Mode:      oath.ModeEnforced,
			Status:    oath.StatusInconclusive,
			Reason:    oath.ReasonBaselineUnavailable,
			Candidate: candOID,
			NoCache:   *noCache,
		})
	}

	// P1-11: Verify base B is an ancestor of candidate C (or exact equal when attesting B).
	if baseOID != candOID {
		isAnc, ancErr := gp.IsAncestor(ctx, baseOID, candOID)
		if ancErr != nil {
			st, rc, retry := gateErrDetails(ancErr, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "check base->candidate lineage: %v", ancErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     st,
				Reason:     rc,
				Retryable:  retry,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		if !isAnc {
			logDiag(stderr, *quiet, "base %s is not an ancestor of candidate %s", baseOID, candOID)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusPolicyViolation,
				Reason:     oath.ReasonSpecMismatch,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
	}

	// P0-10: Always load policy in ModeEnforced so .oath/policy.json MUST come from protected base B.
	pol, _, err := loadProtectedPolicy(ctx, gp, polEngine, baseOID, *policyPath, oath.ModeEnforced)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonBaselineUnavailable)
		logDiag(stderr, *quiet, "load policy: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			BaseCommit: baseOID,
			Candidate:  candOID,
			NoCache:    *noCache,
		})
	}
	if strings.TrimSpace(pol.Salt) == "" {
		logDiag(stderr, *quiet, "policy salt is empty; cannot attest replay-resistant outcome")
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:        "attest",
			Mode:         oath.ModeEnforced,
			Status:       oath.StatusPolicyViolation,
			Reason:       oath.ReasonSaltMismatch,
			ProjectID:    pol.ProjectID,
			BaseCommit:   baseOID,
			Candidate:    candOID,
			PolicyDigest: pol.Digest,
			NoCache:      *noCache,
		})
	}

	candManifest, err := gp.BuildSourceManifest(ctx, candOID, pol.AllowSubmodules, pol.AllowLFS)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, *quiet, "build candidate source manifest: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:        "attest",
			Mode:         oath.ModeEnforced,
			Status:       st,
			Reason:       rc,
			Retryable:    retry,
			ProjectID:    pol.ProjectID,
			BaseCommit:   baseOID,
			Candidate:    candOID,
			PolicyDigest: pol.Digest,
			NoCache:      *noCache,
		})
	}
	specIdentity := computeSpecDigest(polEngine, pol, candManifest)

	prof := strings.TrimSpace(*profileFlag)
	if prof == "" {
		prof = pol.DefaultProfile
	}
	if prof == "" {
		prof = "go-core"
	}
	if len(pol.RequiredProfiles) > 0 && !isSubset([]string{prof}, pol.RequiredProfiles) {
		logDiag(stderr, *quiet, "profile %q is not in policy required_profiles %v", prof, pol.RequiredProfiles)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:        "attest",
			Mode:         oath.ModeEnforced,
			Status:       oath.StatusPolicyViolation,
			Reason:       oath.ReasonPolicyViolation,
			ProjectID:    pol.ProjectID,
			BaseCommit:   baseOID,
			Candidate:    candOID,
			PolicyDigest: pol.Digest,
			Profile:      prof,
			NoCache:      *noCache,
		})
	}
	purp := strings.TrimSpace(*purposeFlag)
	if purp == "" {
		purp = "contract"
	}
	vid := strings.TrimSpace(*verifierID)
	if vid == "" {
		if len(pol.RequiredVerifiers) > 0 && strings.TrimSpace(pol.RequiredVerifiers[0]) != "" {
			vid = pol.RequiredVerifiers[0]
		} else {
			vid = "gotest-tier2"
		}
	}
	if len(pol.RequiredVerifiers) > 0 && !isSubset([]string{vid}, pol.RequiredVerifiers) {
		logDiag(stderr, *quiet, "verifier-id %q is not in policy required_verifiers %v", vid, pol.RequiredVerifiers)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:        "attest",
			Mode:         oath.ModeEnforced,
			Status:       oath.StatusPolicyViolation,
			Reason:       oath.ReasonPolicyViolation,
			ProjectID:    pol.ProjectID,
			BaseCommit:   baseOID,
			Candidate:    candOID,
			PolicyDigest: pol.Digest,
			VerifierID:   vid,
			Profile:      prof,
			Purpose:      purp,
			NoCache:      *noCache,
		})
	}
	oracleInd := pol.HardFloors.OracleIndependence
	if oracleInd == "" {
		oracleInd = "protected_blackbox"
	}

	shortCand := candOID
	if len(shortCand) > 12 {
		shortCand = shortCand[:12]
	}
	runID := fmt.Sprintf("attest-%s-%d", shortCand, now.UnixNano())

	var expectedPackages []string
	seenPkg := make(map[string]bool)
	addExpectedPkg := func(pkg string) {
		if trimmed := strings.TrimSpace(pkg); trimmed != "" && !seenPkg[trimmed] {
			seenPkg[trimmed] = true
			expectedPackages = append(expectedPackages, trimmed)
		}
	}
	for _, p := range expectedPkgFlags {
		addExpectedPkg(p)
	}

	var expectedScope []string
	seenCase := make(map[string]bool)
	addExpectedCase := func(id string) {
		if trimmed := strings.TrimSpace(id); trimmed != "" && !seenCase[trimmed] {
			seenCase[trimmed] = true
			expectedScope = append(expectedScope, trimmed)
		}
	}
	for _, sc := range expectedScopeFlags {
		addExpectedCase(sc)
	}

	claimMappings := make(map[string][]string)
	mergeClaims := func(caseID string, claims []string) {
		cid := strings.TrimSpace(caseID)
		if cid == "" {
			return
		}
		existing := make(map[string]bool, len(claimMappings[cid]))
		for _, c := range claimMappings[cid] {
			existing[c] = true
		}
		for _, rawC := range claims {
			if c := strings.TrimSpace(rawC); c != "" && !existing[c] {
				existing[c] = true
				claimMappings[cid] = append(claimMappings[cid], c)
			}
		}
	}

	// Load accepted inventory strictly anchored to protected base B (P0-4):
	// 1. Always reject any --inventory or --claim-map path inside the repository working tree.
	// 2. Always check committed .oath/inventory.json on protected base B first; when present
	//    on B, reject any --inventory override so callers cannot weaken B's accepted inventory.
	if strings.TrimSpace(*inventoryPath) != "" && isPathInsideDir(*inventoryPath, gp.RepoRoot()) {
		logDiag(stderr, *quiet, "--inventory %q must not point inside repository working tree %q (P0-4)", *inventoryPath, gp.RepoRoot())
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonPolicyViolation,
			ProjectID:  pol.ProjectID,
			BaseCommit: baseOID,
			Candidate:  candOID,
			NoCache:    *noCache,
		})
	}
	if strings.TrimSpace(*claimMapPath) != "" && isPathInsideDir(*claimMapPath, gp.RepoRoot()) {
		logDiag(stderr, *quiet, "--claim-map %q must not point inside repository working tree %q", *claimMapPath, gp.RepoRoot())
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonPolicyViolation,
			ProjectID:  pol.ProjectID,
			BaseCommit: baseOID,
			Candidate:  candOID,
			NoCache:    *noCache,
		})
	}

	var invRawBytes []byte
	var invSource string
	baseInvRaw, baseInvErr := gp.ReadBlobAt(ctx, baseOID, ".oath/inventory.json")
	if baseInvErr != nil && !errors.Is(baseInvErr, os.ErrNotExist) {
		st, rc, retry := gateErrDetails(baseInvErr, oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision)
		logDiag(stderr, *quiet, "read protected .oath/inventory.json on base %s failed: %v", baseOID, baseInvErr)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			ProjectID:  pol.ProjectID,
			BaseCommit: baseOID,
			Candidate:  candOID,
			NoCache:    *noCache,
		})
	}
	if baseInvErr == nil {
		if strings.TrimSpace(*inventoryPath) != "" {
			logDiag(stderr, *quiet, "--inventory override rejected because protected base %s commits .oath/inventory.json (P0-4)", baseOID)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusPolicyViolation,
				Reason:     oath.ReasonPolicyViolation,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		if len(bytes.TrimSpace(baseInvRaw)) == 0 {
			logDiag(stderr, *quiet, "protected .oath/inventory.json on base %s is empty (R2-P2-1)", baseOID)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusPolicyViolation,
				Reason:     oath.ReasonInvalidSignatureOrSchema,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		invRawBytes = baseInvRaw
		invSource = ".oath/inventory.json@" + baseOID
	} else if strings.TrimSpace(*inventoryPath) != "" {
		rawInv, invErr := readFileBounded(*inventoryPath, maxInputFileBytes)
		if invErr != nil {
			logDiag(stderr, *quiet, "read --inventory %q: %v", *inventoryPath, invErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusInconclusive,
				Reason:     oath.ReasonInvalidSignatureOrSchema,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		invRawBytes = rawInv
		invSource = *inventoryPath
	}

	if len(invRawBytes) > 0 {
		var inv oath.Inventory
		if decErr := receipt.DecodeStrictJSON(invRawBytes, &inv); decErr != nil {
			st, rc, retry := gateErrDetails(decErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "decode inventory %q: %v", invSource, decErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     st,
				Reason:     rc,
				Retryable:  retry,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		for _, c := range inv.Cases {
			addExpectedCase(c.ID)
			if suite := strings.TrimSpace(c.Suite); suite != "" && suite != strings.TrimSpace(c.ID) {
				addExpectedPkg(suite)
			}
			if len(c.ClaimIDs) > 0 {
				mergeClaims(c.ID, c.ClaimIDs)
			}
		}
	}

	// Optional explicit --claim-map JSON (map[caseID][]claimID) for R32.
	if strings.TrimSpace(*claimMapPath) != "" {
		rawCM, cmErr := readFileBounded(*claimMapPath, maxInputFileBytes)
		if cmErr != nil {
			logDiag(stderr, *quiet, "read --claim-map %q: %v", *claimMapPath, cmErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusInconclusive,
				Reason:     oath.ReasonInvalidSignatureOrSchema,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		var cm map[string][]string
		if decErr := receipt.DecodeStrictJSON(rawCM, &cm); decErr != nil {
			st, rc, retry := gateErrDetails(decErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "decode --claim-map %q: %v", *claimMapPath, decErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     st,
				Reason:     rc,
				Retryable:  retry,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		for cid, claims := range cm {
			mergeClaims(cid, claims)
		}
	}
	if len(claimMappings) == 0 {
		claimMappings = nil
	}

	var goTestArgs []string
	if *noCache {
		goTestArgs = []string{"-count=1"}
	}
	attestCfg := sandbox.AttestConfig{
		Run: sandbox.RunConfig{
			ProjectID:            pol.ProjectID,
			RunID:                runID,
			RepoDir:              gp.RepoRoot(),
			CommitOID:            candOID,
			Packages:             packages,
			GoTestArgs:           goTestArgs,
			Platform:             defaultPlatform(),
			Profile:              prof,
			Purpose:              purp,
			ExpectedPackages:     expectedPackages,
			ExpectedScope:        expectedScope,
			PreDeclaredPlatforms: pol.PreDeclaredPlatformMap,
			ClaimMappings:        claimMappings,
		},
		Git:                gp,
		AllowSubmodules:    pol.AllowSubmodules,
		AllowLFS:           pol.AllowLFS,
		PolicyDigest:       pol.Digest,
		SpecIdentity:       specIdentity,
		TrustEpoch:         pol.TrustEpoch,
		Salt:               pol.Salt,
		VerifierID:         vid,
		OracleIndependence: oracleInd,
		KeyID:              *keyID,
		SigningKey:         privKey, // NEVER enters sandbox env or mounts
	}

	// Canonicalize all input slices & maps so flag ordering cannot bypass R44
	// persistent failures (P1-6) or fragment verified R62 outcome reuse keys.
	sortedPkgs := append([]string(nil), packages...)
	sort.Strings(sortedPkgs)
	sortedExpPkgs := append([]string(nil), expectedPackages...)
	sort.Strings(sortedExpPkgs)
	sortedExpScope := append([]string(nil), expectedScope...)
	sort.Strings(sortedExpScope)
	canonClaims := make(map[string][]string, len(claimMappings))
	for k, vals := range claimMappings {
		cp := append([]string(nil), vals...)
		sort.Strings(cp)
		canonClaims[k] = cp
	}

	// R44: Persistent domain-failure identity MUST be decoupled from CommitOID
	// (using commit-SHA-independent TreeContentDigest) so amending/rebasing a
	// commit with identical effective inputs never erases a genuine failure,
	// while positive evidence stays strictly bound to exact candOID & ManifestDigest (R45).
	treeContentDigest, err := gitplumb.ComputeTreeContentDigest(candManifest)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, *quiet, "compute tree content digest: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			ProjectID:  pol.ProjectID,
			BaseCommit: baseOID,
			Candidate:  candOID,
			NoCache:    *noCache,
		})
	}
	effDigest, _ := receipt.SHA256Canonical(struct {
		TreeContentDigest string              `json:"tree_content_digest"`
		PolicyDigest      string              `json:"policy_digest"`
		SpecIdentity      string              `json:"spec_identity"`
		Salt              string              `json:"salt"`
		Platform          string              `json:"platform"`
		Profile           string              `json:"profile"`
		Purpose           string              `json:"purpose"`
		VerifierID        string              `json:"verifier_id"`
		Packages          []string            `json:"packages,omitempty"`
		ExpectedPackages  []string            `json:"expected_packages,omitempty"`
		ExpectedScope     []string            `json:"expected_scope,omitempty"`
		ClaimMappings     map[string][]string `json:"claim_mappings,omitempty"`
	}{
		TreeContentDigest: treeContentDigest,
		PolicyDigest:      pol.Digest,
		SpecIdentity:      specIdentity,
		Salt:              pol.Salt,
		Platform:          defaultPlatform(),
		Profile:           prof,
		Purpose:           purp,
		VerifierID:        vid,
		Packages:          sortedPkgs,
		ExpectedPackages:  sortedExpPkgs,
		ExpectedScope:     sortedExpScope,
		ClaimMappings:     canonClaims,
	})

	// Optional persistent GroupScheduler registration (R34/R44) to enforce persistent
	// domain failures, coalesce duplicate runs, and bound retries across processes.
	var sched *runner.GroupScheduler
	var schedKey runner.GroupKey
	var schedPlannedRunID string
	alreadySucceeded := false
	reuseCacheDir := validResultCacheDir

	if strings.TrimSpace(*schedulerStatePath) != "" {
		maxRetries := int(pol.MaxInfraRetries)
		if maxRetries <= 0 {
			maxRetries = 1
		}
		budget := int(pol.GlobalWorkerBudget)
		var sErr error
		sched, sErr = runner.NewPersistentGroupScheduler(*schedulerStatePath, maxRetries, budget)
		if sErr != nil {
			st, rc, retry := gateErrDetails(sErr, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "open --scheduler-state %q: %v", *schedulerStatePath, sErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     st,
				Reason:     rc,
				Retryable:  retry,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
		if reuseCacheDir == "" && !isPathInsideDir(*schedulerStatePath, gp.RepoRoot()) {
			if absSched, absErr := filepath.Abs(filepath.Clean(*schedulerStatePath)); absErr == nil {
				candCacheDir := absSched + ".outcomes"
				if vErr := receipt.ValidateAuditDirPath(candCacheDir); vErr != nil {
					st, rc, retry := gateErrDetails(vErr, oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation)
					logDiag(stderr, *quiet, "invalid scheduler verified outcome cache dir %q: %v", candCacheDir, vErr)
					return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
						Scope:      "attest",
						Mode:       oath.ModeEnforced,
						Status:     st,
						Reason:     rc,
						Retryable:  retry,
						ProjectID:  pol.ProjectID,
						BaseCommit: baseOID,
						Candidate:  candOID,
						NoCache:    *noCache,
					})
				}
				reuseCacheDir = candCacheDir
			}
		}
		// Scope Group by exact candidate commit while keeping EffectiveInputDigest
		// commit-SHA-independent (TreeContentDigest): R44 persistentFailures (keyed
		// strictly by ProjectID+EffectiveInputDigest) still block amended commits with
		// identical trees across groups, while concurrent runs on C1 and amended C2
		// keep distinct GroupRecords and distinct runIDs (P3-P2-1).
		schedKey = runner.GroupKey{
			ProjectID:            pol.ProjectID,
			EffectiveInputDigest: effDigest,
			Profile:              prof,
			Purpose:              purp,
			Group:                "commit:" + candOID,
		}
		// Enforce persistent domain failure across process restarts and commit-SHA-only
		// changes with identical effective inputs BEFORE any cache lookup or bwrap launch (R44).
		if hasFail, failedRun := sched.HasPersistentFailure(pol.ProjectID, effDigest); hasFail {
			logDiag(stderr, *quiet, "persistent domain failure already recorded for effective inputs (run=%s); refusing automatic retry (R44)", failedRun)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:          "attest",
				Mode:           oath.ModeEnforced,
				Status:         oath.StatusFailed,
				Reason:         oath.ReasonRequiredCaseFailed,
				ProjectID:      pol.ProjectID,
				BaseCommit:     baseOID,
				Candidate:      candOID,
				CandidateTree:  candManifest.TreeOID,
				ManifestDigest: candManifest.Digest,
				SpecIdentity:   specIdentity,
				PolicyDigest:   pol.Digest,
				RunID:          failedRun,
				VerifierID:     vid,
				Profile:        prof,
				Purpose:        purp,
				DomainVerdict:  oath.VerdictFail,
				NoCache:        *noCache,
			})
		}
		if frozen, freezeReason := sched.IsFrozen(schedKey); frozen {
			rc := oath.SafeReasonCode(freezeReason)
			if rc == oath.ReasonPolicyViolation && freezeReason == "" {
				rc = oath.ReasonAuthoritativeConflict
			}
			logDiag(stderr, *quiet, "execution group is frozen (%s); refusing reuse or execution (R44)", rc)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     oath.StatusInconclusive,
				Reason:     rc,
				ProjectID:  pol.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				NoCache:    *noCache,
			})
		}
	}

	// Build exact positive-evidence reuse key (strictly bound to exact candOID,
	// candManifest.Digest, salt, policy, spec, signer pubkey, Go toolchain, and oath binary — R45/R62).
	expectedCombinedScope := buildCombinedExpectedScope(sortedExpPkgs, sortedExpScope)
	reuseKeyDigest := computeAttestReuseKey(
		pol, candOID, candManifest, specIdentity,
		vid, prof, purp, oracleInd, *keyID, privKey,
		packages, sortedExpPkgs, sortedExpScope, canonClaims,
	)

	// R43/R62: When --no-cache is NOT set and a verified outcome cache directory is available,
	// cryptographically re-verify any cached signed DSSE VerifierOutcome for exact commit C
	// against base B's allowed_signers + revocations AND live inputs (including exact signed
	// InvocationDigest, CheckerDigest, VerifierBinaryDigest, KeyID, and CaseClaimLinks — P3-P0-1)
	// to avoid redundant bwrap/go-test re-execution (e.g., on review approval resumption for same C).
	if !*noCache && reuseCacheDir != "" && reuseKeyDigest != "" {
		rawCached, readErr := receipt.ReadPrivateJSONFile(reuseCacheDir, reuseKeyDigest+".dsse.json", maxInputFileBytes)
		if readErr != nil {
			if !errors.Is(readErr, os.ErrNotExist) {
				// P3-P1-2: Fail closed on ANY filesystem/isolation PolicyViolation
				// (symlink, symlinked ancestor, 0755/0777 dir, non-regular or oversized file).
				var ge *oath.GateError
				if errors.As(readErr, &ge) && ge.Status == oath.StatusPolicyViolation {
					logDiag(stderr, *quiet, "verified outcome cache isolation violation: %v", readErr)
					return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
						Scope:      "attest",
						Mode:       oath.ModeEnforced,
						Status:     ge.Status,
						Reason:     ge.ReasonCode,
						ProjectID:  pol.ProjectID,
						BaseCommit: baseOID,
						Candidate:  candOID,
						NoCache:    *noCache,
					})
				}
				logDiag(stderr, *quiet, "read verified outcome cache entry failed (falling back to fresh Tier-2 run): %v", readErr)
			}
		} else {
			baseSigners, sigErr := loadAllowedSigners(ctx, gp, baseOID, "", oath.ModeEnforced)
			if sigErr != nil {
				st, rc, retry := gateErrDetails(sigErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
				logDiag(stderr, *quiet, "load protected allowed_signers for outcome reuse verification: %v", sigErr)
				return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
					Scope:      "attest",
					Mode:       oath.ModeEnforced,
					Status:     st,
					Reason:     rc,
					Retryable:  retry,
					ProjectID:  pol.ProjectID,
					BaseCommit: baseOID,
					Candidate:  candOID,
					NoCache:    *noCache,
				})
			}
			wantInvDigest, wantCheckerDigest, wantBinDigest, invErr := sandbox.ComputeExpectedInvocationDigests(attestCfg.Run, sandbox.DefaultResourceLimits())
			if invErr != nil {
				logDiag(stderr, *quiet, "compute expected invocation digests for cache verification (falling back to fresh Tier-2 run): %v", invErr)
			} else {
				reusedOutcome, reusedEnv, lookupErr := verifyCachedAttestOutcome(
					rawCached, baseSigners, privKey, *keyID,
					pol, candOID, candManifest, specIdentity,
					vid, prof, purp, oracleInd,
					wantInvDigest, wantCheckerDigest, wantBinDigest,
					expectedCombinedScope, canonClaims,
				)
				if lookupErr != nil {
					// Stale, tampered, mismatched-package/claim, or revoked cached entries simply miss and fall through to fresh Tier-2 execution.
					logDiag(stderr, *quiet, "verified outcome cache miss (falling back to fresh Tier-2 run): %v", lookupErr)
				} else if reusedOutcome != nil && reusedEnv != nil {
					if *outPath != "" {
						envRaw, mErr := json.MarshalIndent(reusedEnv, "", "  ")
						if mErr != nil {
							logDiag(stderr, *quiet, "marshal reused DSSE envelope: %v", mErr)
							return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
								Scope:      "attest",
								Mode:       oath.ModeEnforced,
								Status:     oath.StatusInconclusive,
								Reason:     oath.ReasonInfraFault,
								ProjectID:  pol.ProjectID,
								BaseCommit: baseOID,
								Candidate:  candOID,
								RunID:      reusedOutcome.RunID,
								NoCache:    *noCache,
							})
						}
						if wErr := writeFileAtomic(*outPath, append(envRaw, '\n'), 0o600); wErr != nil {
							logDiag(stderr, *quiet, "write --out %q: %v", *outPath, wErr)
							return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
								Scope:      "attest",
								Mode:       oath.ModeEnforced,
								Status:     oath.StatusInconclusive,
								Reason:     oath.ReasonInfraFault,
								ProjectID:  pol.ProjectID,
								BaseCommit: baseOID,
								Candidate:  candOID,
								RunID:      reusedOutcome.RunID,
								NoCache:    *noCache,
							})
						}
					}
					return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
						Scope:                  "attest",
						Mode:                   oath.ModeEnforced,
						Status:                 oath.StatusEligible,
						Reason:                 oath.ReasonOK,
						ProjectID:              reusedOutcome.ProjectID,
						BaseCommit:             baseOID,
						Candidate:              candOID,
						CandidateTree:          candManifest.TreeOID,
						ManifestDigest:         reusedOutcome.ManifestDigest,
						SpecIdentity:           reusedOutcome.SpecIdentity,
						ObservableInputsDigest: reusedOutcome.ObservableInputsDigest,
						PolicyDigest:           reusedOutcome.PolicyDigest,
						RunID:                  reusedOutcome.RunID,
						VerifierID:             reusedOutcome.VerifierID,
						Profile:                reusedOutcome.Profile,
						Purpose:                reusedOutcome.Purpose,
						ActualIsolationTier:    reusedOutcome.ActualIsolationTier,
						DomainVerdict:          reusedOutcome.DomainVerdict,
						Complete:               reusedOutcome.Complete,
						NoCache:                *noCache,
						Reused:                 true,
						OutPath:                *outPath,
					})
				}
			}
		}
	}

	// Initialize Tier-2 bwrap sandbox strictly before planning a worker slot so
	// unavailable/unverified bwrap never leaves a dangling planned attempt.
	launcher, props, err := sandbox.NewTier2Launcher(ctx)
	if err != nil || !props.VerifiedTier2() {
		st, rc, retry := oath.StatusInconclusive, oath.ReasonUnverifiedIsolation, false
		if err != nil {
			st, rc, retry = gateErrDetails(err, oath.StatusInconclusive, oath.ReasonUnverifiedIsolation)
			logDiag(stderr, *quiet, "initialize Tier-2 bwrap sandbox: %v", err)
		} else {
			logDiag(stderr, *quiet, "Tier-2 sandbox isolation probe did not verify all required properties")
		}
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:          "attest",
			Mode:           oath.ModeEnforced,
			Status:         st,
			Reason:         rc,
			Retryable:      retry,
			ProjectID:      pol.ProjectID,
			BaseCommit:     baseOID,
			Candidate:      candOID,
			CandidateTree:  candManifest.TreeOID,
			ManifestDigest: candManifest.Digest,
			SpecIdentity:   specIdentity,
			PolicyDigest:   pol.Digest,
			VerifierID:     vid,
			Profile:        prof,
			Purpose:        purp,
			NoCache:        *noCache,
		})
	}

	if sched != nil {
		// Check BEFORE Plan whether the previous active attempt failed due to a proven
		// transient infra fault so bounded RetryInfraFault is actually reachable (P1-6).
		retriedInfra := false
		if recSnap, ok := sched.Snapshot(schedKey); ok && !recSnap.Frozen && !recSnap.PersistentDomainFail && recSnap.ActiveRunID != "" {
			for _, att := range recSnap.Attempts {
				if att.RunID == recSnap.ActiveRunID && att.State == runner.AttemptInfraFailed {
					if rErr := sched.RetryInfraFault(schedKey, att.RunID, runID, vid); rErr != nil {
						st, rc, retry := gateErrDetails(rErr, oath.StatusInconclusive, oath.ReasonInfraFault)
						logDiag(stderr, *quiet, "scheduler infra retry denied: %v", rErr)
						return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
							Scope:      "attest",
							Mode:       oath.ModeEnforced,
							Status:     st,
							Reason:     rc,
							Retryable:  retry,
							ProjectID:  pol.ProjectID,
							BaseCommit: baseOID,
							Candidate:  candOID,
							RunID:      runID,
							NoCache:    *noCache,
						})
					}
					attestCfg.Run.RunID = runID
					retriedInfra = true
					break
				}
			}
		}
		if !retriedInfra {
			plannedRunID, dup, pErr := sched.Plan(schedKey, runID, vid)
			if pErr != nil {
				st, rc, retry := gateErrDetails(pErr, oath.StatusInconclusive, oath.ReasonAuthoritativeConflict)
				logDiag(stderr, *quiet, "scheduler plan rejected: %v", pErr)
				return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
					Scope:      "attest",
					Mode:       oath.ModeEnforced,
					Status:     st,
					Reason:     rc,
					Retryable:  retry,
					ProjectID:  pol.ProjectID,
					BaseCommit: baseOID,
					Candidate:  candOID,
					RunID:      runID,
					NoCache:    *noCache,
				})
			}
			if dup {
				if recSnap, ok := sched.Snapshot(schedKey); ok {
					if recSnap.PersistentDomainFail {
						logDiag(stderr, *quiet, "duplicate request hit persistent domain failure (run=%s); blocking (R44)", plannedRunID)
						return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
							Scope:         "attest",
							Mode:          oath.ModeEnforced,
							Status:        oath.StatusFailed,
							Reason:        oath.ReasonRequiredCaseFailed,
							ProjectID:     pol.ProjectID,
							BaseCommit:    baseOID,
							Candidate:     candOID,
							RunID:         plannedRunID,
							DomainVerdict: oath.VerdictFail,
							NoCache:       *noCache,
						})
					}
					for _, att := range recSnap.Attempts {
						if att.RunID == plannedRunID && att.State == runner.AttemptSucceeded {
							alreadySucceeded = true
							schedPlannedRunID = plannedRunID
							break
						}
					}
				}
				if !alreadySucceeded {
					runID = plannedRunID
					attestCfg.Run.RunID = plannedRunID
				}
			}
		}
	}

	outcome, env, err := launcher.AttestRun(ctx, attestCfg)
	if sched != nil {
		if alreadySucceeded {
			// P2-P1-1: Re-running attest on an already-sealed passing commit must succeed
			// idempotently when the re-run confirms VerdictPass, while freezing as
			// AuthoritativeConflict if a non-deterministic re-run contradicts with VerdictFail!
			if err == nil && outcome != nil && outcome.DomainVerdict == oath.VerdictFail {
				caseVerdicts := make(map[string]oath.CaseOutcomeStatus)
				if outcome.Implementation != nil {
					for _, oc := range outcome.Implementation.ObservedCases {
						caseVerdicts[oc.ID] = oc.Status
					}
				}
				targetRunID := schedPlannedRunID
				if targetRunID == "" {
					targetRunID = runID
				}
				cErr := sched.RecordAuthoritativeOutcome(schedKey, targetRunID, oath.VerdictFail, caseVerdicts)
				st, rc, retry := gateErrDetails(cErr, oath.StatusInconclusive, oath.ReasonAuthoritativeConflict)
				logDiag(stderr, *quiet, "re-run contradicted previously succeeded attempt %q: %v", runID, cErr)
				return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
					Scope:         "attest",
					Mode:          oath.ModeEnforced,
					Status:        st,
					Reason:        rc,
					Retryable:     retry,
					ProjectID:     pol.ProjectID,
					BaseCommit:    baseOID,
					Candidate:     candOID,
					RunID:         runID,
					DomainVerdict: oath.VerdictFail,
					NoCache:       *noCache,
				})
			}
		} else {
			schedRes := &oath.RunResult{
				RunID:          runID,
				ExecutionError: oath.SomeExecutionError(oath.ReasonInfraFault),
				DomainVerdict:  oath.VerdictUnknown,
			}
			if err != nil {
				_, rc, _ := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
				schedRes.InfraFault = true
				schedRes.InfraFaultReason = oath.SafeReasonCode(rc) // R52: never persist raw err text in scheduler.json
			} else if outcome != nil {
				schedRes.DomainVerdict = outcome.DomainVerdict
				schedRes.ExecutionError = outcome.ExecutionError
				schedRes.StreamClosedCleanly = outcome.Complete
				if outcome.Implementation != nil {
					scrubbed := make([]oath.ObservedCase, len(outcome.Implementation.ObservedCases))
					for i, oc := range outcome.Implementation.ObservedCases {
						oc.Diagnostic = "" // R52: raw diagnostics belong strictly in --audit-dir
						scrubbed[i] = oc
					}
					schedRes.ObservedCases = scrubbed
				}
			}
			if cErr := sched.CompleteAttempt(schedKey, runID, schedRes); cErr != nil {
				st, rc, retry := gateErrDetails(cErr, oath.StatusInconclusive, oath.ReasonInfraFault)
				logDiag(stderr, *quiet, "record scheduler attempt completion: %v", cErr)
				if st == oath.StatusPolicyViolation || (outcome != nil && outcome.DomainVerdict == oath.VerdictFail) {
					return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
						Scope:      "attest",
						Mode:       oath.ModeEnforced,
						Status:     st,
						Reason:     rc,
						Retryable:  retry,
						ProjectID:  pol.ProjectID,
						BaseCommit: baseOID,
						Candidate:  candOID,
						RunID:      runID,
						NoCache:    *noCache,
					})
				}
			}
		}
	}
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, *quiet, "sandboxed attest failed: %v", err)
		auditDigest := ""
		if validAuditDir != "" {
			d, aErr := writeGateAuditRecord(validAuditDir, rc, map[string]any{
				"schema_version":   "oath.audit-payload/v1",
				"scope":            "attest",
				"project_id":       pol.ProjectID,
				"base_commit":      baseOID,
				"candidate_commit": candOID,
				"run_id":           runID,
				"verifier_id":      vid,
				"profile":          prof,
				"purpose":          purp,
				"status":           st,
				"reason_code":      rc,
				"error":            err.Error(),
				"recorded_at":      time.Now().UTC(),
			})
			if aErr != nil {
				ast, _, _ := gateErrDetails(aErr, oath.StatusInconclusive, oath.ReasonInfraFault)
				logDiag(stderr, *quiet, "write R52 audit record to --audit-dir %q: %v", validAuditDir, aErr)
				if ast == oath.StatusPolicyViolation {
					st = oath.StatusPolicyViolation
					rc = oath.ReasonPolicyViolation
				}
			} else {
				auditDigest = d
			}
		}
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:             "attest",
			Mode:              oath.ModeEnforced,
			Status:            st,
			Reason:            rc,
			Retryable:         retry,
			ProjectID:         pol.ProjectID,
			BaseCommit:        baseOID,
			Candidate:         candOID,
			CandidateTree:     candManifest.TreeOID,
			ManifestDigest:    candManifest.Digest,
			SpecIdentity:      specIdentity,
			PolicyDigest:      pol.Digest,
			RunID:             runID,
			VerifierID:        vid,
			Profile:           prof,
			Purpose:           purp,
			NoCache:           *noCache,
			AuditRecordDigest: auditDigest,
		})
	}

	// Double-check emitted DSSE payload through receipt.ValidateVerifierOutcome.
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		logDiag(stderr, *quiet, "decode emitted DSSE payload: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     oath.StatusPolicyViolation,
			Reason:     oath.ReasonInvalidSignatureOrSchema,
			BaseCommit: baseOID,
			Candidate:  candOID,
			RunID:      runID,
			NoCache:    *noCache,
		})
	}
	var stmt oath.InTotoStatement
	if err := receipt.DecodeStrictJSON(payloadBytes, &stmt); err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "validate emitted in-toto statement: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			BaseCommit: baseOID,
			Candidate:  candOID,
			RunID:      runID,
			NoCache:    *noCache,
		})
	}
	validated, err := receipt.ValidateVerifierOutcome(stmt.Predicate, pol.Salt, outcome.ObservableInputsDigest)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "validate emitted verifier outcome: %v", err)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:      "attest",
			Mode:       oath.ModeEnforced,
			Status:     st,
			Reason:     rc,
			Retryable:  retry,
			BaseCommit: baseOID,
			Candidate:  candOID,
			RunID:      runID,
			NoCache:    *noCache,
		})
	}

	// P0-10: Fail closed before writing --out or returning eligible if Tier-2 isolation was not verified.
	if validated.ActualIsolationTier < oath.Tier2 || !validated.ActualIsolationProps.VerifiedTier2() {
		logDiag(stderr, *quiet, "sandbox run did not achieve verified Tier-2 isolation (tier=%d)", validated.ActualIsolationTier)
		return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
			Scope:                  "attest",
			Mode:                   oath.ModeEnforced,
			Status:                 oath.StatusInconclusive,
			Reason:                 oath.ReasonUnverifiedIsolation,
			ProjectID:              validated.ProjectID,
			BaseCommit:             baseOID,
			Candidate:              candOID,
			CandidateTree:          candManifest.TreeOID,
			ManifestDigest:         validated.ManifestDigest,
			SpecIdentity:           validated.SpecIdentity,
			ObservableInputsDigest: validated.ObservableInputsDigest,
			PolicyDigest:           validated.PolicyDigest,
			RunID:                  validated.RunID,
			VerifierID:             validated.VerifierID,
			Profile:                validated.Profile,
			Purpose:                validated.Purpose,
			ActualIsolationTier:    validated.ActualIsolationTier,
			DomainVerdict:          validated.DomainVerdict,
			Complete:               validated.Complete,
			NoCache:                *noCache,
		})
	}

	if *outPath != "" {
		envRaw, mErr := json.MarshalIndent(env, "", "  ")
		if mErr != nil {
			logDiag(stderr, *quiet, "marshal DSSE envelope: %v", mErr)
			return int(oath.ExitIncomplete)
		}
		if wErr := writeFileAtomic(*outPath, append(envRaw, '\n'), 0o600); wErr != nil {
			logDiag(stderr, *quiet, "write --out %q: %v", *outPath, wErr)
			return int(oath.ExitIncomplete)
		}
	}

	status := oath.StatusInconclusive
	reason := oath.ReasonIncompleteExecution
	if validated.Complete && validated.ExecutionError.IsExplicitNull() {
		switch validated.DomainVerdict {
		case oath.VerdictPass:
			status = oath.StatusEligible
			reason = oath.ReasonOK
		case oath.VerdictFail:
			status = oath.StatusFailed
			reason = oath.ReasonRequiredCaseFailed
		}
	}

	auditDigest := ""
	if status != oath.StatusEligible && validAuditDir != "" {
		var failedCases []gateAuditCaseDiag
		if validated.Implementation != nil {
			for _, oc := range validated.Implementation.ObservedCases {
				if oc.Status != oath.CasePass {
					failedCases = append(failedCases, gateAuditCaseDiag{
						ID:         oc.ID,
						Status:     oc.Status,
						Diagnostic: oc.Diagnostic,
					})
				}
			}
		}
		d, aErr := writeGateAuditRecord(validAuditDir, reason, map[string]any{
			"schema_version":   "oath.audit-payload/v1",
			"scope":            "attest",
			"project_id":       validated.ProjectID,
			"base_commit":      baseOID,
			"candidate_commit": candOID,
			"run_id":           validated.RunID,
			"verifier_id":      validated.VerifierID,
			"profile":          validated.Profile,
			"purpose":          validated.Purpose,
			"status":           status,
			"reason_code":      reason,
			"domain_verdict":   validated.DomainVerdict,
			"complete":         validated.Complete,
			"execution_error":  validated.ExecutionError,
			"failed_cases":     failedCases,
			"recorded_at":      time.Now().UTC(),
		})
		if aErr != nil {
			ast, arc, aretry := gateErrDetails(aErr, oath.StatusInconclusive, oath.ReasonInfraFault)
			logDiag(stderr, *quiet, "write R52 audit record to --audit-dir %q: %v", validAuditDir, aErr)
			return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
				Scope:      "attest",
				Mode:       oath.ModeEnforced,
				Status:     ast,
				Reason:     arc,
				Retryable:  aretry,
				ProjectID:  validated.ProjectID,
				BaseCommit: baseOID,
				Candidate:  candOID,
				RunID:      validated.RunID,
				NoCache:    *noCache,
			})
		}
		auditDigest = d
	}

	if status == oath.StatusEligible && !*noCache && reuseCacheDir != "" && reuseKeyDigest != "" {
		if envRaw, mErr := json.MarshalIndent(env, "", "  "); mErr == nil {
			if cErr := receipt.WritePrivateJSONFile(reuseCacheDir, reuseKeyDigest+".dsse.json", append(envRaw, '\n')); cErr != nil {
				logDiag(stderr, *quiet, "store verified outcome cache entry: %v", cErr)
				// P3-P1-2: Fail closed on cache isolation / symlink PolicyViolation during write!
				var ge *oath.GateError
				if errors.As(cErr, &ge) && ge.Status == oath.StatusPolicyViolation {
					return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
						Scope:      "attest",
						Mode:       oath.ModeEnforced,
						Status:     ge.Status,
						Reason:     ge.ReasonCode,
						ProjectID:  validated.ProjectID,
						BaseCommit: baseOID,
						Candidate:  candOID,
						RunID:      validated.RunID,
						NoCache:    *noCache,
					})
				}
			}
		}
	}

	return emitAttestResult(*jsonOut, *quiet, stdout, stderr, attestSummary{
		Scope:                  "attest",
		Mode:                   oath.ModeEnforced,
		Status:                 status,
		Reason:                 reason,
		ProjectID:              validated.ProjectID,
		BaseCommit:             baseOID,
		Candidate:              candOID,
		CandidateTree:          candManifest.TreeOID,
		ManifestDigest:         validated.ManifestDigest,
		SpecIdentity:           validated.SpecIdentity,
		ObservableInputsDigest: validated.ObservableInputsDigest,
		PolicyDigest:           validated.PolicyDigest,
		RunID:                  validated.RunID,
		VerifierID:             validated.VerifierID,
		Profile:                validated.Profile,
		Purpose:                validated.Purpose,
		ActualIsolationTier:    validated.ActualIsolationTier,
		DomainVerdict:          validated.DomainVerdict,
		Complete:               validated.Complete,
		NoCache:                *noCache,
		OutPath:                *outPath,
		AuditRecordDigest:      auditDigest,
	})
}

func emitAttestResult(jsonOut, quiet bool, stdout, stderr io.Writer, sum attestSummary) int {
	if jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "attest: status=%s reason=%s verdict=%s tier=%d",
			sum.Status, sum.Reason, sum.DomainVerdict, sum.ActualIsolationTier)
		if sum.Reused {
			fmt.Fprintf(stdout, " reused=true")
		}
		if sum.OutPath != "" {
			fmt.Fprintf(stdout, " out=%s", sum.OutPath)
		}
		fmt.Fprintln(stdout)
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}

func buildCombinedExpectedScope(expectedPackages, expectedScope []string) []string {
	seen := make(map[string]bool, len(expectedPackages)+len(expectedScope))
	var out []string
	for _, p := range expectedPackages {
		if trimmed := strings.TrimSpace(p); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	for _, s := range expectedScope {
		if trimmed := strings.TrimSpace(s); trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

func computeAttestReuseKey(
	pol *oath.Policy,
	candOID string,
	candManifest *oath.SourceManifest,
	specIdentity string,
	verifierID, profile, purpose, oracleInd, keyID string,
	privKey ed25519.PrivateKey,
	sortedPkgs, sortedExpPkgs, sortedExpScope []string,
	canonClaims map[string][]string,
) string {
	if pol == nil || candManifest == nil {
		return ""
	}
	pubBytes := []byte(privKey.Public().(ed25519.PublicKey))
	pubSum := sha256.Sum256(pubBytes)
	binHash := ""
	if exe, err := os.Executable(); err == nil {
		if raw, rErr := os.ReadFile(exe); rErr == nil {
			s := sha256.Sum256(raw)
			binHash = hex.EncodeToString(s[:])
		}
	}
	dig, err := receipt.SHA256Canonical(struct {
		Schema             string              `json:"schema"`
		ProjectID          string              `json:"project_id"`
		CommitOID          string              `json:"commit_oid"`
		TreeOID            string              `json:"tree_oid"`
		ManifestDigest     string              `json:"manifest_digest"`
		PolicyDigest       string              `json:"policy_digest"`
		SpecIdentity       string              `json:"spec_identity"`
		TrustEpoch         oath.Counter        `json:"trust_epoch"`
		Salt               string              `json:"salt"`
		Platform           string              `json:"platform"`
		Profile            string              `json:"profile"`
		Purpose            string              `json:"purpose"`
		VerifierID         string              `json:"verifier_id"`
		OracleIndependence string              `json:"oracle_independence"`
		KeyID              string              `json:"key_id,omitempty"`
		SignerPubSHA256    string              `json:"signer_pub_sha256"`
		GoVersion          string              `json:"go_version"`
		BinarySHA256       string              `json:"binary_sha256,omitempty"`
		Packages           []string            `json:"packages,omitempty"`
		ExpectedPackages   []string            `json:"expected_packages,omitempty"`
		ExpectedScope      []string            `json:"expected_scope,omitempty"`
		ClaimMappings      map[string][]string `json:"claim_mappings,omitempty"`
	}{
		Schema:             "oath.attest-reuse-key/v1",
		ProjectID:          pol.ProjectID,
		CommitOID:          candOID,
		TreeOID:            candManifest.TreeOID,
		ManifestDigest:     candManifest.Digest,
		PolicyDigest:       pol.Digest,
		SpecIdentity:       specIdentity,
		TrustEpoch:         pol.TrustEpoch,
		Salt:               pol.Salt,
		Platform:           defaultPlatform(),
		Profile:            profile,
		Purpose:            purpose,
		VerifierID:         verifierID,
		OracleIndependence: oracleInd,
		KeyID:              keyID,
		SignerPubSHA256:    hex.EncodeToString(pubSum[:]),
		GoVersion:          runtime.Version(),
		BinarySHA256:       binHash,
		Packages:           sortedPkgs,
		ExpectedPackages:   sortedExpPkgs,
		ExpectedScope:      sortedExpScope,
		ClaimMappings:      canonClaims,
	})
	if err != nil {
		return ""
	}
	return dig
}

func verifyCachedAttestOutcome(
	raw []byte,
	baseSigners []oath.SignerIdentity,
	privKey ed25519.PrivateKey,
	keyID string,
	pol *oath.Policy,
	candOID string,
	candManifest *oath.SourceManifest,
	specIdentity string,
	verifierID, profile, purpose, oracleInd string,
	wantInvDigest, wantCheckerDigest, wantBinDigest string,
	expectedCombinedScope []string,
	canonClaims map[string][]string,
) (*oath.VerifierOutcome, *oath.DSSEEnvelope, error) {
	var env oath.DSSEEnvelope
	if err := receipt.DecodeStrictJSON(raw, &env); err != nil {
		return nil, nil, err
	}
	// Always verify signature against the caller's live Ed25519 public key (honoring
	// explicit --key-id or canonical SSH wire derivedKeyID — P3-P1-1) AND (when present
	// on protected base B) against B's allowed_signers + revocations.
	livePubLine, err := receipt.FormatOpenSSHPublicKey(privKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, nil, err
	}
	_, derivedKeyID, err := receipt.ParseOpenSSHPublicKey(livePubLine)
	if err != nil {
		return nil, nil, err
	}
	wantKeyID := strings.TrimSpace(keyID)
	if wantKeyID == "" {
		wantKeyID = derivedKeyID
	}
	if len(env.Signatures) == 0 || env.Signatures[0].KeyID != wantKeyID {
		return nil, nil, errors.New("cached outcome DSSE keyid mismatch")
	}
	liveSigners := []oath.SignerIdentity{{
		Principal: "live-verifier",
		Role:      "verifier",
		PublicKey: livePubLine,
		KeyID:     wantKeyID,
	}}
	stmt, _, err := receipt.VerifyEnvelope(&env, oath.SSHSIGNamespaceVerifier, liveSigners, []string{"verifier"})
	if err != nil {
		return nil, nil, fmt.Errorf("cached outcome failed live key signature check: %w", err)
	}
	if len(baseSigners) > 0 {
		if _, _, bErr := receipt.VerifyEnvelope(&env, oath.SSHSIGNamespaceVerifier, baseSigners, []string{"verifier", "publisher"}); bErr != nil {
			return nil, nil, fmt.Errorf("cached outcome failed base allowed_signers/revocation check: %w", bErr)
		}
	}
	if stmt.PredicateType != oath.PredicateTypeVerifierOutcome {
		return nil, nil, fmt.Errorf("unexpected cached predicateType %q", stmt.PredicateType)
	}
	if !statementHasSubjectSHA256(stmt, candManifest.Digest) {
		return nil, nil, errors.New("cached outcome subject does not bind candidate manifest digest")
	}
	validated, err := receipt.ValidateVerifierOutcome(stmt.Predicate, pol.Salt, "")
	if err != nil {
		return nil, nil, err
	}
	if validated.ProjectID != pol.ProjectID ||
		validated.SubjectKind != oath.SubjectKindImplementation ||
		validated.ManifestDigest != candManifest.Digest ||
		validated.PolicyDigest != pol.Digest ||
		validated.SpecIdentity != specIdentity ||
		validated.TrustEpoch != pol.TrustEpoch ||
		validated.Salt != pol.Salt ||
		validated.VerifierID != verifierID ||
		validated.Profile != profile ||
		validated.Purpose != purpose ||
		validated.Platform != defaultPlatform() ||
		validated.OracleIndependence != oracleInd {
		return nil, nil, errors.New("cached outcome header mismatch")
	}
	// P3-P0-1: Cryptographically verify requested packages/flags/limits (InvocationDigest),
	// pinned Go/bwrap binaries (CheckerDigest), and live oath executable (VerifierBinaryDigest)
	// directly inside the signed DSSE payload — NEVER trust the unauthenticated cache filename!
	if wantInvDigest == "" || validated.InvocationDigest != wantInvDigest {
		return nil, nil, errors.New("cached outcome invocation_digest mismatch (packages/flags/limits differ)")
	}
	if wantCheckerDigest == "" || validated.CheckerDigest != wantCheckerDigest {
		return nil, nil, errors.New("cached outcome checker_digest mismatch (go/bwrap toolchain changed)")
	}
	if wantBinDigest == "" || validated.VerifierBinaryDigest != wantBinDigest {
		return nil, nil, errors.New("cached outcome verifier_binary_digest mismatch (oath binary changed)")
	}
	if validated.ActualIsolationTier < oath.Tier2 || !validated.ActualIsolationProps.VerifiedTier2() || !validated.IndependentObserver {
		return nil, nil, errors.New("cached outcome lacks verified Tier-2 independent observation")
	}
	if validated.DomainVerdict != oath.VerdictPass || !validated.Complete || !validated.ExecutionError.IsExplicitNull() {
		return nil, nil, errors.New("cached outcome is not a complete passing verdict")
	}
	if validated.Implementation == nil ||
		validated.Implementation.ProducingCommit != candOID ||
		validated.Implementation.CandidateTree != candManifest.TreeOID {
		return nil, nil, errors.New("cached outcome commit/tree mismatch (R45)")
	}
	gotScope := append([]string(nil), validated.Implementation.ExpectedScope...)
	sort.Strings(gotScope)
	if !slices.Equal(gotScope, expectedCombinedScope) {
		return nil, nil, errors.New("cached outcome expected_scope mismatch")
	}
	// P3-P0-1: Verify exact CaseClaimLinks set equality (all Satisfied==true) inside the
	// signed DSSE payload so no-claim-map / altered-claim outcomes cannot be replayed.
	wantClaims := make(map[string]bool)
	for cid, claims := range canonClaims {
		for _, cl := range claims {
			wantClaims[cid+"\x00"+cl] = true
		}
	}
	gotClaims := make(map[string]bool, len(validated.Implementation.CaseClaimLinks))
	for _, link := range validated.Implementation.CaseClaimLinks {
		if !link.Satisfied || strings.TrimSpace(link.CaseID) == "" || strings.TrimSpace(link.ClaimID) == "" {
			return nil, nil, errors.New("cached outcome contains unsatisfied or malformed case_claim_link")
		}
		gotClaims[link.CaseID+"\x00"+link.ClaimID] = true
	}
	if len(gotClaims) != len(wantClaims) {
		return nil, nil, errors.New("cached outcome case_claim_links count mismatch")
	}
	for pair := range wantClaims {
		if !gotClaims[pair] {
			return nil, nil, errors.New("cached outcome missing required case_claim_link")
		}
	}
	return validated, &env, nil
}
