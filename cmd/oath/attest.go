package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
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
	OutPath                string              `json:"out_path,omitempty"`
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
	inventoryPath := fs.String("inventory", "", "optional accepted inventory JSON path to pre-declare ExpectedScope")
	var expectedScopeFlags stringListFlag
	fs.Var(&expectedScopeFlags, "expected-scope", "pre-declared expected case or package ID for R33 completeness (repeatable)")
	outPath := fs.String("out", "", "output path for signed DSSE VerifierOutcome envelope JSON")
	noCache := fs.Bool("no-cache", false, "disable build/test caches (always enforced in Tier-2 sandbox)")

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

	var expectedScope []string
	for _, sc := range expectedScopeFlags {
		if trimmed := strings.TrimSpace(sc); trimmed != "" {
			expectedScope = append(expectedScope, trimmed)
		}
	}
	if strings.TrimSpace(*inventoryPath) != "" {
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
		var inv oath.Inventory
		if decErr := receipt.DecodeStrictJSON(rawInv, &inv); decErr != nil {
			st, rc, retry := gateErrDetails(decErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "decode --inventory %q: %v", *inventoryPath, decErr)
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
		if len(expectedScope) == 0 {
			for _, c := range inv.Cases {
				if trimmed := strings.TrimSpace(c.ID); trimmed != "" {
					expectedScope = append(expectedScope, trimmed)
				}
			}
		}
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
			ExpectedScope:        expectedScope,
			PreDeclaredPlatforms: pol.PreDeclaredPlatformMap,
		},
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

	outcome, env, err := launcher.AttestRun(ctx, attestCfg)
	if err != nil {
		st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonInfraFault)
		logDiag(stderr, *quiet, "sandboxed attest failed: %v", err)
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
			RunID:          runID,
			VerifierID:     vid,
			Profile:        prof,
			Purpose:        purp,
			NoCache:        *noCache,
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
		if sum.OutPath != "" {
			fmt.Fprintf(stdout, " out=%s", sum.OutPath)
		}
		fmt.Fprintln(stdout)
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}
