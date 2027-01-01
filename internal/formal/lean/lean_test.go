package lean

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func testKeyAndAllowed(t *testing.T, principal, role, options string) (ed25519.PrivateKey, []byte) {
	t.Helper()
	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	opt := "role=" + role
	if options != "" {
		opt = opt + "," + options
	}
	allowed := []byte(principal + " " + opt + " " + pubLine + "\n")
	return priv, allowed
}

func makeValidAuditSpec(t *testing.T) AuditSpec {
	t.Helper()
	challengeBytes := []byte("theorem sort_preserves_multiset : ∀ xs, Perm (sort xs) xs")
	challengeDigest := sha256Hex(string(challengeBytes))
	specDigest := sha256Hex("signed-spec-v1")
	proofEnvBytes := []byte("lean-proof-env-bytes-v4.37.0")
	proofEnvDigest := sha256Hex(string(proofEnvBytes))
	transcriptBytes := []byte("leanchecker: OK (0 warnings, 0 errors)")
	transcriptDigest := sha256Hex(string(transcriptBytes))

	priv, allowed := testKeyAndAllowed(t, "alice@example.com", "maintainer", "")
	sigPEM, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceApproval, []byte(challengeDigest))
	if err != nil {
		t.Fatalf("SignSSHSIG: %v", err)
	}

	return AuditSpec{
		SchemaVersion:       SchemaVersionAuditSpec,
		ProjectID:           "github.com/Code000-211/example",
		StatementID:         "thm.sort_preserves_multiset",
		SpecDigest:          specDigest,
		ChallengeDigest:     challengeDigest,
		ToolchainVersion:    "4.37.0",
		PinnedImports:       []string{"Init", "Std.Data.List.Perm"},
		TargetTheorems:      []string{"SpecOracle.sort_preserves_multiset"},
		TargetDigest:        challengeDigest,
		DomainDigest:        sha256Hex("domain-v1"),
		QualificationDigest: sha256Hex("qual-v1"),
		ProofEnvDigest:      proofEnvDigest,
		ProofEnvBytes:       proofEnvBytes,
		Policy: LeanPolicy{
			MinToolchainVersion: MinLeanVersion,
			RequirePersonalSig:  true,
		},
		ChallengeAuth: ChallengeAuth{
			ChallengeBytes:    challengeBytes,
			SignaturePEM:      sigPEM,
			Namespace:         oath.SSHSIGNamespaceApproval,
			AllowedSignersRaw: allowed,
			Now:               time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		LeanChecker: LeanCheckerEvidence{
			Ran:               true,
			Passed:            true,
			ExitCode:          0,
			Complete:          true,
			BinaryDigest:      sha256Hex("leanchecker-4.37.0"),
			EnvironmentDigest: sha256Hex("env-4.37.0"),
			TranscriptBytes:   transcriptBytes,
			TranscriptDigest:  transcriptDigest,
		},
		Comparator: ComparatorEvidence{
			Tool:             "lean4export",
			Ran:              true,
			Passed:           true,
			SignatureMatched: true,
			SpecDigest:       specDigest,
			ChallengeDigest:  challengeDigest,
			ToolDigest:       sha256Hex("lean4export-4.37.0"),
			TranscriptDigest: sha256Hex("cmp-transcript"),
		},
		Graph: DeclGraph{
			ToolchainVersion: "4.37.0",
			Decls: map[string]DeclNode{
				"SpecOracle.sort_preserves_multiset": {
					Name:         "SpecOracle.sort_preserves_multiset",
					Kind:         "theorem",
					Module:       "SpecOracle",
					Dependencies: []string{"SpecOracle.helper_perm"},
					Axioms:       []string{"propext", "Quot.sound"},
				},
				"SpecOracle.helper_perm": {
					Name:         "SpecOracle.helper_perm",
					Kind:         "theorem",
					Module:       "SpecOracle",
					Dependencies: []string{"SpecOracle.sort"},
					Axioms:       []string{"Classical.choice"},
				},
				"SpecOracle.sort": {
					Name:   "SpecOracle.sort",
					Kind:   "def",
					Module: "SpecOracle",
				},
				// Auxiliary executable CLI driver strictly OUTSIDE target theorem closure (R28, SpecOracle.lean#L42-L54).
				"SpecOracle.main": {
					Name:           "SpecOracle.main",
					Kind:           "def",
					Module:         "SpecOracle",
					Attributes:     []string{`@[extern "c_cli_read"]`},
					IsPartial:      true,
					UsesIO:         true,
					ExecutableRole: true,
				},
			},
		},
		Salt:                   "salt-2027-01",
		ObservableInputsDigest: sha256Hex("obs-inputs"),
		PolicyDigest:           sha256Hex("policy-v1"),
		ObligationRevision:     "rev-1",
		RunID:                  "run-lean-1",
		ShardID:                "0",
		VerifierID:             "oath-lean-auditor",
		VerifierBinaryDigest:   sha256Hex("verifier-bin"),
		InvocationDigest:       sha256Hex("invocation-1"),
		EnvironmentDigest:      sha256Hex("env-4.37.0"),
		Platform:               "linux/amd64",
		Profile:                "formal-design",
		Purpose:                "lean_design_proof",
		Group:                  "formal",
		TrustEpoch:             oath.Counter(1),
		TrustDomain:            "verifier",
		ActualIsolationTier:    oath.Tier2,
		ActualIsolationProps: oath.IsolationProperties{
			EphemeralSandbox:       true,
			ReadOnlyInputs:         true,
			PrivateWritableOutputs: true,
			CleanHomeTmp:           true,
			NetworkDenied:          true,
			ResourceLimitsEnforced: true,
			ExternalSupervisor:     true,
		},
	}
}

func TestAudit_ValidLean437WithExternalCLIDriver(t *testing.T) {
	spec := makeValidAuditSpec(t)
	report, err := Audit(spec)
	if err != nil {
		t.Fatalf("expected clean audit pass, got error: %v", err)
	}
	if !report.Passed || !report.ChallengeVerified || !report.LeanCheckerPassed || !report.ComparatorPassed {
		t.Fatalf("unexpected report flags: %+v", report)
	}
	if report.Outcome == nil {
		t.Fatal("expected emitted VerifierOutcome")
	}
	if report.Outcome.SubjectKind != oath.SubjectKindDesign {
		t.Fatalf("expected design subject_kind, got %q", report.Outcome.SubjectKind)
	}
	if report.Outcome.ReplayStatus != "replayed" {
		t.Fatalf("expected replay_status=replayed, got %q", report.Outcome.ReplayStatus)
	}
	if report.Outcome.DomainVerdict != oath.VerdictPass {
		t.Fatalf("expected domain_verdict=pass, got %q", report.Outcome.DomainVerdict)
	}
	if !report.Outcome.ExecutionError.IsExplicitNull() {
		t.Fatal("expected explicit null execution_error")
	}
	if report.Outcome.Implementation != nil {
		t.Fatal("design outcome must not include implementation payload")
	}

	// Verify auxiliary CLI driver outside closure was audited separately and did NOT disqualify pure theorem.
	if len(report.ClosureResult.ExecutableDriverAudits) != 1 {
		t.Fatalf("expected 1 executable driver audit, got %d", len(report.ClosureResult.ExecutableDriverAudits))
	}
	drv := report.ClosureResult.ExecutableDriverAudits[0]
	if drv.DeclName != "SpecOracle.main" || drv.DisqualifiesTheorems {
		t.Fatalf("unexpected driver audit: %+v", drv)
	}
	if !drv.UsesPartial || !drv.UsesIO {
		t.Fatalf("expected driver flags preserved: %+v", drv)
	}

	// Verify emitted outcome strictly passes receipt.ValidateVerifierOutcome!
	raw, err := json.Marshal(report.Outcome)
	if err != nil {
		t.Fatalf("marshal outcome: %v", err)
	}
	if _, err := receipt.ValidateVerifierOutcome(raw, spec.Salt, spec.ObservableInputsDigest); err != nil {
		t.Fatalf("emitted outcome failed ValidateVerifierOutcome: %v", err)
	}

	// Confirm Lean.trustCompiler removal note is recorded.
	if len(report.ClosureResult.Notes) == 0 || !strings.Contains(report.ClosureResult.Notes[0], RemovedAxiomTrustCompiler) {
		t.Fatalf("expected Lean.trustCompiler removal note, got %v", report.ClosureResult.Notes)
	}
}

func TestAuditTheoremClosures_RejectsForbiddenConstructsInClosure(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(*DeclGraph)
		wantKind string
	}{
		{
			name: "custom_unapproved_axiom",
			mutate: func(g *DeclGraph) {
				g.Decls["SpecOracle.helper_perm"] = DeclNode{
					Name:   "SpecOracle.helper_perm",
					Kind:   "axiom",
					Module: "SpecOracle",
				}
			},
			wantKind: "unapproved_axiom",
		},
		{
			name: "sorryAx_transitive",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.helper_perm"]
				d.Axioms = append(d.Axioms, "sorryAx")
				g.Decls["SpecOracle.helper_perm"] = d
			},
			wantKind: "sorry_ax",
		},
		{
			name: "native_decide_flag",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.helper_perm"]
				d.UsesNativeDecide = true
				g.Decls["SpecOracle.helper_perm"] = d
			},
			wantKind: "native_decide",
		},
		{
			name: "native_decide_ofReduceBool_axiom",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.helper_perm"]
				d.Axioms = append(d.Axioms, "Lean.ofReduceBool")
				g.Decls["SpecOracle.helper_perm"] = d
			},
			wantKind: "native_decide",
		},
		{
			name: "bv_decide_flag",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.helper_perm"]
				d.UsesBVDecide = true
				g.Decls["SpecOracle.helper_perm"] = d
			},
			wantKind: "bv_decide",
		},
		{
			name: "extern_attr_in_closure",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.sort"]
				d.Attributes = []string{`@[extern "c_fast_sort"]`}
				g.Decls["SpecOracle.sort"] = d
			},
			wantKind: "forbidden_attribute",
		},
		{
			name: "implemented_by_attr_in_closure",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.sort"]
				d.Attributes = []string{`@[implemented_by SpecOracle.sortFast]`}
				g.Decls["SpecOracle.sort"] = d
			},
			wantKind: "forbidden_attribute",
		},
		{
			name: "csimp_attr_in_closure",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.sort"]
				d.Attributes = []string{"@[csimp]"}
				g.Decls["SpecOracle.sort"] = d
			},
			wantKind: "forbidden_attribute",
		},
		{
			name: "unsafe_in_closure",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.sort"]
				d.IsUnsafe = true
				g.Decls["SpecOracle.sort"] = d
			},
			wantKind: "unsafe_decl",
		},
		{
			name: "partial_in_closure",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.sort"]
				d.IsPartial = true
				g.Decls["SpecOracle.sort"] = d
			},
			wantKind: "partial_decl",
		},
		{
			name: "opaque_in_closure",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.sort"]
				d.IsOpaque = true
				g.Decls["SpecOracle.sort"] = d
			},
			wantKind: "opaque_decl",
		},
		{
			name: "removed_Lean_trustCompiler_ref",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.helper_perm"]
				d.Axioms = append(d.Axioms, RemovedAxiomTrustCompiler)
				g.Decls["SpecOracle.helper_perm"] = d
			},
			wantKind: "removed_axiom_ref",
		},
		{
			name: "missing_dependency",
			mutate: func(g *DeclGraph) {
				d := g.Decls["SpecOracle.sort"]
				d.Dependencies = []string{"SpecOracle.vanished"}
				g.Decls["SpecOracle.sort"] = d
			},
			wantKind: "missing_decl",
		},
		{
			name: "unsupported_toolchain_4_36_9",
			mutate: func(g *DeclGraph) {
				g.ToolchainVersion = "4.36.9"
			},
			wantKind: "version_unsupported",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := makeValidAuditSpec(t)
			tc.mutate(&spec.Graph)
			res, err := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, spec.Policy)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Passed {
				t.Fatalf("expected closure audit to reject %s, but it passed", tc.name)
			}
			found := false
			for _, f := range res.Findings {
				if f.Kind == tc.wantKind {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected finding kind %q, got %+v", tc.wantKind, res.Findings)
			}
		})
	}
}

func TestAuditTheoremClosures_RejectsPolicyEnablingSorryOrTrustCompiler(t *testing.T) {
	spec := makeValidAuditSpec(t)
	_, err := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, LeanPolicy{
		PermittedAxioms: []string{"propext", "sorryAx"},
	})
	if err == nil {
		t.Fatal("expected sorryAx in PermittedAxioms to be rejected")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonHardFloorViolation {
		t.Fatalf("expected ReasonHardFloorViolation, got %v", err)
	}

	_, err = AuditTheoremClosures(spec.Graph, spec.TargetTheorems, LeanPolicy{
		PermittedAxioms: []string{"propext", RemovedAxiomTrustCompiler},
	})
	if err == nil {
		t.Fatal("expected Lean.trustCompiler in PermittedAxioms to be rejected")
	}
}

func TestAudit_RejectsChallengeAuthFailures(t *testing.T) {
	t.Run("missing_signature", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.ChallengeAuth.SignaturePEM = nil
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.ChallengeVerified {
			t.Fatalf("expected rejection for missing challenge signature, got rep=%+v err=%v", rep, err)
		}
		if rep.Outcome.ReplayStatus != "unreplayed" {
			t.Fatalf("expected unreplayed, got %q", rep.Outcome.ReplayStatus)
		}
	})

	t.Run("tampered_challenge_bytes", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.ChallengeAuth.ChallengeBytes = []byte("weakened statement")
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.ChallengeVerified {
			t.Fatalf("expected rejection for tampered challenge bytes, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("wrong_namespace", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.ChallengeAuth.Namespace = oath.SSHSIGNamespaceVerifier
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.ChallengeVerified {
			t.Fatalf("expected rejection for wrong SSHSIG namespace, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("bot_role_rejected", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		priv, allowed := testKeyAndAllowed(t, "ci-bot", "verifier", "")
		sigPEM, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceSpec, []byte(spec.ChallengeDigest))
		if err != nil {
			t.Fatal(err)
		}
		spec.ChallengeAuth.SignaturePEM = sigPEM
		spec.ChallengeAuth.AllowedSignersRaw = allowed
		spec.ChallengeAuth.Namespace = oath.SSHSIGNamespaceSpec
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.ChallengeVerified {
			t.Fatalf("expected rejection for non-human verifier role, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("revoked_key_rejected_globally", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		priv, allowedActive := testKeyAndAllowed(t, "alice@example.com", "maintainer", "")
		revokedLine := strings.Replace(string(allowedActive), "role=maintainer", "role=maintainer,revoked", 1)
		sigPEM, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceApproval, []byte(spec.ChallengeDigest))
		if err != nil {
			t.Fatal(err)
		}
		spec.ChallengeAuth.SignaturePEM = sigPEM
		spec.ChallengeAuth.AllowedSignersRaw = append(allowedActive, []byte(revokedLine)...)
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.ChallengeVerified {
			t.Fatalf("expected rejection for globally revoked key, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("valid_oath_spec_v1_namespace", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		priv, allowed := testKeyAndAllowed(t, "bob@example.com", "owner", `namespaces="oath-spec-v1"`)
		sigPEM, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceSpec, []byte(spec.ChallengeDigest))
		if err != nil {
			t.Fatal(err)
		}
		spec.ChallengeAuth.SignaturePEM = sigPEM
		spec.ChallengeAuth.AllowedSignersRaw = allowed
		spec.ChallengeAuth.Namespace = oath.SSHSIGNamespaceSpec
		rep, err := Audit(spec)
		if err != nil || !rep.Passed {
			t.Fatalf("expected oath-spec-v1 owner signature to pass, got err=%v rep=%+v", err, rep)
		}
	})
}

func TestAudit_RejectsIncompleteReplayOrComparatorMismatch(t *testing.T) {
	t.Run("incomplete_leanchecker", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.LeanChecker.Complete = false
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.Outcome.ReplayStatus != "unreplayed" {
			t.Fatalf("expected incomplete leanchecker rejection, got rep=%+v err=%v", rep, err)
		}
		if rep.Outcome.DomainVerdict != oath.VerdictUnknown {
			t.Fatalf("expected VerdictUnknown, got %q", rep.Outcome.DomainVerdict)
		}
	})

	t.Run("comparator_signature_mismatch", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.Comparator.SignatureMatched = false
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.ComparatorPassed || rep.Outcome.ReplayStatus != "unreplayed" {
			t.Fatalf("expected comparator mismatch rejection, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("comparator_wrong_spec_digest", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.Comparator.SpecDigest = sha256Hex("other-spec")
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.ComparatorPassed {
			t.Fatalf("expected comparator spec digest mismatch rejection, got rep=%+v err=%v", rep, err)
		}
	})
}

func TestAuditTheoremClosures_HandlesCyclesAndAcceptsLean438(t *testing.T) {
	graph := DeclGraph{
		ToolchainVersion: "leanprover/lean4:v4.38.1",
		Decls: map[string]DeclNode{
			"A": {Name: "A", Kind: "theorem", Dependencies: []string{"B"}},
			"B": {Name: "B", Kind: "theorem", Dependencies: []string{"A"}, Axioms: []string{"propext"}},
		},
	}
	res, err := AuditTheoremClosures(graph, []string{"A"}, LeanPolicy{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Passed || !res.Lean437Verified {
		t.Fatalf("expected cyclic clean Lean 4.38.1 graph to pass, got %+v", res)
	}
	if len(res.AllClosureDecls) != 2 {
		t.Fatalf("expected 2 closure decls, got %v", res.AllClosureDecls)
	}
}

func TestAuditTheoremClosures_IncludesIsSpecDeclRoots(t *testing.T) {
	// P0-19: Signed spec declarations (IsSpecDecl: true) MUST be audited even if
	// omitted from caller-supplied target_theorems.
	graph := DeclGraph{
		ToolchainVersion: "4.37.0",
		Decls: map[string]DeclNode{
			"Spec.clean_theorem": {
				Name:   "Spec.clean_theorem",
				Kind:   "theorem",
				Axioms: []string{"propext"},
			},
			"Spec.signed_contract": {
				Name:         "Spec.signed_contract",
				Kind:         "def",
				IsSpecDecl:   true,
				Dependencies: []string{"Spec.evil_helper"},
			},
			"Spec.evil_helper": {
				Name:   "Spec.evil_helper",
				Kind:   "def",
				Axioms: []string{"sorryAx"},
			},
		},
	}
	res, err := AuditTheoremClosures(graph, []string{"Spec.clean_theorem"}, LeanPolicy{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Passed {
		t.Fatal("expected IsSpecDecl depending on sorryAx to fail closure audit")
	}
	if _, ok := res.ClosureDecls["Spec.signed_contract"]; !ok {
		t.Fatalf("expected Spec.signed_contract in ClosureDecls, got %+v", res.ClosureDecls)
	}
	found := false
	for _, f := range res.Findings {
		if f.Target == "Spec.signed_contract" && f.Kind == "sorry_ax" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected sorry_ax finding on Spec.signed_contract, got %+v", res.Findings)
	}
}

func TestAuditTheoremClosures_CompoundScopedAndMalformedAttributes(t *testing.T) {
	// P0-20: Compound, visibility-modified, and malformed Lean 4 attributes.
	forbiddenAttrs := []string{
		`@[inline, extern "c_evil"]`,
		`@[scoped implemented_by foo]`,
		`@[local csimp]`,
		`@[global local export]`,
		`@[extern,inline]`,
		`@[inline, simp "a,b", extern "c_fn"]`,
	}
	for _, attr := range forbiddenAttrs {
		t.Run("forbidden_"+attr, func(t *testing.T) {
			spec := makeValidAuditSpec(t)
			d := spec.Graph.Decls["SpecOracle.sort"]
			d.Attributes = []string{attr}
			spec.Graph.Decls["SpecOracle.sort"] = d
			res, err := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, spec.Policy)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Passed {
				t.Fatalf("expected attribute %q to be rejected", attr)
			}
			found := false
			for _, f := range res.Findings {
				if f.Kind == "forbidden_attribute" {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected forbidden_attribute for %q, got %+v", attr, res.Findings)
			}
		})
	}

	malformedAttrs := []string{
		`@[extern`,
		`extern]`,
		`@[inline, ]`,
		`@[scoped]`,
		`@[inline, "unterminated]`,
	}
	for _, attr := range malformedAttrs {
		t.Run("malformed_"+attr, func(t *testing.T) {
			spec := makeValidAuditSpec(t)
			d := spec.Graph.Decls["SpecOracle.sort"]
			d.Attributes = []string{attr}
			spec.Graph.Decls["SpecOracle.sort"] = d
			res, err := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, spec.Policy)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Passed {
				t.Fatalf("expected malformed attribute %q to fail closed", attr)
			}
			found := false
			for _, f := range res.Findings {
				if f.Kind == "malformed_attribute" {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected malformed_attribute for %q, got %+v", attr, res.Findings)
			}
		})
	}

	// Benign compound attribute list should pass.
	spec := makeValidAuditSpec(t)
	d := spec.Graph.Decls["SpecOracle.sort"]
	d.Attributes = []string{`@[inline, local simp "a, b"]`}
	spec.Graph.Decls["SpecOracle.sort"] = d
	res, err := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, spec.Policy)
	if err != nil || !res.Passed {
		t.Fatalf("expected benign compound attribute to pass, got res=%+v err=%v", res, err)
	}
}

func TestAudit_P1_09_Hardening(t *testing.T) {
	t.Run("missing_proof_env_digest_rejected", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.ProofEnvDigest = ""
		spec.ProofEnvBytes = nil
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.Outcome.ReplayStatus == "replayed" {
			t.Fatalf("expected missing ProofEnvDigest rejected, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("empty_salt_rejected", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.Salt = ""
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.Outcome.ReplayStatus == "replayed" {
			t.Fatalf("expected empty Salt rejected, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("empty_observable_inputs_digest_rejected", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.ObservableInputsDigest = ""
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.Outcome.ReplayStatus == "replayed" {
			t.Fatalf("expected empty ObservableInputsDigest rejected, got rep=%+v err=%v", rep, err)
		}
	})

	t.Run("sub_tier2_isolation_rejected", func(t *testing.T) {
		spec := makeValidAuditSpec(t)
		spec.ActualIsolationTier = oath.Tier1
		rep, err := Audit(spec)
		if err == nil || rep.Passed || rep.Outcome.ReplayStatus == "replayed" {
			t.Fatalf("expected Tier1 isolation rejected, got rep=%+v err=%v", rep, err)
		}

		spec2 := makeValidAuditSpec(t)
		spec2.ActualIsolationProps.NetworkDenied = false
		rep2, err2 := Audit(spec2)
		if err2 == nil || rep2.Passed || rep2.Outcome.ReplayStatus == "replayed" {
			t.Fatalf("expected unverified Tier2 props rejected, got rep=%+v err=%v", rep2, err2)
		}
	})

	t.Run("untrimmed_kind_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			kind string
			want string
		}{
			{" unsafe ", "unsafe_decl"},
			{"\tpartial\n", "partial_decl"},
			{" opaque ", "opaque_decl"},
		} {
			spec := makeValidAuditSpec(t)
			d := spec.Graph.Decls["SpecOracle.sort"]
			d.Kind = tc.kind
			spec.Graph.Decls["SpecOracle.sort"] = d
			res, err := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, spec.Policy)
			if err != nil || res.Passed {
				t.Fatalf("expected kind %q to fail closed, got res=%+v err=%v", tc.kind, res, err)
			}
		}
	})

	t.Run("sorry_and_admit_tactics_rejected_even_if_permitted", func(t *testing.T) {
		for _, tac := range []string{"sorry", "admit", " SORRY "} {
			spec := makeValidAuditSpec(t)
			d := spec.Graph.Decls["SpecOracle.helper_perm"]
			d.TacticsUsed = []string{tac}
			spec.Graph.Decls["SpecOracle.helper_perm"] = d
			spec.Policy.PermittedTacticAssumptions = []string{"sorry", "admit"}
			res, err := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, spec.Policy)
			if err != nil || res.Passed {
				t.Fatalf("expected tactic %q to be unconditionally rejected, got res=%+v err=%v", tac, res, err)
			}
		}
	})

	t.Run("parse_lean_version_strict_prefix", func(t *testing.T) {
		for _, bad := range []string{"4.36.0:4.37.0", "foo:v4.37.0", "leanprover/lean4:4.36.0:4.37.0", "vv4.37.0"} {
			if _, err := ParseLeanVersion(bad); err == nil {
				t.Fatalf("expected ParseLeanVersion(%q) to fail", bad)
			}
		}
		for _, good := range []string{"4.37.0", "v4.37.0", "leanprover/lean4:v4.37.0", "leanprover/lean4:4.37.0"} {
			v, err := ParseLeanVersion(good)
			if err != nil || v.String() != "4.37.0" {
				t.Fatalf("expected ParseLeanVersion(%q)=4.37.0, got v=%v err=%v", good, v, err)
			}
		}
	})
}
