package gate

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/pkg/oath"
)

type stubPolicyEngine struct {
	diffRes *oath.DiffClassificationResult
	diffErr error
	invRes  *oath.InventoryReconcileResult
	invErr  error
}

func (s *stubPolicyEngine) ParsePolicy([]byte) (*oath.Policy, error) { return nil, nil }
func (s *stubPolicyEngine) ClassifyZone(*oath.Policy, string) oath.Zone {
	return oath.ZoneCodeRoot
}
func (s *stubPolicyEngine) ClassifyDiff(*oath.Policy, []oath.GitDiffEntry, *oath.SourceManifest) (*oath.DiffClassificationResult, error) {
	if s.diffErr != nil {
		return nil, s.diffErr
	}
	if s.diffRes != nil {
		return s.diffRes, nil
	}
	return &oath.DiffClassificationResult{Class: oath.ChangeClassOrdinary, DiffDigest: "sha256:diff"}, nil
}
func (s *stubPolicyEngine) ValidateEnrollment(oath.EnrollmentRequest) (oath.EnrollmentMode, error) {
	return oath.EnrollmentExecutableOnB, nil
}
func (s *stubPolicyEngine) ReconcileInventory(in oath.InventoryReconcileInput) (*oath.InventoryReconcileResult, error) {
	if s.invErr != nil {
		return nil, s.invErr
	}
	if s.invRes != nil {
		return s.invRes, nil
	}
	return &oath.InventoryReconcileResult{
		ExpectedInventory: in.AcceptedInventory,
		NextInventory:     in.AcceptedInventory,
		Passed:            true,
	}, nil
}
func (s *stubPolicyEngine) CheckAssuranceDowngrade(oath.AssuranceDimensions, oath.AssuranceDimensions, oath.AssuranceDimensions) []oath.DiagnosticFinding {
	return nil
}

type stubReceiptService struct {
	waiverErr error
}

func (s *stubReceiptService) CanonicalizeJSON(raw []byte) ([]byte, error) { return raw, nil }
func (s *stubReceiptService) DecodeStrictJSON([]byte, any) error          { return nil }
func (s *stubReceiptService) SHA256Canonical(any) (string, error)         { return "sha256:canon", nil }
func (s *stubReceiptService) SignStatement(*oath.InTotoStatement, string, string, any) (*oath.DSSEEnvelope, error) {
	return nil, nil
}
func (s *stubReceiptService) VerifyEnvelope(*oath.DSSEEnvelope, string, []oath.SignerIdentity, []string) (*oath.InTotoStatement, *oath.SignerIdentity, error) {
	return nil, nil, nil
}
func (s *stubReceiptService) ValidateVerifierOutcome([]byte, string, string) (*oath.VerifierOutcome, error) {
	return nil, nil
}
func (s *stubReceiptService) ValidateAdmissionReceipt([]byte) (*oath.AdmissionReceipt, error) {
	return nil, nil
}
func (s *stubReceiptService) ValidateWaiver(w *oath.Waiver, pol *oath.Policy, base, cand, tree, diff string, now time.Time) error {
	if s.waiverErr != nil {
		return s.waiverErr
	}
	if w.BaseCommit != base || w.CandidateCommit != cand {
		return oath.NewGateError(oath.StatusFailed, oath.ReasonWaiverInvalid, "scope mismatch", false, nil)
	}
	if w.ExpiresAt != nil && !now.Before(*w.ExpiresAt) {
		return oath.NewGateError(oath.StatusFailed, oath.ReasonWaiverExpired, "expired", false, nil)
	}
	return nil
}
func (s *stubReceiptService) SanitizePeerFinding(f oath.DiagnosticFinding, hidden bool) oath.DiagnosticFinding {
	out := oath.DiagnosticFinding{
		ReasonCode: oath.SafeReasonCode(f.ReasonCode),
		Retryable:  f.Retryable,
	}
	if !hidden {
		out.CaseID = f.CaseID
		out.Path = f.Path
	}
	return out
}
func (s *stubReceiptService) BuildAuditRecord([]byte, int, string, string) (*oath.AuditRecord, []byte) {
	return nil, nil
}

func tier2Props() oath.IsolationProperties {
	return oath.IsolationProperties{
		EphemeralSandbox:       true,
		ReadOnlyInputs:         true,
		PrivateWritableOutputs: true,
		CleanHomeTmp:           true,
		NetworkDenied:          true,
		ResourceLimitsEnforced: true,
		ExternalSupervisor:     true,
	}
}

func validGateInput() oath.GateInput {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	return oath.GateInput{
		Mode:            oath.ModeEnforced,
		Scope:           "gate",
		ProjectID:       "proj-oath",
		TargetRef:       "refs/heads/main",
		BaseCommit:      "commitB",
		CandidateCommit: "commitC",
		View: oath.AuthoritativeView{
			Mode:       "git_only",
			BaseCommit: "commitB",
			ViewDigest: "view-1",
		},
		Policy: &oath.Policy{
			SchemaVersion:     oath.SchemaVersionPolicy,
			ProjectID:         "proj-oath",
			TargetRef:         "refs/heads/main",
			Mode:              oath.ModeEnforced,
			TrustEpoch:        1,
			Salt:              "salt-v1",
			Digest:            "sha256:pol1",
			RequiredProfiles:  []string{"go"},
			RequiredVerifiers: []string{"ci-verifier"},
			HardFloors: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
			},
		},
		ParentSpecDigest:    "sha256:spec1",
		CandidateSpecDigest: "sha256:spec1",
		SourceManifest: &oath.SourceManifest{
			SchemaVersion: oath.SchemaVersionSourceManifest,
			CommitOID:     "commitC",
			TreeOID:       "treeC",
			Digest:        "sha256:manifestC",
		},
		AssignmentSnapshot: oath.AssignmentSnapshot{
			SnapshotID:          "snap-1",
			AuthoritativeLookup: true,
			AuthoritativeAbsent: true,
		},
		VerifierOutcomes: []*oath.VerifierOutcome{
			{
				SchemaVersion:            oath.SchemaVersionVerifierOutcome,
				ProjectID:                "proj-oath",
				SubjectKind:              oath.SubjectKindImplementation,
				ManifestDigest:           "sha256:manifestC",
				Group:                    "grp-1",
				RunID:                    "run-1",
				VerifierID:               "ci-verifier",
				VerifierBinaryDigest:     strings.Repeat("a", 64),
				CheckerID:                "gotest",
				CheckerDigest:            strings.Repeat("b", 64),
				InvocationDigest:         strings.Repeat("c", 64),
				EnvironmentDigest:        strings.Repeat("d", 64),
				DependencyManifestDigest: "sha256:manifestC",
				Platform:                 "linux/amd64",
				Profile:                  "go",
				PolicyDigest:             "sha256:pol1",
				SpecIdentity:             "sha256:spec1",
				TrustEpoch:               1,
				Salt:                     "salt-v1",
				ObservableInputsDigest:   "sha256:obs-1",
				ActualIsolationTier:      oath.Tier2,
				ActualIsolationProps:     tier2Props(),
				EvidenceKind:             "go_test_json",
				OracleIndependence:       "protected_blackbox",
				IndependentObserver:      true,
				Complete:                 true,
				Bounds:                   1,
				ReplayStatus:             "not_applicable",
				DomainVerdict:            oath.VerdictPass,
				ExecutionError:           oath.NullExecutionError(),
				Implementation: &oath.ImplOutcomePayload{
					ProducingCommit:       "commitC",
					CandidateTree:         "treeC",
					SourceManifest:        oath.SourceManifest{Digest: "sha256:manifestC", TreeOID: "treeC"},
					TestedObjectDigest:    "sha256:manifestC",
					EffectiveConfigDigest: "sha256:pol1",
					ExpectedScope:         []string{"pkg/TestFoo"},
					ObservedCases: []oath.ObservedCase{
						{ID: "pkg/TestFoo", Package: "pkg", Test: "TestFoo", Leaf: "TestFoo", Purpose: "unit", Platform: "linux/amd64", Status: oath.CasePass, TerminalCount: 1, Independent: true},
					},
				},
			},
		},
		VerifiedSigners: map[string]oath.SignerIdentity{
			"run-1": {Principal: "ci@oath", Role: "verifier"},
		},
		Platform: "linux/amd64",
		Now:      now,
	}
}

func TestEvaluateHappyPathEmitsAdmissionReceiptOnly(t *testing.T) {
	ev := NewEvaluator(&stubPolicyEngine{}, &stubReceiptService{}, review.NewResolver(nil))
	out := ev.Evaluate(validGateInput())
	if out.Status != oath.StatusEligible || out.ExitCode != oath.ExitSuccess {
		t.Fatalf("expected eligible exit 0, got status=%s reason=%s exit=%d findings=%+v", out.Status, out.ReasonCode, out.ExitCode, out.Findings)
	}
	if out.Receipt == nil || out.Evaluation != nil {
		t.Fatalf("Freeze-Review §2B violation: expected Receipt != nil and Evaluation == nil")
	}
	if out.Receipt.SchemaVersion != oath.SchemaVersionAdmission || out.Receipt.Status != oath.StatusEligible {
		t.Fatalf("unexpected receipt header: %+v", out.Receipt)
	}
	if out.Receipt.ExpectedSpecDigest != "sha256:spec1" || out.Receipt.ActualSpecDigest != "sha256:spec1" {
		t.Fatalf("expected separate spec digests populated: %+v", out.Receipt)
	}
}

func TestEvaluateStalenessAndPreFlightPolicyViolation(t *testing.T) {
	// Head advanced (R48).
	ev := NewEvaluator(&stubPolicyEngine{}, &stubReceiptService{}, review.NewResolver(nil))
	in := validGateInput()
	in.LiveHeadCommit = "commitB-new"
	out := ev.Evaluate(in)
	if out.Status != oath.StatusStale || out.ReasonCode != oath.ReasonHeadAdvanced || out.Receipt != nil || out.Evaluation == nil {
		t.Fatalf("expected stale head_advanced Evaluation, got %+v", out)
	}

	// View advanced (R42).
	in = validGateInput()
	in.LiveViewDigest = "view-2"
	out = ev.Evaluate(in)
	if out.Status != oath.StatusStale || out.ReasonCode != oath.ReasonAssignmentAdvanced {
		t.Fatalf("expected stale assignment_advanced, got %+v", out)
	}

	// Pre-flight policy violation takes precedence and sanitizes hidden details (R26, R52).
	evViol := NewEvaluator(&stubPolicyEngine{
		diffRes: &oath.DiffClassificationResult{
			Class: oath.ChangeClassPolicyViolation,
			ProhibitedFindings: []oath.DiagnosticFinding{
				{ReasonCode: "SECRET_INTERNAL_CODE", Path: "/secret/hidden/path", CaseID: "hidden-1"},
			},
		},
	}, &stubReceiptService{}, review.NewResolver(nil))
	out = evViol.Evaluate(validGateInput())
	if out.Status != oath.StatusPolicyViolation || out.ExitCode != oath.ExitPolicyViolation || out.Receipt != nil || out.Evaluation == nil {
		t.Fatalf("expected policy_violation exit 5, got %+v", out)
	}
	if out.ReasonCode != oath.ReasonPolicyViolation {
		t.Fatalf("expected non-allowlisted reason sanitized to policy_violation, got %q", out.ReasonCode)
	}
	if out.Findings[0].Path != "" || out.Findings[0].CaseID != "" {
		t.Fatalf("expected hidden details stripped from finding, got %+v", out.Findings[0])
	}
}

func TestEvaluateUnsupportedFeaturesAndHandoff(t *testing.T) {
	ev := NewEvaluator(&stubPolicyEngine{}, &stubReceiptService{}, review.NewResolver(nil))

	// Cross-job import blocked in Core (R31).
	in := validGateInput()
	in.CrossJobImportUsed = true
	out := ev.Evaluate(in)
	if out.Status != oath.StatusPolicyViolation || out.ReasonCode != oath.ReasonCrossJobImportUnsupported {
		t.Fatalf("expected cross_job_import_unsupported, got %+v", out)
	}

	// Selective reuse blocked without provenance (R35).
	in = validGateInput()
	in.SelectiveReuseUsed = true
	out = ev.Evaluate(in)
	if out.Status != oath.StatusInconclusive || out.ReasonCode != oath.ReasonIncompleteExecution {
		t.Fatalf("expected selective reuse rejection, got %+v", out)
	}

	// Tracked vs detached clash (R40).
	in = validGateInput()
	in.DetachedSpecDigest = "sha256:spec-other"
	out = ev.Evaluate(in)
	if out.Status != oath.StatusPolicyViolation || out.ReasonCode != oath.ReasonSpecTrackedDetachedClash {
		t.Fatalf("expected tracked/detached clash, got %+v", out)
	}
}

func TestEvaluateControlChangeAndWaivers(t *testing.T) {
	polEng := &stubPolicyEngine{
		diffRes: &oath.DiffClassificationResult{
			Class:               oath.ChangeClassReviewRequired,
			DiffDigest:          "sha256:diff1",
			ControlPathsTouched: []string{"go.mod"},
			ReviewReasons:       []oath.OpenDecision{{ID: "go-mod", Kind: "exception", ReasonCode: oath.ReasonControlChangeUnapproved}},
		},
	}
	ev := NewEvaluator(polEng, &stubReceiptService{}, review.NewResolver(nil))

	// Without waiver -> StatusReviewRequired preserving existing outcome digests (R43).
	in := validGateInput()
	out := ev.Evaluate(in)
	if out.Status != oath.StatusReviewRequired || out.ExitCode != oath.ExitReviewRequired || out.Receipt != nil || out.Evaluation == nil {
		t.Fatalf("expected review_required GateEvaluation, got %+v", out)
	}
	if len(out.Evaluation.ExistingOutcomeDigests) != 1 || out.Evaluation.ExistingOutcomeDigests[0] != "sha256:manifestC" {
		t.Fatalf("expected existing outcome digests preserved, got %+v", out.Evaluation.ExistingOutcomeDigests)
	}

	// Meaning-only waiver (DistinctFromMeaning=false) rejected (R47).
	in = validGateInput()
	exp := in.Now.Add(time.Hour)
	in.Waivers = []*oath.Waiver{{
		SchemaVersion:       oath.SchemaVersionWaiver,
		WaiverID:            "w-1",
		ProjectID:           "proj-oath",
		TargetRef:           "refs/heads/main",
		BaseCommit:          "commitB",
		CandidateCommit:     "commitC",
		TreeDigest:          "treeC",
		DiffDigest:          "sha256:diff1",
		OldPolicyDigest:     "sha256:pol1",
		NewPolicyDigest:     "sha256:pol1",
		OldSpecDigest:       "sha256:spec1",
		NewSpecDigest:       "sha256:spec1",
		AffectedControls:    []string{"go.mod"},
		PermittedChange:     "bump_go_version",
		Reason:              "approved upgrade",
		SignerID:            "maint@oath",
		SignerRole:          "maintainer",
		QuorumSigners:       []string{"maint@oath"},
		ExpiresAt:           &exp,
		DistinctFromMeaning: false,
	}}
	in.VerifiedWaiverSigners = map[string][]oath.SignerIdentity{
		"w-1": {{Principal: "maint@oath", Role: "maintainer"}},
	}
	out = ev.Evaluate(in)
	if out.Status != oath.StatusReviewRequired || out.ReasonCode != oath.ReasonWaiverInvalid {
		t.Fatalf("expected meaning-only waiver rejected, got %+v", out)
	}

	// Consumed waiver rejected (R47).
	in.Waivers[0].DistinctFromMeaning = true
	in.ConsumedWaiverIDs = map[string]bool{"w-1": true}
	out = ev.Evaluate(in)
	if out.Status != oath.StatusReviewRequired || out.ReasonCode != oath.ReasonWaiverAlreadyConsumed {
		t.Fatalf("expected consumed waiver rejected, got %+v", out)
	}

	// Valid distinct non-consumed waiver allows admission!
	in.ConsumedWaiverIDs = nil
	out = ev.Evaluate(in)
	if out.Status != oath.StatusEligible || out.Receipt == nil || len(out.Receipt.WaiverRefs) != 1 {
		t.Fatalf("expected eligible with valid waiver, got %+v", out)
	}
}

func TestEvaluateVerifierOutcomeChecks(t *testing.T) {
	ev := NewEvaluator(&stubPolicyEngine{}, &stubReceiptService{}, review.NewResolver(nil))

	// Design outcome CANNOT substitute for implementation profile (R36).
	in := validGateInput()
	in.VerifierOutcomes[0].SubjectKind = oath.SubjectKindDesign
	in.VerifierOutcomes[0].Implementation = nil
	in.VerifierOutcomes[0].Design = &oath.DesignOutcomePayload{StatementID: "stmt-1"}
	out := ev.Evaluate(in)
	if out.Status != oath.StatusPolicyViolation || out.ReasonCode != oath.ReasonSubjectKindMismatch {
		t.Fatalf("expected subject_kind_mismatch for design substituting impl, got %+v", out)
	}

	// Missing execution_error field (not explicit null) rejected (R36, R46).
	in = validGateInput()
	in.VerifierOutcomes[0].ExecutionError = oath.NullableError{Present: false}
	out = ev.Evaluate(in)
	if out.Status != oath.StatusPolicyViolation || out.ReasonCode != oath.ReasonMissingExecutionErrorField {
		t.Fatalf("expected missing_execution_error_field, got %+v", out)
	}

	// Salt mismatch rejected (R45).
	in = validGateInput()
	in.VerifierOutcomes[0].Salt = "old-salt"
	out = ev.Evaluate(in)
	if out.Status != oath.StatusFailed || out.ReasonCode != oath.ReasonSaltMismatch {
		t.Fatalf("expected salt_mismatch, got %+v", out)
	}

	// ProducingCommit mismatch rejected (R45).
	in = validGateInput()
	in.VerifierOutcomes[0].Implementation.ProducingCommit = "other-commit"
	out = ev.Evaluate(in)
	if out.Status != oath.StatusFailed || out.ReasonCode != oath.ReasonObservableInputsMismatch {
		t.Fatalf("expected observable_inputs_mismatch on producing_commit, got %+v", out)
	}

	// Agent signer rejected (R46).
	in = validGateInput()
	in.VerifiedSigners["run-1"] = oath.SignerIdentity{Principal: "agent@oath", Role: "agent"}
	out = ev.Evaluate(in)
	if out.Status != oath.StatusPolicyViolation || out.ReasonCode != oath.ReasonInvalidSignatureOrSchema {
		t.Fatalf("expected policy_violation for agent signer, got %+v", out)
	}

	// Unverified Tier 2 blocks in ModeEnforced (R46), stays advisory in ModeLocal check.
	in = validGateInput()
	in.VerifierOutcomes[0].ActualIsolationTier = oath.Tier1
	in.VerifierOutcomes[0].ActualIsolationProps = oath.IsolationProperties{}
	out = ev.Evaluate(in)
	if out.Status != oath.StatusInconclusive || out.ReasonCode != oath.ReasonUnverifiedIsolation {
		t.Fatalf("expected unverified_isolation in ModeEnforced, got %+v", out)
	}
	in.Mode = oath.ModeLocal
	in.Scope = "check"
	out = ev.Evaluate(in)
	if out.Status != oath.StatusEligible || out.CLISummary.Mode != oath.ModeLocal || len(out.Findings) == 0 || out.Receipt != nil {
		t.Fatalf("expected advisory finding and nil Receipt in ModeLocal check (P0-16), got %+v", out)
	}

	// Authoritative contradiction across outcomes blocks symmetrically in BOTH arrival orders (R44).
	in = validGateInput()
	dup := *in.VerifierOutcomes[0]
	dup.RunID = "run-2"
	dup.DomainVerdict = oath.VerdictFail
	in.VerifierOutcomes = append(in.VerifierOutcomes, &dup)
	in.VerifiedSigners["run-2"] = oath.SignerIdentity{Principal: "ci2@oath", Role: "verifier"}
	out = ev.Evaluate(in)
	if out.Status != oath.StatusInconclusive || out.ReasonCode != oath.ReasonAuthoritativeConflict {
		t.Fatalf("expected authoritative_conflict (pass->fail), got %+v", out)
	}
	// Reverse order: fail->pass.
	in.VerifierOutcomes[0], in.VerifierOutcomes[1] = in.VerifierOutcomes[1], in.VerifierOutcomes[0]
	out = ev.Evaluate(in)
	if out.Status != oath.StatusInconclusive || out.ReasonCode != oath.ReasonAuthoritativeConflict {
		t.Fatalf("expected authoritative_conflict (fail->pass), got %+v", out)
	}

	// Tier 3 policy requires HeldOutController property (R07, R46).
	in = validGateInput()
	in.Policy.HardFloors.MinIsolationTier = oath.Tier3
	in.VerifierOutcomes[0].ActualIsolationTier = oath.Tier3
	in.VerifierOutcomes[0].ActualIsolationProps = tier2Props() // missing HeldOutController
	out = ev.Evaluate(in)
	if out.Status != oath.StatusInconclusive || out.ReasonCode != oath.ReasonUnverifiedIsolation {
		t.Fatalf("expected unverified_isolation for Tier3 without HeldOutController, got %+v", out)
	}
	in.VerifierOutcomes[0].ActualIsolationProps.HeldOutController = true
	out = ev.Evaluate(in)
	if out.Status != oath.StatusEligible {
		t.Fatalf("expected eligible with verified Tier3 properties, got %+v", out)
	}

	// Oracle control failure blocks (R02, R03).
	in = validGateInput()
	in.OracleControls = []oath.OracleControl{
		{OracleID: "orc-1", GoodWitnessPassed: true, BadVariantPassed: true},
	}
	out = ev.Evaluate(in)
	if out.Status != oath.StatusFailed || out.ReasonCode != oath.ReasonOracleNotQualified {
		t.Fatalf("expected oracle_not_qualified, got %+v", out)
	}

	// Inventory failure blocks and emits GateEvaluation without Receipt (R07, R08, R21).
	evInvFail := NewEvaluator(&stubPolicyEngine{
		invRes: &oath.InventoryReconcileResult{
			MissingCases: []string{"pkg/TestMissing"},
			Passed:       false,
		},
	}, &stubReceiptService{}, review.NewResolver(nil))
	out = evInvFail.Evaluate(validGateInput())
	if out.Status != oath.StatusFailed || out.ReasonCode != oath.ReasonRequiredCaseMissing || out.Receipt != nil || out.Evaluation == nil {
		t.Fatalf("expected required_case_missing GateEvaluation, got %+v", out)
	}
}

func TestEvaluateUsesErrorWrappingSafely(t *testing.T) {
	ev := NewEvaluator(&stubPolicyEngine{diffErr: errors.New("boom")}, &stubReceiptService{}, nil)
	out := ev.Evaluate(validGateInput())
	if out.Status != oath.StatusInconclusive || out.ReasonCode != oath.ReasonInfraFault {
		t.Fatalf("expected infra_fault on ClassifyDiff error, got %+v", out)
	}
}

func TestEvaluateSecurityHardeningRegressions(t *testing.T) {
	realPol := policy.NewEngine()
	ev := NewEvaluator(realPol, &stubReceiptService{}, review.NewResolver(nil))

	// P0-03: Assurance downgrade against HardFloors blocked by real CheckAssuranceDowngrade.
	in := validGateInput()
	in.Policy.HardFloors.OracleIndependence = "protected_blackbox"
	in.Policy.HardFloors.EvidenceKind = "go_test_json"
	in.Policy.HardFloors.MinBound = 10
	in.Policy.HardFloors.ReplayRequired = true
	in.Policy.HardFloors.AllowedAxioms = []string{"propext"}
	in.Policy.HardFloors.AllowedAssumptions = []string{"safe_a"}
	in.Policy.HardFloors.QualifiedCheckers = []string{"pinned-go"}
	in.OracleControls = []oath.OracleControl{{
		OracleID:             "orc-1",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "wrong_answer",
		ExpectedFailReason:   "wrong_answer",
		PremisesSatisfiable:  true,
	}}
	in.VerifierOutcomes[0].OracleIndependence = "candidate_self"
	in.VerifierOutcomes[0].Bounds = 0
	in.VerifierOutcomes[0].ReplayStatus = "unreplayed"
	in.VerifierOutcomes[0].ObservedAxioms = []string{"sorryAx"}
	in.VerifierOutcomes[0].ObservedAssumptions = []string{"magic"}
	in.VerifierOutcomes[0].CheckerID = "rogue-checker"
	out := ev.Evaluate(in)
	if out.Status == oath.StatusEligible || out.Receipt != nil {
		t.Fatalf("P0-03: downgraded assurance dimensions must be blocked, got %+v", out)
	}

	// P0-04: Empty Policy.Digest, wrong SpecIdentity, wrong Platform, empty ExpectedScope, unsatisfied CaseClaimLink.
	for name, mutate := range map[string]func(*oath.GateInput){
		"empty_policy_digest": func(g *oath.GateInput) { g.Policy.Digest = "" },
		"wrong_manifest":      func(g *oath.GateInput) { g.VerifierOutcomes[0].ManifestDigest = "sha256:wrong" },
		"empty_src_manifest":  func(g *oath.GateInput) { g.VerifierOutcomes[0].Implementation.SourceManifest.Digest = "" },
		"wrong_obs_digest":    func(g *oath.GateInput) { g.ExpectedObservableDigest = "sha256:expected-obs" },
		"wrong_spec_identity": func(g *oath.GateInput) { g.VerifierOutcomes[0].SpecIdentity = "sha256:old-spec" },
		"wrong_platform":      func(g *oath.GateInput) { g.VerifierOutcomes[0].Platform = "windows/arm64" },
		"empty_expected_scope": func(g *oath.GateInput) {
			g.VerifierOutcomes[0].Implementation.ExpectedScope = nil
		},
		"unsatisfied_claim": func(g *oath.GateInput) {
			g.VerifierOutcomes[0].Implementation.CaseClaimLinks = []oath.CaseClaimLink{
				{CaseID: "pkg/TestFoo", ClaimID: "C1", EventID: "ev-1", Satisfied: false},
			}
		},
	} {
		g := validGateInput()
		mutate(&g)
		res := ev.Evaluate(g)
		if res.Status == oath.StatusEligible || res.Receipt != nil {
			t.Fatalf("P0-04 (%s): expected rejection, got %+v", name, res)
		}
	}

	// P0-05: coversControls forbids empty allowed and wildcard "*"; case-insensitive match works.
	if coversControls(nil, []string{"go.mod"}) {
		t.Fatal("P0-05: empty allowed must NOT cover touched controls")
	}
	if coversControls([]string{"*"}, []string{"go.mod"}) {
		t.Fatal("P0-05: wildcard * must NOT cover touched controls")
	}
	if !coversControls([]string{"GO.MOD"}, []string{"go.mod"}) {
		t.Fatal("P0-05: case-insensitive control match failed")
	}

	// P0-06: zero outcomes fails with zero_test_suite.
	gZero := validGateInput()
	gZero.VerifierOutcomes = nil
	resZero := ev.Evaluate(gZero)
	if resZero.Status == oath.StatusEligible || resZero.Receipt != nil {
		t.Fatalf("P0-06: zero outcomes must not pass, got %+v", resZero)
	}

	// P0-12: ProposedPolicy weakening HardFloors rejected even with waiver.
	gFloor := validGateInput()
	weak := *gFloor.Policy
	weak.HardFloors.MinIsolationTier = oath.Tier0
	weak.HardFloors.RequireVerifiedTier2 = false
	gFloor.ProposedPolicy = &weak
	gFloor.ProposedPolicyDigest = "sha256:weak"
	resFloor := ev.Evaluate(gFloor)
	if resFloor.Status != oath.StatusPolicyViolation || resFloor.ReasonCode != oath.ReasonHardFloorViolation {
		t.Fatalf("P0-12: expected hard_floor_violation, got %+v", resFloor)
	}

	// P0-15 & P1-10: Mode B2 requires OracleControl for non-self oracle; crash returns StatusInconclusive.
	gOrc := validGateInput()
	gOrc.Policy.HardFloors.OracleIndependence = "protected_blackbox"
	gOrc.VerifierOutcomes[0].OracleIndependence = "protected_blackbox"
	resOrc := ev.Evaluate(gOrc)
	if resOrc.Status != oath.StatusInconclusive || resOrc.ReasonCode != oath.ReasonOracleNotQualified {
		t.Fatalf("P0-15: expected inconclusive/oracle_not_qualified in B2 without oracles, got %+v", resOrc)
	}
	st, obs, _ := validateOracles([]oath.OracleControl{{OracleID: "orc-crash", GoodWitnessError: "boom", PremisesSatisfiable: true}})
	if len(obs) == 0 || st != oath.StatusInconclusive {
		t.Fatalf("P1-10: expected inconclusive on oracle crash, got status=%s obs=%+v", st, obs)
	}
	st, obs, _ = validateOracles([]oath.OracleControl{{OracleID: "orc-empty", GoodWitnessPassed: true, BadVariantPassed: false, ExpectedFailReason: "", PremisesSatisfiable: true}})
	if len(obs) == 0 || st != oath.StatusFailed {
		t.Fatalf("P1-10: expected failed on empty ExpectedFailReason, got status=%s obs=%+v", st, obs)
	}

	// P1-01: Routine approved spec change needs NO detached control waiver.
	if needsControlWaiver(&oath.DiffClassificationResult{
		Class:            oath.ChangeClassReviewRequired,
		SpecPathsTouched: []string{".oath/spec-chain/s.md"},
		ReviewReasons:    []oath.OpenDecision{{ReasonCode: oath.ReasonSpecUnapprovedEdit}},
	}, true) {
		t.Fatal("P1-01: approved spec-only change must NOT require a detached control waiver")
	}

	// P1-17: ReconcileInventory GateError preserved (not flattened to infra_fault).
	evInvErr := NewEvaluator(&stubPolicyEngine{
		invErr: oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, "bad rename", false, nil),
	}, &stubReceiptService{}, review.NewResolver(nil))
	resInvErr := evInvErr.Evaluate(validGateInput())
	if resInvErr.Status != oath.StatusPolicyViolation || resInvErr.ReasonCode != oath.ReasonAssuranceDowngrade {
		t.Fatalf("P1-17: expected GateError preserved, got %+v", resInvErr)
	}

	// P1-24: AuthoritativeConflict not overwritten by subsequent StatusFailed; ConfiguredRequiredSigners used.
	gConf := validGateInput()
	gConf.ConfiguredRequiredSigners = []string{"configured@oath"}
	failOut := *gConf.VerifierOutcomes[0]
	failOut.RunID = "run-2"
	failOut.Group = "grp-2"
	failOut.DomainVerdict = oath.VerdictFail
	gConf.VerifiedSigners["run-2"] = oath.SignerIdentity{Principal: "ci2@oath", Role: "verifier"}
	conflictOut := *gConf.VerifierOutcomes[0]
	conflictOut.RunID = "run-3"
	conflictOut.Group = "grp-1"
	conflictOut.DomainVerdict = oath.VerdictFail
	gConf.VerifiedSigners["run-3"] = oath.SignerIdentity{Principal: "ci3@oath", Role: "verifier"}
	gConf.VerifierOutcomes = append(gConf.VerifierOutcomes, &conflictOut, &failOut)
	resConf := ev.Evaluate(gConf)
	if resConf.Status != oath.StatusInconclusive || resConf.ReasonCode != oath.ReasonAuthoritativeConflict {
		t.Fatalf("P1-24: expected authoritative_conflict preserved over failed, got %+v", resConf)
	}
	if !isContradictoryCaseStatus(oath.CasePass, oath.CaseSkip) || !isContradictoryCaseStatus(oath.CasePass, oath.CaseXFail) {
		t.Fatal("P1-24: expected pass vs skip/xfail treated as contradictory")
	}
	gReq := validGateInput()
	gReq.AcceptedInventory = oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "go",
		Platform:      "linux/amd64",
		Cases: []oath.InventoryCase{
			{
				ID:      "pkg/TestFoo",
				Suite:   "pkg",
				Leaf:    "TestFoo",
				Purpose: "unit",
				Profile: "go",
				Commitment: oath.AssuranceDimensions{
					MinIsolationTier:     oath.Tier2,
					RequireVerifiedTier2: true,
				},
			},
		},
	}
	gReq.ConfiguredRequiredSigners = []string{"maint@oath", "ver@oath"}
	resReq := ev.Evaluate(gReq)
	if resReq.Status != oath.StatusEligible || len(resReq.Receipt.RequiredSigners) != 2 || resReq.Receipt.RequiredSigners[0] != "maint@oath" {
		t.Fatalf("P1-24: expected ConfiguredRequiredSigners on receipt, got status=%s reason=%s receipt=%+v findings=%+v", resReq.Status, resReq.ReasonCode, resReq.Receipt, resReq.Findings)
	}
}
