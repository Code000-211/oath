package gate

import (
	"errors"
	"testing"
	"time"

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
				SchemaVersion:          oath.SchemaVersionVerifierOutcome,
				ProjectID:              "proj-oath",
				SubjectKind:            oath.SubjectKindImplementation,
				ManifestDigest:         "sha256:out-1",
				Group:                  "grp-1",
				RunID:                  "run-1",
				VerifierID:             "ci-verifier",
				Profile:                "go",
				PolicyDigest:           "sha256:pol1",
				TrustEpoch:             1,
				Salt:                   "salt-v1",
				ObservableInputsDigest: "sha256:obs-1",
				ActualIsolationTier:    oath.Tier2,
				ActualIsolationProps:   tier2Props(),
				IndependentObserver:    true,
				Complete:               true,
				DomainVerdict:          oath.VerdictPass,
				ExecutionError:         oath.NullExecutionError(),
				Implementation: &oath.ImplOutcomePayload{
					ProducingCommit: "commitC",
					CandidateTree:   "treeC",
					SourceManifest:  oath.SourceManifest{Digest: "sha256:manifestC", TreeOID: "treeC"},
					ObservedCases: []oath.ObservedCase{
						{ID: "pkg/TestFoo", Status: oath.CasePass, TerminalCount: 1, Independent: true},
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
	if len(out.Evaluation.ExistingOutcomeDigests) != 1 || out.Evaluation.ExistingOutcomeDigests[0] != "sha256:out-1" {
		t.Fatalf("expected existing outcome digests preserved, got %+v", out.Evaluation.ExistingOutcomeDigests)
	}

	// Meaning-only waiver (DistinctFromMeaning=false) rejected (R47).
	in = validGateInput()
	exp := in.Now.Add(time.Hour)
	in.Waivers = []*oath.Waiver{{
		WaiverID:            "w-1",
		BaseCommit:          "commitB",
		CandidateCommit:     "commitC",
		AffectedControls:    []string{"go.mod"},
		SignerRole:          "maintainer",
		ExpiresAt:           &exp,
		DistinctFromMeaning: false,
	}}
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
	if out.Status != oath.StatusEligible || out.CLISummary.Mode != oath.ModeLocal || len(out.Findings) == 0 {
		t.Fatalf("expected advisory finding in ModeLocal check, got %+v", out)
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
