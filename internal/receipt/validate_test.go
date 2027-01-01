package receipt

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

func baseImplOutcomeMap() map[string]any {
	return map[string]any{
		"schema_version":             oath.SchemaVersionVerifierOutcome,
		"project_id":                 "proj/oath",
		"subject_kind":               string(oath.SubjectKindImplementation),
		"manifest_digest":            strings.Repeat("1", 64),
		"purpose":                    "ci-unit",
		"group":                      "default",
		"obligation_revision":        "rev-1",
		"dependency_manifest_digest": strings.Repeat("2", 64),
		"policy_digest":              strings.Repeat("3", 64),
		"spec_identity":              strings.Repeat("4", 64),
		"trust_epoch":                "1",
		"salt":                       "salt-v1",
		"observable_inputs_digest":   strings.Repeat("5", 64),
		"run_id":                     "run-1",
		"shard_id":                   "shard-0",
		"verifier_id":                "gotest",
		"verifier_binary_digest":     strings.Repeat("6", 64),
		"checker_id":                 "go-1.27",
		"checker_digest":             strings.Repeat("7", 64),
		"invocation_digest":          strings.Repeat("8", 64),
		"environment_digest":         strings.Repeat("9", 64),
		"platform":                   "linux/amd64",
		"profile":                    "go-default",
		"actual_isolation_tier":      2,
		"actual_isolation_props":     map[string]any{"ephemeral_sandbox": true},
		"trust_domain":               "ci-protected",
		"evidence_kind":              "go_test_json",
		"oracle_independence":        "protected_blackbox",
		"independent_observer":       true,
		"complete":                   true,
		"bounds":                     "0",
		"replay_status":              "not_applicable",
		"domain_verdict":             "pass",
		"execution_error":            nil,
		"implementation": map[string]any{
			"producing_commit":        strings.Repeat("a", 40),
			"candidate_tree":          strings.Repeat("b", 40),
			"source_manifest":         map[string]any{"schema_version": oath.SchemaVersionSourceManifest, "tree_oid": strings.Repeat("b", 40), "entries": []any{}, "digest": strings.Repeat("1", 64)},
			"tested_object_digest":    strings.Repeat("c", 64),
			"effective_config_digest": strings.Repeat("d", 64),
			"expected_scope":          []string{"TestA"},
			"observed_cases":          []any{},
		},
	}
}

func baseDesignOutcomeMap() map[string]any {
	m := baseImplOutcomeMap()
	delete(m, "implementation")
	m["subject_kind"] = string(oath.SubjectKindDesign)
	m["design"] = map[string]any{
		"statement_id":         "stmt-1",
		"target_digest":        strings.Repeat("e", 64),
		"domain_digest":        strings.Repeat("f", 64),
		"transitive_deps":      []string{"dep-1"},
		"qualification_digest": strings.Repeat("0", 64),
	}
	return m
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestValidateVerifierOutcome(t *testing.T) {
	obs := strings.Repeat("5", 64)
	svc := NewService()

	// Valid implementation outcome with explicit null execution_error.
	implOut, err := svc.ValidateVerifierOutcome(mustMarshal(t, baseImplOutcomeMap()), "salt-v1", obs)
	if err != nil {
		t.Fatalf("valid impl outcome: %v", err)
	}
	if !implOut.ExecutionError.IsExplicitNull() {
		t.Fatal("expected explicit null execution_error")
	}

	// Valid design outcome.
	if _, err := svc.ValidateVerifierOutcome(mustMarshal(t, baseDesignOutcomeMap()), "salt-v1", obs); err != nil {
		t.Fatalf("valid design outcome: %v", err)
	}

	// Validly formatted failing outcome is accepted as Record 1 schema.
	failMap := baseImplOutcomeMap()
	failMap["domain_verdict"] = "fail"
	failMap["execution_error"] = "assertion_failed"
	if _, err := svc.ValidateVerifierOutcome(mustMarshal(t, failMap), "salt-v1", obs); err != nil {
		t.Fatalf("validly formatted fail outcome should pass schema validation: %v", err)
	}

	// Missing execution_error MUST be rejected (absent != null, R36/R46).
	missingErr := baseImplOutcomeMap()
	delete(missingErr, "execution_error")
	_, err = svc.ValidateVerifierOutcome(mustMarshal(t, missingErr), "salt-v1", obs)
	assertReasonCode(t, err, oath.ReasonMissingExecutionErrorField)

	// Salt mismatch MUST be rejected (R45).
	_, err = svc.ValidateVerifierOutcome(mustMarshal(t, baseImplOutcomeMap()), "salt-v2", obs)
	assertReasonCode(t, err, oath.ReasonSaltMismatch)

	// Observable inputs digest mismatch MUST be rejected (R45).
	_, err = svc.ValidateVerifierOutcome(mustMarshal(t, baseImplOutcomeMap()), "salt-v1", strings.Repeat("9", 64))
	assertReasonCode(t, err, oath.ReasonObservableInputsMismatch)

	// Design outcome containing implementation payload MUST be rejected.
	mixedDesign := baseDesignOutcomeMap()
	mixedDesign["implementation"] = baseImplOutcomeMap()["implementation"]
	_, err = svc.ValidateVerifierOutcome(mustMarshal(t, mixedDesign), "salt-v1", obs)
	assertReasonCode(t, err, oath.ReasonSubjectKindMismatch)

	// Implementation outcome missing producing_commit MUST be rejected.
	noCommit := baseImplOutcomeMap()
	noCommit["implementation"].(map[string]any)["producing_commit"] = ""
	_, err = svc.ValidateVerifierOutcome(mustMarshal(t, noCommit), "salt-v1", obs)
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Unknown field rejected.
	unk := baseImplOutcomeMap()
	unk["bogus"] = 123
	_, err = svc.ValidateVerifierOutcome(mustMarshal(t, unk), "salt-v1", obs)
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Duplicate JSON key rejected.
	rawDup := []byte(`{"salt":"salt-v1","salt":"salt-v1"}`)
	_, err = svc.ValidateVerifierOutcome(rawDup, "salt-v1", obs)
	assertReasonCode(t, err, oath.ReasonDuplicateJSONKey)
}

func TestValidateAdmissionReceiptAndGateEvaluation(t *testing.T) {
	specDigest := strings.Repeat("a", 64)
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "go-default",
		Platform:      "linux/amd64",
		Cases:         []oath.InventoryCase{{ID: "TestA", Suite: "pkg", Leaf: "TestA", Purpose: "ci", Profile: "go-default"}},
	}
	rec := oath.AdmissionReceipt{
		SchemaVersion:        oath.SchemaVersionAdmission,
		ProjectID:            "proj/oath",
		TargetRef:            "refs/heads/main",
		BaseCommit:           strings.Repeat("1", 40),
		CandidateCommit:      strings.Repeat("2", 40),
		CandidateTree:        strings.Repeat("3", 40),
		SourceManifestDigest: strings.Repeat("4", 64),
		View:                 oath.AuthoritativeView{Mode: "git_only", BaseCommit: strings.Repeat("1", 40), ViewDigest: strings.Repeat("5", 64)},
		ActivePolicyDigest:   strings.Repeat("6", 64),
		ProposedPolicyDigest: strings.Repeat("6", 64),
		ExpectedSpecDigest:   specDigest,
		ActualSpecDigest:     specDigest,
		TrustEpoch:           1,
		RequiredProfiles:     []string{"go-default"},
		RequiredVerifiers:    []string{"gotest"},
		ExpectedInventory:    inv,
		ObservedCases:        []oath.ObservedCase{{ID: "TestA", Status: oath.CasePass, TerminalCount: 1}},
		NextInventory:        inv,
		SealedGroupIDs:       []string{"default"},
		SealedRunIDs:         []string{"run-1"},
		ImplEvidenceDigests:  []string{strings.Repeat("7", 64)},
		Status:               oath.StatusEligible,
		IssuedAt:             time.Now().UTC(),
	}

	svc := NewService()
	if _, err := svc.ValidateAdmissionReceipt(mustMarshal(t, rec)); err != nil {
		t.Fatalf("valid admission receipt: %v", err)
	}

	// Eligible receipt with mismatched expected vs actual spec digest MUST fail.
	badSpec := rec
	badSpec.ActualSpecDigest = strings.Repeat("b", 64)
	_, err := svc.ValidateAdmissionReceipt(mustMarshal(t, badSpec))
	assertReasonCode(t, err, oath.ReasonSpecMismatch)

	// Eligible receipt missing sealed runs MUST fail.
	noRuns := rec
	noRuns.SealedRunIDs = nil
	_, err = svc.ValidateAdmissionReceipt(mustMarshal(t, noRuns))
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Eligible receipt missing next_inventory MUST fail.
	noNext := rec
	noNext.NextInventory = oath.Inventory{}
	_, err = svc.ValidateAdmissionReceipt(mustMarshal(t, noNext))
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// GateEvaluation tests.
	ev := oath.GateEvaluation{
		SchemaVersion:      oath.SchemaVersionGateEvaluation,
		EvalID:             "eval-1",
		ProjectID:          "proj/oath",
		TargetRef:          "refs/heads/main",
		BaseCommit:         strings.Repeat("1", 40),
		CandidateCommit:    strings.Repeat("2", 40),
		CandidateTree:      strings.Repeat("3", 40),
		View:               rec.View,
		Status:             oath.StatusReviewRequired,
		ReasonCode:         oath.ReasonControlChangeUnapproved,
		ActivePolicyDigest: rec.ActivePolicyDigest,
		ExpectedSpecDigest: specDigest,
		ActualSpecDigest:   specDigest,
		EvaluatedAt:        time.Now().UTC(),
	}
	if _, err := ValidateGateEvaluation(mustMarshal(t, ev)); err != nil {
		t.Fatalf("valid gate evaluation: %v", err)
	}
	badEv := ev
	badEv.Status = oath.StatusEligible
	_, err = ValidateGateEvaluation(mustMarshal(t, badEv))
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)
}

func TestValidateWaiver(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(24 * time.Hour)

	pol := &oath.Policy{
		ProjectID:            "proj/oath",
		TargetRef:            "refs/heads/main",
		RequirePersonalSig:   true,
		RequiredReviewQuorum: 2,
	}
	base := strings.Repeat("1", 40)
	cand := strings.Repeat("2", 40)
	tree := strings.Repeat("3", 40)
	diff := strings.Repeat("4", 64)

	valid := &oath.Waiver{
		SchemaVersion:       oath.SchemaVersionWaiver,
		WaiverID:            "w-001",
		ProjectID:           pol.ProjectID,
		TargetRef:           pol.TargetRef,
		BaseCommit:          base,
		CandidateCommit:     cand,
		TreeDigest:          tree,
		DiffDigest:          diff,
		OldPolicyDigest:     strings.Repeat("a", 64),
		NewPolicyDigest:     strings.Repeat("b", 64),
		OldSpecDigest:       strings.Repeat("c", 64),
		NewSpecDigest:       strings.Repeat("d", 64),
		AffectedControls:    []string{"go.mod"},
		PermittedChange:     "bump golang.org/x/example patch version",
		Reason:              "CVE fix",
		SignerID:            "alice@example.com",
		SignerRole:          "maintainer",
		PersonalProofRef:    "github-review:12345",
		QuorumSigners:       []string{"alice@example.com", "bob@example.com"},
		ExpiresAt:           &exp,
		OneUse:              true,
		DistinctFromMeaning: true,
	}

	svc := NewService()
	if err := svc.ValidateWaiver(valid, pol, base, cand, tree, diff, now); err != nil {
		t.Fatalf("valid waiver rejected: %v", err)
	}

	// Agent-signed rejected.
	agentW := *valid
	agentW.SignerRole = "agent"
	assertReasonCode(t, svc.ValidateWaiver(&agentW, pol, base, cand, tree, diff, now), oath.ReasonWaiverInvalid)

	// Generic permitted_change rejected.
	genW := *valid
	genW.PermittedChange = "*"
	assertReasonCode(t, svc.ValidateWaiver(&genW, pol, base, cand, tree, diff, now), oath.ReasonWaiverInvalid)

	// Expired rejected.
	past := now.Add(-1 * time.Minute)
	expW := *valid
	expW.ExpiresAt = &past
	assertReasonCode(t, svc.ValidateWaiver(&expW, pol, base, cand, tree, diff, now), oath.ReasonWaiverExpired)

	// Wrong target rejected.
	assertReasonCode(t, svc.ValidateWaiver(valid, pol, strings.Repeat("9", 40), cand, tree, diff, now), oath.ReasonWaiverInvalid)
	assertReasonCode(t, svc.ValidateWaiver(valid, pol, base, strings.Repeat("9", 40), tree, diff, now), oath.ReasonWaiverInvalid)
	assertReasonCode(t, svc.ValidateWaiver(valid, pol, base, cand, strings.Repeat("9", 40), diff, now), oath.ReasonWaiverInvalid)
	assertReasonCode(t, svc.ValidateWaiver(valid, pol, base, cand, tree, strings.Repeat("9", 64), now), oath.ReasonWaiverInvalid)

	// Meaning approval cannot act as a waiver.
	meanW := *valid
	meanW.DistinctFromMeaning = false
	assertReasonCode(t, svc.ValidateWaiver(&meanW, pol, base, cand, tree, diff, now), oath.ReasonWaiverInvalid)

	// Missing PersonalProofRef when pol.RequirePersonalSig == true.
	noProof := *valid
	noProof.PersonalProofRef = ""
	assertReasonCode(t, svc.ValidateWaiver(&noProof, pol, base, cand, tree, diff, now), oath.ReasonWaiverInvalid)

	// Insufficient quorum (including duplicate signer).
	dupQuorum := *valid
	dupQuorum.QuorumSigners = []string{"alice@example.com", "alice@example.com"}
	assertReasonCode(t, svc.ValidateWaiver(&dupQuorum, pol, base, cand, tree, diff, now), oath.ReasonWaiverInvalid)

	// Hard floor waiver attempts MUST be rejected.
	for _, floor := range []string{"min_isolation", "protected_oracle", "signing", "mandatory_replay", "axiom_floor"} {
		fw := *valid
		fw.AffectedControls = []string{floor}
		assertReasonCode(t, svc.ValidateWaiver(&fw, pol, base, cand, tree, diff, now), oath.ReasonHardFloorViolation)
	}
}

func TestValidateVerifierOutcome_P2_1_UnknownSolverCannotPass(t *testing.T) {
	out := oath.VerifierOutcome{
		SchemaVersion:            oath.SchemaVersionVerifierOutcome,
		ProjectID:                "proj/oath",
		SubjectKind:              oath.SubjectKindDesign,
		ManifestDigest:           strings.Repeat("a", 64),
		Purpose:                  "premise_sat",
		Group:                    "formal",
		ObligationRevision:       "rev-1",
		DependencyManifestDigest: strings.Repeat("b", 64),
		PolicyDigest:             strings.Repeat("c", 64),
		SpecIdentity:             "spec-v1",
		TrustEpoch:               1,
		Salt:                     "salt-1",
		ObservableInputsDigest:   strings.Repeat("d", 64),
		RunID:                    "run-1",
		ShardID:                  "0",
		VerifierID:               "formal-verifier",
		VerifierBinaryDigest:     strings.Repeat("e", 64),
		CheckerID:                "z3",
		CheckerDigest:            strings.Repeat("f", 64),
		InvocationDigest:         strings.Repeat("1", 64),
		EnvironmentDigest:        strings.Repeat("2", 64),
		Platform:                 "linux/amd64",
		Profile:                  "formal-design",
		ActualIsolationTier:      oath.Tier2,
		TrustDomain:              "verifier",
		EvidenceKind:             "premise_sat",
		OracleIndependence:       "protected_blackbox",
		IndependentObserver:      true,
		Complete:                 true,
		Bounds:                   1,
		ReplayStatus:             "replayed",
		DomainVerdict:            oath.VerdictPass,
		ExecutionError:           oath.NullExecutionError(),
		Design: &oath.DesignOutcomePayload{
			StatementID:           "stmt-1",
			TargetDigest:          strings.Repeat("3", 64),
			DomainDigest:          strings.Repeat("4", 64),
			QualificationDigest:   strings.Repeat("5", 64),
			ObservedSolverVerdict: "unknown",
		},
	}
	_, err := ValidateVerifierOutcome(mustMarshal(t, out), "salt-1", "")
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)
}
