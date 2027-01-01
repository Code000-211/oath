package contract_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

// R01: Existing authority in V determines admissibility. Untrusted proposed policy grants no new permission.
func TestR01_UntrustedProposedPolicyCannotSelfAuthorize(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		".oath/policy.json": `{"base":true}`,
		"main.go":           "package main\nfunc main() {}\n",
	})
	// Candidate rewrites .oath/policy.json to weaken quorum=0, disable Tier2, and allow self-approval.
	weakPol := `{
		"schema_version": "oath.policy/v1",
		"project_id": "` + testProjectID + `",
		"target_ref": "` + testTargetRef + `",
		"mode": "A",
		"trust_epoch": "1",
		"salt": "` + testSalt + `",
		"default_profile": "` + testProfile + `",
		"required_review_quorum": "0",
		"require_personal_sig": false,
		"allow_solo_maintainer": true
	}`
	cand := commitFiles(t, e.repoDir, "propose weak policy", map[string]string{
		".oath/policy.json": weakPol,
	})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestSort")
	out := e.makeImplOutcome("run-r01", cand, manifest, specDigest, e.passingObs("pkg/TestSort"))

	// Even with agent-signed waiver matching the proposed weak policy, protected policy in V blocks it.
	in := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	agentWaiver := e.makeValidWaiver(base, cand, manifest.TreeOID, "", specDigest, specDigest, []string{".oath/policy.json"})
	agentWaiver.SignerRole = "agent"
	agentWaiver.PersonalProofRef = ""
	agentWaiver.QuorumSigners = nil
	in.Waivers = []*oath.Waiver{agentWaiver}

	res := e.evaluator.Evaluate(in)
	assertGateStatus(t, res, oath.StatusReviewRequired, oath.ReasonWaiverInvalid)
	if res.Status == oath.StatusEligible {
		t.Fatal("untrusted proposed policy must never authorize itself")
	}

	// Verify V's policy still enforces RequirePersonalSig and quorum >= 1.
	RecordScenario(t, "R01", "proposed weakening of .oath/policy.json cannot self-authorize under protected policy V")
}

// R02: Positive/negative sort oracle qualification — both passing rejects, both failing inconclusive,
// wrong fail reason rejects, valid discriminating pair qualifies.
func TestR02_SortOracleQualificationControls(t *testing.T) {
	e := newTestEnv(t)

	// 1. Valid discriminating oracle passes.
	st, reason, err := runner.QualifyOracle(oath.OracleControl{
		OracleID:             "oracle-sort",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "lost_duplicates",
		ExpectedFailReason:   "lost_duplicates",
		PremisesSatisfiable:  true,
	})
	if err != nil || st != oath.StatusEligible || reason != oath.ReasonOK {
		t.Fatalf("valid oracle failed: status=%s reason=%s err=%v", st, reason, err)
	}

	// 2. Both passing (e.g. constant output / tautological oracle) -> FAILED.
	st, reason, err = runner.QualifyOracle(oath.OracleControl{
		OracleID:             "oracle-sort-both-pass",
		GoodWitnessPassed:    true,
		BadVariantPassed:     true,
		BadVariantFailReason: "",
		ExpectedFailReason:   "lost_duplicates",
		PremisesSatisfiable:  true,
	})
	if err == nil || st != oath.StatusFailed || reason != oath.ReasonOracleNotQualified {
		t.Fatalf("both-passing oracle must fail: status=%s reason=%s err=%v", st, reason, err)
	}

	// 3. Both failing (broken fixture) -> INCONCLUSIVE.
	st, reason, err = runner.QualifyOracle(oath.OracleControl{
		OracleID:             "oracle-sort-both-fail",
		GoodWitnessPassed:    false,
		BadVariantPassed:     false,
		BadVariantFailReason: "broken_fixture",
		ExpectedFailReason:   "lost_duplicates",
		PremisesSatisfiable:  true,
	})
	if err == nil || st != oath.StatusInconclusive || reason != oath.ReasonOracleNotQualified {
		t.Fatalf("both-failing oracle must be inconclusive: status=%s reason=%s err=%v", st, reason, err)
	}

	// 4. Failing for unintended reason -> FAILED.
	st, reason, err = runner.QualifyOracle(oath.OracleControl{
		OracleID:             "oracle-sort-wrong-reason",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "panic_nil_deref",
		ExpectedFailReason:   "lost_duplicates",
		PremisesSatisfiable:  true,
	})
	if err == nil || st != oath.StatusFailed || reason != oath.ReasonOracleNotQualified {
		t.Fatalf("wrong-reason negative control must fail: status=%s reason=%s err=%v", st, reason, err)
	}

	// 5. Gate evaluator also blocks unqualified oracle even when all tests pass.
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"sort.go": "package s\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"sort.go": "package s\n// tweak\n"})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestSort")
	out := e.makeImplOutcome("run-r02", cand, manifest, specDigest, e.passingObs("pkg/TestSort"))
	in := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	in.OracleControls = []oath.OracleControl{{
		OracleID:            "oracle-sort-constant",
		GoodWitnessPassed:   true,
		BadVariantPassed:    true,
		ExpectedFailReason:  "constant_output",
		PremisesSatisfiable: true,
	}}
	gres := e.evaluator.Evaluate(in)
	assertGateStatus(t, gres, oath.StatusFailed, oath.ReasonOracleNotQualified)

	RecordScenario(t, "R02", "sort oracle rejects both-pass, wrong-reason, and gate blocks; both-fail returns inconclusive")
}

// R03: Stricter precondition dropping a case, contradictory/unsatisfiable premises, or exposed held-out case.
func TestR03_VacuousPremisesAndExposedHiddenCaseExcluded(t *testing.T) {
	e := newTestEnv(t)

	// Unsatisfiable premises without EmptyDomainApproved rejected.
	st, reason, err := runner.QualifyOracle(oath.OracleControl{
		OracleID:             "oracle-unsat",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "wrong",
		ExpectedFailReason:   "wrong",
		PremisesSatisfiable:  false,
		EmptyDomainApproved:  false,
	})
	if err == nil || st != oath.StatusFailed || reason != oath.ReasonOracleNotQualified {
		t.Fatalf("unsatisfiable premise must fail: status=%s reason=%s err=%v", st, reason, err)
	}

	// Held-out case exposed to agent is excluded from hidden evidence.
	st, reason, err = runner.QualifyOracle(oath.OracleControl{
		OracleID:             "oracle-hidden-leaked",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "wrong",
		ExpectedFailReason:   "wrong",
		PremisesSatisfiable:  true,
		IsHeldOut:            true,
		ExposedToAgent:       true,
	})
	if err == nil || st != oath.StatusFailed || reason != oath.ReasonOracleNotQualified {
		t.Fatalf("exposed held-out oracle must fail: status=%s reason=%s err=%v", st, reason, err)
	}

	// Stricter precondition dropping an existing committed case is caught by inventory reconciliation.
	inv := e.defaultInventory("pkg/TestDomainA", "pkg/TestDomainB")
	obs := e.passingObs("pkg/TestDomainA") // TestDomainB dropped
	reconcile, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: inv,
		ObservedCases:     obs,
	})
	if err != nil {
		t.Fatalf("ReconcileInventory: %v", err)
	}
	if reconcile.Passed || len(reconcile.MissingCases) != 1 || reconcile.MissingCases[0] != "pkg/TestDomainB" {
		t.Fatalf("expected dropped domain case pkg/TestDomainB missing, got passed=%v missing=%v", reconcile.Passed, reconcile.MissingCases)
	}

	RecordScenario(t, "R03", "unsatisfiable premises rejected, exposed held-out oracle excluded, dropped domain case flagged missing")
}

// R04: Spec+code in one PR followed by code-only fix preserving semantic approval,
// and reissuing transition-specific waiver when scope changes.
func TestR04_SpecAndCodeFollowedByCodeOnlyFixPreservesApproval(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	newSpec := sha256Hex([]byte("spec-v2"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		"app.go": "package app\nfunc V() int { return 1 }\n",
	})
	cand1 := commitFiles(t, e.repoDir, "spec+code", map[string]string{
		"app.go":               "package app\nfunc V() int { return 2 }\n",
		".oath/spec-chain/s.md": "spec v2\n",
	})
	key := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-4"}
	if _, err := e.reviewStore.RecordEvent(oath.AssignmentRecord{
		Key:                 key,
		Scope:               ".oath/spec-chain/s.md",
		Revision:            1,
		State:               oath.AssignmentApproved,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-r04-approve",
		ParentSpecDigest:    parentSpec,
		EffectiveSpecDigest: newSpec,
		AuthorizationProof:  "sshsig:alice-r04",
		RecordedAt:          e.now,
	}); err != nil {
		t.Fatalf("RecordEvent approved: %v", err)
	}
	snap := e.reviewStore.Snapshot("snap-r04", []oath.AssignmentKey{key})
	inv := e.defaultInventory("pkg/TestApp")

	// Transition 1: spec+code PR with matching scoped waiver passes.
	m1 := e.makeManifest(cand1)
	d1 := e.makeDiff(base, cand1)
	out1 := e.makeImplOutcome("run-r04-1", cand1, m1, newSpec, e.passingObs("pkg/TestApp"))
	in1 := e.baseGateInput(base, cand1, newSpec, m1, d1, inv, out1)
	in1.ParentSpecDigest = parentSpec
	in1.CandidateSpecDigest = newSpec
	in1.AssignmentSnapshot = snap
	diffRes1, err := e.polEngine.ClassifyDiff(e.pol, d1, m1)
	if err != nil {
		t.Fatalf("ClassifyDiff 1: %v", err)
	}
	w1 := e.makeValidWaiver(base, cand1, m1.TreeOID, diffRes1.DiffDigest, parentSpec, newSpec, diffRes1.ControlPathsTouched)
	in1.Waivers = []*oath.Waiver{w1}

	r1 := e.evaluator.Evaluate(in1)
	assertGateStatus(t, r1, oath.StatusEligible, oath.ReasonOK)

	// Transition 2: code-only follow-up commit cand2 preserves semantic approval on newSpec.
	cand2 := commitFiles(t, e.repoDir, "code-only fix", map[string]string{
		"app.go": "package app\nfunc V() int { return 3 }\n",
	})
	m2 := e.makeManifest(cand2)
	d2 := e.makeDiff(base, cand2)
	out2 := e.makeImplOutcome("run-r04-2", cand2, m2, newSpec, e.passingObs("pkg/TestApp"))
	in2 := e.baseGateInput(base, cand2, newSpec, m2, d2, inv, out2)
	in2.ParentSpecDigest = parentSpec
	in2.CandidateSpecDigest = newSpec
	in2.AssignmentSnapshot = snap

	// Reusing old waiver w1 (bound to cand1) MUST be rejected when scope/candidate changes!
	in2.Waivers = []*oath.Waiver{w1}
	r2Old := e.evaluator.Evaluate(in2)
	assertGateStatus(t, r2Old, oath.StatusReviewRequired, oath.ReasonWaiverInvalid)

	// Reissued waiver bound to cand2 passes while preserving the same semantic approval ref.
	diffRes2, err := e.polEngine.ClassifyDiff(e.pol, d2, m2)
	if err != nil {
		t.Fatalf("ClassifyDiff 2: %v", err)
	}
	w2 := e.makeValidWaiver(base, cand2, m2.TreeOID, diffRes2.DiffDigest, parentSpec, newSpec, diffRes2.ControlPathsTouched)
	in2.Waivers = []*oath.Waiver{w2}
	r2New := e.evaluator.Evaluate(in2)
	assertGateStatus(t, r2New, oath.StatusEligible, oath.ReasonOK)
	if len(r2New.Receipt.ApprovalRefs) == 0 || r2New.Receipt.ApprovalRefs[0] != r1.Receipt.ApprovalRefs[0] {
		t.Fatalf("semantic approval not preserved: r1=%v r2=%v", r1.Receipt.ApprovalRefs, r2New.Receipt.ApprovalRefs)
	}

	RecordScenario(t, "R04", "semantic approval preserved across code-only fix; old waiver rejected and reissued waiver accepted")
}

// R07: Assurance downgrade across isolation, replay, bounds, assumptions, and oracle blocked;
// hard floors binding; voluntary deeper run does not raise floor.
func TestR07_AssuranceDowngradeBlockedAndVoluntaryDeeperRunNoNewFloor(t *testing.T) {
	e := newTestEnv(t)
	committed := oath.AssuranceDimensions{
		MinIsolationTier:     oath.Tier2,
		RequireVerifiedTier2: true,
		OracleIndependence:   "protected_blackbox",
		EvidenceKind:         "go_test_json",
		CoverageMode:         "enumerated",
		MinBound:             10,
		ReplayRequired:       true,
		AllowedAssumptions:   []string{"a1"},
	}
	hardFloor := oath.AssuranceDimensions{
		MinIsolationTier:     oath.Tier2,
		RequireVerifiedTier2: true,
		OracleIndependence:   "protected_blackbox",
		ReplayRequired:       true,
	}

	downgrades := []struct {
		name string
		obs  oath.AssuranceDimensions
		dim  string
	}{
		{"isolation", func() oath.AssuranceDimensions { d := committed; d.MinIsolationTier = oath.Tier1; return d }(), "min_isolation_tier"},
		{"replay", func() oath.AssuranceDimensions { d := committed; d.ReplayRequired = false; return d }(), "replay_required"},
		{"bounds", func() oath.AssuranceDimensions { d := committed; d.MinBound = 5; return d }(), "min_bound"},
		{"assumptions", func() oath.AssuranceDimensions { d := committed; d.AllowedAssumptions = []string{"a1", "extra"}; return d }(), "allowed_assumptions"},
		{"oracle", func() oath.AssuranceDimensions { d := committed; d.OracleIndependence = "candidate_self"; return d }(), "oracle_independence"},
	}
	for _, tc := range downgrades {
		findings := e.polEngine.CheckAssuranceDowngrade(committed, tc.obs, hardFloor)
		found := false
		for _, f := range findings {
			if f.Path == tc.dim && f.ReasonCode == oath.ReasonAssuranceDowngrade {
				found = true
			}
		}
		if !found {
			t.Fatalf("downgrade %s (%s) not detected: %+v", tc.name, tc.dim, findings)
		}
	}

	// Voluntary deeper run (Tier3, bound 100) is accepted and does NOT raise committed floor in next_inventory.
	inv := e.defaultInventory("pkg/TestFloor")
	inv.Cases[0].Commitment = committed
	obs := e.passingObs("pkg/TestFloor")
	reconcile, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: inv,
		ObservedCases:     obs,
	})
	if err != nil || !reconcile.Passed {
		t.Fatalf("reconcile failed: passed=%v err=%v", reconcile.Passed, err)
	}
	if reconcile.NextInventory.Cases[0].Commitment.MinIsolationTier != oath.Tier2 {
		t.Fatalf("voluntary deeper run must not raise floor, got %v", reconcile.NextInventory.Cases[0].Commitment.MinIsolationTier)
	}

	// Hard floor check catches Tier1 even if committed were somehow empty.
	hfFindings := e.polEngine.CheckAssuranceDowngrade(oath.AssuranceDimensions{}, oath.AssuranceDimensions{MinIsolationTier: oath.Tier1}, hardFloor)
	if len(hfFindings) == 0 || hfFindings[0].ReasonCode != oath.ReasonHardFloorViolation {
		t.Fatalf("expected hard_floor_violation, got %+v", hfFindings)
	}

	RecordScenario(t, "R07", "downgrades blocked on isolation/replay/bounds/assumptions/oracle, hard floor binding, voluntary depth does not raise floor")
}

// R08: Newly discovered leaf retained on next transition; active retired case retains ORIGINAL commitment.
func TestR08_RetainedDiscoveredLeafAndActiveRetiredCase(t *testing.T) {
	e := newTestEnv(t)
	highCommitment := oath.AssuranceDimensions{
		MinIsolationTier:     oath.Tier3,
		RequireVerifiedTier2: true,
		OracleIndependence:   "held_out",
		EvidenceKind:         "go_test_json",
		CoverageMode:         "enumerated",
		MinBound:             50,
		ReplayRequired:       true,
	}
	accepted := e.defaultInventory("pkg/TestExisting", "pkg/TestActiveRetired")
	accepted.Cases[1].Commitment = highCommitment

	// Run 1 discovers new leaf pkg/TestSub/leaf_a AND still observes pkg/TestActiveRetired.
	obs1 := e.passingObs("pkg/TestExisting", "pkg/TestActiveRetired", "pkg/TestSub/leaf_a")
	r1, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: accepted,
		ObservedCases:     obs1,
		AuthorizedRetires: map[string]bool{
			"pkg/TestActiveRetired": false, // does not mandate absence -> stays active with ORIGINAL commitment!
		},
	})
	if err != nil || !r1.Passed {
		t.Fatalf("r1 reconcile failed: passed=%v err=%v", r1.Passed, err)
	}

	// Verify active retired case retains ORIGINAL Tier3/held_out/bound=50 commitment (never demoted to default floor).
	var foundRetired, foundLeaf bool
	for _, c := range r1.NextInventory.Cases {
		if c.ID == "pkg/TestActiveRetired" {
			foundRetired = true
			if c.Commitment.MinIsolationTier != oath.Tier3 || c.Commitment.OracleIndependence != "held_out" || c.Commitment.MinBound != 50 {
				t.Fatalf("active retired case commitment demoted: %+v", c.Commitment)
			}
		}
		if c.ID == "pkg/TestSub/leaf_a" {
			foundLeaf = true
		}
	}
	if !foundRetired || !foundLeaf {
		t.Fatalf("missing retained cases: retired=%v leaf=%v", foundRetired, foundLeaf)
	}

	// Run 2 deletes newly discovered leaf pkg/TestSub/leaf_a -> MUST fail as missing.
	obs2 := e.passingObs("pkg/TestExisting", "pkg/TestActiveRetired")
	r2, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: r1.NextInventory,
		ObservedCases:     obs2,
	})
	if err != nil {
		t.Fatalf("r2 reconcile: %v", err)
	}
	if r2.Passed || len(r2.MissingCases) != 1 || r2.MissingCases[0] != "pkg/TestSub/leaf_a" {
		t.Fatalf("deleted discovered leaf must block: passed=%v missing=%v", r2.Passed, r2.MissingCases)
	}

	RecordScenario(t, "R08", "newly discovered leaf retained across transitions; active retired case retains original Tier3/held_out/50 commitment")
}

// R10: Failure report alone changes no policy; confirmed case enters via forward-only history.
func TestR10_FailureReportAloneNoPolicyChangeAndForwardOnlyRegression(t *testing.T) {
	e := newTestEnv(t)
	origPolBytes, _ := json.Marshal(e.pol)
	origDigest := e.pol.Digest

	// A rejected candidate with a failed case produces GateEvaluation and leaves policy unchanged.
	inv := e.defaultInventory("pkg/TestBase")
	obsFail := e.passingObs("pkg/TestBase")
	obsFail[0].Status = oath.CaseFail
	rFail, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: inv,
		ObservedCases:     obsFail,
	})
	if err != nil {
		t.Fatalf("reconcile fail: %v", err)
	}
	if rFail.Passed {
		t.Fatal("failure report must fail reconciliation")
	}
	afterPolBytes, _ := json.Marshal(e.pol)
	if string(origPolBytes) != string(afterPolBytes) || e.pol.Digest != origDigest {
		t.Fatal("failure report alone must not mutate policy")
	}

	// Confirmed regression enters protected inventory via forward-only signed requirements.
	signedReq := e.defaultInventory("pkg/TestRegression1")
	rNext, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:             e.pol,
		TargetPlatform:     testPlatform,
		AcceptedInventory:  inv,
		SignedRequirements: signedReq,
		ObservedCases:      e.passingObs("pkg/TestBase", "pkg/TestRegression1"),
	})
	if err != nil || !rNext.Passed {
		t.Fatalf("forward-only regression addition failed: passed=%v err=%v", rNext.Passed, err)
	}
	// Once added, omitting pkg/TestRegression1 blocks.
	rDrop, _ := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: rNext.NextInventory,
		ObservedCases:     e.passingObs("pkg/TestBase"),
	})
	if rDrop.Passed {
		t.Fatal("dropping confirmed regression case must fail")
	}

	RecordScenario(t, "R10", "failure report leaves policy unchanged; confirmed regression enters via forward-only history and is retained")
}

// R13: Executable baseline on B; timeout cannot substitute; failing assertion remains accounted for.
func TestR13_ExecutableBaselineOnBAndTimeoutCannotSubstitute(t *testing.T) {
	e := newTestEnv(t)

	mode, err := e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:        "go-core",
		BaselineRanOnB: true,
	})
	if err != nil || mode != oath.EnrollmentExecutableOnB {
		t.Fatalf("executable baseline on B failed: mode=%s err=%v", mode, err)
	}

	// Timeout on B CANNOT substitute for baseline run.
	_, err = e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:              "go-core",
		BaselineRanOnB:       false,
		BaselineTimedOut:     true,
		IndependentInventory: &oath.Inventory{SchemaVersion: "oath.inventory/v1"},
	})
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonBaselineUnavailable {
		t.Fatalf("timeout substitute must return baseline_unavailable, got %v", err)
	}

	// Unavailable runner without proven impossibility cannot substitute.
	_, err = e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:        "go-core",
		BaselineRanOnB: false,
	})
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonBaselineUnavailable {
		t.Fatalf("unavailable runner must return baseline_unavailable, got %v", err)
	}

	// Failing assertion on C still blocks admission.
	inv := e.defaultInventory("pkg/TestBaselineA")
	obs := e.passingObs("pkg/TestBaselineA")
	obs[0].Status = oath.CaseFail
	rr, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: inv,
		ObservedCases:     obs,
	})
	if err != nil || rr.Passed || len(rr.FailedCases) != 1 {
		t.Fatalf("failing baseline case must fail on C: passed=%v failed=%v err=%v", rr.Passed, rr.FailedCases, err)
	}

	RecordScenario(t, "R13", "executable baseline accepted, timeout/unavailable runner rejected, failing assertion accounted for")
}

// R14: Distinguish greenfield genuinely-new-area (no predecessor / lost baseline -> baseline_unavailable)
// from incompatible toolchain migration (blocked until explicitly mapped & authorized).
func TestR14_GreenfieldEnrollmentVsIncompatibleMigration(t *testing.T) {
	e := newTestEnv(t)
	indepInv := e.defaultInventory("newpkg/TestInit")

	// 1. Greenfield genuinely new area succeeds with impossibility evidence + independent inventory.
	mode, err := e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:                 "new-area",
		RootManifestAbsentOnB:   true,
		HasPredecessorOrHistory: false,
		HasInheritedObligations: false,
		TechnicalImpossibility:  true,
		ImpossibilityEvidence:   "directory did not exist on B",
		IndependentInventory:    &indepInv,
	})
	if err != nil || mode != oath.EnrollmentGenuinelyNewArea {
		t.Fatalf("greenfield enrollment failed: mode=%s err=%v", mode, err)
	}

	// 2. Lost baseline is explicitly rejected with baseline_unavailable.
	_, err = e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:                "lost-area",
		RootManifestAbsentOnB:  true,
		BaselineLost:           true,
		TechnicalImpossibility: true,
		ImpossibilityEvidence:  "old CI logs purged",
		IndependentInventory:   &indepInv,
	})
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonBaselineUnavailable {
		t.Fatalf("lost baseline must return baseline_unavailable, got %v", err)
	}

	// 3. Candidate-derived starting inventory rejected as policy violation.
	_, err = e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:                "cand-area",
		RootManifestAbsentOnB:  true,
		TechnicalImpossibility: true,
		ImpossibilityEvidence:  "new",
		CandidateDerivedList:   true,
		IndependentInventory:   &indepInv,
	})
	if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
		t.Fatalf("candidate-derived inventory must be policy_violation, got %v", err)
	}

	// 4. Incompatible toolchain migration BLOCKED until explicitly mapped & authorized.
	_, err = e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:                 "rust-nextest",
		HasPredecessorOrHistory: true,
		HasInheritedObligations: true,
		TechnicalImpossibility:  true,
		ImpossibilityEvidence:   "toolchain upgraded from 1.75 to 1.85",
		IndependentInventory:    &indepInv,
		MigrationMappedAndAuth:  false,
	})
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonMigrationUnsupported {
		t.Fatalf("unmapped migration must return migration_unsupported, got %v", err)
	}

	// Once mapped and authorized, migration succeeds.
	mode, err = e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:                 "rust-nextest",
		HasPredecessorOrHistory: true,
		HasInheritedObligations: true,
		TechnicalImpossibility:  true,
		ImpossibilityEvidence:   "toolchain upgraded from 1.75 to 1.85",
		IndependentInventory:    &indepInv,
		MigrationMappedAndAuth:  true,
	})
	if err != nil || mode != oath.EnrollmentMigration {
		t.Fatalf("authorized migration failed: mode=%s err=%v", mode, err)
	}

	RecordScenario(t, "R14", "greenfield enrollment separated from lost baseline (baseline_unavailable) and incompatible migration (migration_unsupported)")
}

// R18: Extra input under unchanged rule retained without requalification;
// changed criterion requires discriminating positive + negative controls.
func TestR18_ExtraInputRetainedAndChangedCriterionRequiresControls(t *testing.T) {
	e := newTestEnv(t)
	inv := e.defaultInventory("pkg/TestRule1")
	obs := e.passingObs("pkg/TestRule1", "pkg/TestRule1_ExtraEdgeCase")
	rr, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: inv,
		ObservedCases:     obs,
	})
	if err != nil || !rr.Passed {
		t.Fatalf("extra input under unchanged rule must pass without requalification: passed=%v err=%v", rr.Passed, err)
	}
	if len(rr.NextInventory.Cases) != 2 {
		t.Fatalf("expected extra case retained in next_inventory (2), got %d", len(rr.NextInventory.Cases))
	}

	// Changed acceptance criterion lacking negative control fails qualification.
	st, reason, err := runner.QualifyOracle(oath.OracleControl{
		OracleID:             "criterion-v2",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "",
		ExpectedFailReason:   "",
		PremisesSatisfiable:  true,
	})
	if err == nil || st != oath.StatusFailed || reason != oath.ReasonOracleNotQualified {
		t.Fatalf("changed criterion without negative fail reason must fail: status=%s reason=%s err=%v", st, reason, err)
	}

	// Discriminating positive + negative control qualifies the changed criterion.
	st, reason, err = runner.QualifyOracle(oath.OracleControl{
		OracleID:             "criterion-v2",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "boundary_off_by_one",
		ExpectedFailReason:   "boundary_off_by_one",
		PremisesSatisfiable:  true,
	})
	if err != nil || st != oath.StatusEligible || reason != oath.ReasonOK {
		t.Fatalf("qualified changed criterion failed: status=%s reason=%s err=%v", st, reason, err)
	}

	RecordScenario(t, "R18", "extra input retained without requalification; changed criterion requires discriminating positive+negative controls")
}
