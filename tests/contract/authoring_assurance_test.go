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
		"required_profiles": ["` + testProfile + `"],
		"required_verifiers": ["` + testVerifier + `"],
		"required_review_quorum": "0",
		"require_personal_sig": false,
		"allow_solo_maintainer": true,
		"hard_floors": {"min_isolation_tier": 0, "require_verified_tier2": false, "oracle_independence": "candidate_self", "allowed_assumptions": null, "allowed_axioms": null},
		"default_new_case_floor": {"allowed_assumptions": null, "allowed_axioms": null}
	}`
	cand := commitFiles(t, e.repoDir, "propose weak policy", map[string]string{
		".oath/policy.json": weakPol,
	})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestSort")
	out := e.makeImplOutcome("run-r01", cand, manifest, specDigest, e.passingObs("pkg/TestSort"))

	// 1. Agent-signed waiver matching the proposed weak policy MUST be rejected under V's policy.
	in := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	agentWaiver := e.makeValidWaiver(base, cand, manifest.TreeOID, "", specDigest, specDigest, []string{".oath/policy.json"})
	agentWaiver.SignerRole = "agent"
	agentWaiver.PersonalProofRef = ""
	agentWaiver.QuorumSigners = nil
	in.Waivers = []*oath.Waiver{agentWaiver}

	res := e.evaluator.Evaluate(in)
	assertGateStatus(t, res, oath.StatusReviewRequired, oath.ReasonWaiverInvalid)

	// 2. P0-12: Even WITH a valid maintainer waiver over .oath/policy.json, weakening HardFloors
	// in ProposedPolicy MUST be rejected with hard_floor_violation!
	parsedWeak, err := e.polEngine.ParsePolicy([]byte(weakPol))
	if err != nil {
		t.Fatalf("parse weak policy: %v", err)
	}
	diffRes, err := e.polEngine.ClassifyDiff(e.pol, diff, manifest)
	if err != nil {
		t.Fatalf("ClassifyDiff: %v", err)
	}
	maintWaiver := e.makeValidWaiver(base, cand, manifest.TreeOID, diffRes.DiffDigest, specDigest, specDigest, []string{".oath/policy.json"})
	maintWaiver.NewPolicyDigest = parsedWeak.Digest
	inWeak := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	inWeak.ProposedPolicy = parsedWeak
	inWeak.ProposedPolicyDigest = parsedWeak.Digest
	inWeak.Waivers = []*oath.Waiver{maintWaiver}
	inWeak.VerifiedWaiverSigners = map[string][]oath.SignerIdentity{maintWaiver.WaiverID: {e.maintID}}
	resWeak := e.evaluator.Evaluate(inWeak)
	if resWeak.Status == oath.StatusEligible {
		t.Fatal("proposed policy weakening hard floors must NEVER be admitted even with a waiver")
	}

	RecordScenario(t, "R01", "proposed weakening of .oath/policy.json cannot self-authorize or weaken hard floors under protected policy V")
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

	// 3. Both failing (broken fixture) -> INCONCLUSIVE (both runner and gate.Evaluator per P1-10!).
	bothFailCtrl := oath.OracleControl{
		OracleID:             "oracle-sort-both-fail",
		GoodWitnessPassed:    false,
		BadVariantPassed:     false,
		BadVariantFailReason: "broken_fixture",
		ExpectedFailReason:   "lost_duplicates",
		PremisesSatisfiable:  true,
	}
	st, reason, err = runner.QualifyOracle(bothFailCtrl)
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

	// 5. Gate evaluator blocks both-passing as failed, both-failing as inconclusive (P1-10),
	//    and missing oracle in Mode B2 as inconclusive (P0-15).
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"sort.go": "package s\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"sort.go": "package s\n// tweak\n"})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestSort")
	out := e.makeImplOutcome("run-r02", cand, manifest, specDigest, e.passingObs("pkg/TestSort"))

	inBothPass := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	inBothPass.OracleControls = []oath.OracleControl{{
		OracleID:            "oracle-sort-constant",
		GoodWitnessPassed:   true,
		BadVariantPassed:    true,
		ExpectedFailReason:  "constant_output",
		PremisesSatisfiable: true,
	}}
	assertGateStatus(t, e.evaluator.Evaluate(inBothPass), oath.StatusFailed, oath.ReasonOracleNotQualified)

	inBothFail := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	inBothFail.OracleControls = []oath.OracleControl{bothFailCtrl}
	assertGateStatus(t, e.evaluator.Evaluate(inBothFail), oath.StatusInconclusive, oath.ReasonOracleNotQualified)

	inNoOracle := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	inNoOracle.OracleControls = nil
	assertGateStatus(t, e.evaluator.Evaluate(inNoOracle), oath.StatusInconclusive, oath.ReasonOracleNotQualified)

	RecordScenario(t, "R02", "sort oracle rejects both-pass/wrong-reason, returns inconclusive on both-fail and missing B2 oracle")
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

// R04: Spec+code in one PR followed by code-only fix preserves semantic approval with ZERO detached waivers (P1-01),
// while real transition-specific control waivers MUST be reissued when candidate/scope changes.
func TestR04_SpecAndCodeFollowedByCodeOnlyFixPreservesApproval(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	newSpec := sha256Hex([]byte("spec-v2"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		"app.go": "package app\nfunc V() int { return 1 }\n",
		"go.mod": "module example.com/app\n\ngo 1.24\n",
	})
	cand1 := commitFiles(t, e.repoDir, "spec+code", map[string]string{
		"app.go":                "package app\nfunc V() int { return 2 }\n",
		".oath/spec-chain/s.md": "spec v2\n",
	})
	key := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-4"}
	if _, err := e.reviewStore.RecordEvent(e.makeApprovedAssignment(
		key, ".oath/spec-chain/s.md", 1, nil, "ev-r04-approve", parentSpec, newSpec, "sshsig:alice-r04", e.now,
	)); err != nil {
		t.Fatalf("RecordEvent approved: %v", err)
	}
	snap := e.reviewStore.Snapshot("snap-r04", []oath.AssignmentKey{key})
	inv := e.defaultInventory("pkg/TestApp")

	// Transition 1: approved spec+code PR passes with ZERO control waivers (P1-01)!
	m1 := e.makeManifest(cand1)
	d1 := e.makeDiff(base, cand1)
	out1 := e.makeImplOutcome("run-r04-1", cand1, m1, newSpec, e.passingObs("pkg/TestApp"))
	in1 := e.baseGateInput(base, cand1, newSpec, m1, d1, inv, out1)
	in1.ParentSpecDigest = parentSpec
	in1.CandidateSpecDigest = newSpec
	in1.AssignmentSnapshot = snap

	r1 := e.evaluator.Evaluate(in1)
	assertGateStatus(t, r1, oath.StatusEligible, oath.ReasonOK)
	if len(r1.Receipt.WaiverRefs) != 0 {
		t.Fatalf("routine approved spec+code PR should need zero waivers, got %v", r1.Receipt.WaiverRefs)
	}

	// Transition 2: code-only follow-up commit cand2 preserves semantic approval with ZERO waivers!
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

	r2 := e.evaluator.Evaluate(in2)
	assertGateStatus(t, r2, oath.StatusEligible, oath.ReasonOK)
	if len(r2.Receipt.ApprovalRefs) == 0 || r2.Receipt.ApprovalRefs[0] != r1.Receipt.ApprovalRefs[0] {
		t.Fatalf("semantic approval not preserved: r1=%v r2=%v", r1.Receipt.ApprovalRefs, r2.Receipt.ApprovalRefs)
	}

	// Transition 3: when a control file (go.mod) changes, a transition-specific waiver bound to cand3
	// MUST NOT work on cand4; reissuing the waiver for cand4 succeeds while preserving semantic approval.
	cand3 := commitFiles(t, e.repoDir, "control change 1", map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.25\n",
	})
	m3 := e.makeManifest(cand3)
	d3 := e.makeDiff(base, cand3)
	diffRes3, err := e.polEngine.ClassifyDiff(e.pol, d3, m3)
	if err != nil {
		t.Fatalf("ClassifyDiff 3: %v", err)
	}
	w3 := e.makeValidWaiver(base, cand3, m3.TreeOID, diffRes3.DiffDigest, parentSpec, newSpec, diffRes3.ControlPathsTouched)

	cand4 := commitFiles(t, e.repoDir, "control change 2", map[string]string{
		"app.go": "package app\nfunc V() int { return 4 }\n",
	})
	m4 := e.makeManifest(cand4)
	d4 := e.makeDiff(base, cand4)
	out4 := e.makeImplOutcome("run-r04-4", cand4, m4, newSpec, e.passingObs("pkg/TestApp"))
	in4 := e.baseGateInput(base, cand4, newSpec, m4, d4, inv, out4)
	in4.ParentSpecDigest = parentSpec
	in4.CandidateSpecDigest = newSpec
	in4.AssignmentSnapshot = snap
	in4.Waivers = []*oath.Waiver{w3}
	in4.VerifiedWaiverSigners = map[string][]oath.SignerIdentity{w3.WaiverID: {e.maintID}}
	assertGateStatus(t, e.evaluator.Evaluate(in4), oath.StatusReviewRequired, oath.ReasonWaiverInvalid)

	diffRes4, _ := e.polEngine.ClassifyDiff(e.pol, d4, m4)
	w4 := e.makeValidWaiver(base, cand4, m4.TreeOID, diffRes4.DiffDigest, parentSpec, newSpec, diffRes4.ControlPathsTouched)
	in4.Waivers = []*oath.Waiver{w4}
	in4.VerifiedWaiverSigners = map[string][]oath.SignerIdentity{w4.WaiverID: {e.maintID}}
	r4 := e.evaluator.Evaluate(in4)
	assertGateStatus(t, r4, oath.StatusEligible, oath.ReasonOK)

	RecordScenario(t, "R04", "spec+code and code-only follow-up preserve semantic approval with zero waivers; real control waivers require reissuance on scope change")
}

// R07: Assurance downgrade across isolation, replay, bounds, assumptions, axioms, oracle, and checker
// blocked END-TO-END through gate.Evaluator.Evaluate() (P0-03, P0-09, P0-10); voluntary deeper run does not raise floor.
func TestR07_AssuranceDowngradeBlockedAndVoluntaryDeeperRunNoNewFloor(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"r07.go": "package r07\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"r07.go": "package r07\n// ok\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)

	// Configure strict HardFloors & committed case requirements.
	e.pol.HardFloors = oath.AssuranceDimensions{
		MinIsolationTier:     oath.Tier2,
		RequireVerifiedTier2: true,
		OracleIndependence:   "protected_blackbox",
		EvidenceKind:         "go_test_json",
		CoverageMode:         "enumerated",
		MinBound:             10,
		ReplayRequired:       true,
		AllowedAssumptions:   []string{"safe_a"},
		AllowedAxioms:        []string{"propext"},
		QualifiedCheckers:    []string{"gotest"},
	}
	inv := e.defaultInventory("pkg/TestFloor")
	inv.Cases[0].Commitment = e.pol.HardFloors

	makeGoodOut := func(runID string) *oath.VerifierOutcome {
		o := e.makeImplOutcome(runID, cand, m, specDigest, e.passingObs("pkg/TestFloor"))
		o.Bounds = 10
		o.ReplayStatus = "replayed"
		o.ObservedAssumptions = []string{"safe_a"}
		o.ObservedAxioms = []string{"propext"}
		return o
	}

	// Baseline compliant outcome passes end-to-end through gate.Evaluator.
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, makeGoodOut("run-ok"))), oath.StatusEligible, oath.ReasonOK)

	// Every assurance downgrade MUST be blocked end-to-end by gate.Evaluator.Evaluate() (P0-03)!
	downgrades := []struct {
		name   string
		mutate func(*oath.VerifierOutcome)
	}{
		{"oracle_candidate_self", func(o *oath.VerifierOutcome) { o.OracleIndependence = "candidate_self" }},
		{"evidence_kind_mismatch", func(o *oath.VerifierOutcome) { o.EvidenceKind = "fake_stdout" }},
		{"bounds_reduced", func(o *oath.VerifierOutcome) { o.Bounds = 5 }},
		{"replay_unreplayed", func(o *oath.VerifierOutcome) { o.ReplayStatus = "unreplayed" }},
		{"extra_assumption", func(o *oath.VerifierOutcome) { o.ObservedAssumptions = []string{"safe_a", "unapproved_magic"} }},
		{"forbidden_axiom_sorryAx", func(o *oath.VerifierOutcome) { o.ObservedAxioms = []string{"propext", "sorryAx"} }},
		{"rogue_checker", func(o *oath.VerifierOutcome) { o.CheckerID = "rogue-checker" }},
		{"incomparable_proof_replay_for_blackbox", func(o *oath.VerifierOutcome) { o.OracleIndependence = "proof_replay" }},
	}
	for _, tc := range downgrades {
		badOut := makeGoodOut("run-bad-" + tc.name)
		tc.mutate(badOut)
		res := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, badOut))
		if res.Status == oath.StatusEligible {
			t.Fatalf("downgrade %s MUST NOT be eligible through gate.Evaluator", tc.name)
		}
	}

	// P0-09: JSON roundtrip of empty []string{} AllowedAxioms preserves "zero axioms allowed" (does NOT become nil).
	zeroAx := oath.AssuranceDimensions{AllowedAxioms: []string{}, AllowedAssumptions: []string{}}
	rawZero, _ := json.Marshal(zeroAx)
	var rtZero oath.AssuranceDimensions
	if err := json.Unmarshal(rawZero, &rtZero); err != nil {
		t.Fatal(err)
	}
	if rtZero.AllowedAxioms == nil || rtZero.AllowedAssumptions == nil {
		t.Fatalf("P0-09 regression: empty AllowedAxioms/AllowedAssumptions turned into nil on JSON roundtrip")
	}
	if len(e.polEngine.CheckAssuranceDowngrade(rtZero, oath.AssuranceDimensions{AllowedAxioms: []string{"sorryAx"}}, oath.AssuranceDimensions{})) == 0 {
		t.Fatal("P0-09 regression: zero-allowed axioms must reject sorryAx after JSON roundtrip")
	}

	// P0-10: Conflicting case commitment vs HardFloors is NOT silently discarded in ReconcileInventory.
	conflictInv := e.defaultInventory("pkg/TestFloor")
	conflictInv.Cases[0].Commitment = e.pol.HardFloors
	conflictInv.Cases[0].Commitment.EvidenceKind = "wrong_kind"
	reconcileBad, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            e.pol,
		TargetPlatform:    testPlatform,
		AcceptedInventory: conflictInv,
		ObservedCases:     e.passingObs("pkg/TestFloor"),
	})
	if err != nil {
		t.Fatalf("ReconcileInventory conflict: %v", err)
	}
	if reconcileBad.Passed || len(reconcileBad.DowngradeReasons) == 0 {
		t.Fatalf("P0-10 regression: conflicting HardFloors commitment must fail ReconcileInventory")
	}

	// Voluntary deeper run (Tier3, bound 100) passes and does NOT raise committed floor in next_inventory.
	deepOut := makeGoodOut("run-deep")
	deepOut.ActualIsolationTier = oath.Tier3
	deepOut.ActualIsolationProps.HeldOutController = true
	deepOut.Bounds = 100
	deepRes := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, deepOut))
	assertGateStatus(t, deepRes, oath.StatusEligible, oath.ReasonOK)
	if deepRes.Receipt.NextInventory.Cases[0].Commitment.MinIsolationTier != oath.Tier2 || deepRes.Receipt.NextInventory.Cases[0].Commitment.MinBound != 10 {
		t.Fatalf("voluntary deeper run must not raise floor: %+v", deepRes.Receipt.NextInventory.Cases[0].Commitment)
	}

	RecordScenario(t, "R07", "gate blocks all assurance downgrades end-to-end (incl. axioms/assumptions/oracle/checker/bounds/replay), preserves empty slices on JSON roundtrip, and keeps voluntary depth from raising floor")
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

// R14: Distinguish greenfield genuinely-new-area (no predecessor / lost baseline -> baseline_unavailable,
// non-empty IndependentInventory required) from incompatible toolchain migration (blocked in Core per Freeze-Review §3 & P1-22).
func TestR14_GreenfieldEnrollmentVsIncompatibleMigration(t *testing.T) {
	e := newTestEnv(t)
	indepInv := e.defaultInventory("newpkg/TestInit")

	// 1. Greenfield genuinely new area succeeds with impossibility evidence + non-empty independent inventory.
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

	// 1b. P1-22: Empty IndependentInventory (zero cases) MUST be rejected!
	emptyInv := oath.Inventory{SchemaVersion: "oath.inventory/v1"}
	if _, err := e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
		Profile:                "empty-area",
		RootManifestAbsentOnB:  true,
		TechnicalImpossibility: true,
		ImpossibilityEvidence:  "new",
		IndependentInventory:   &emptyInv,
	}); err == nil {
		t.Fatal("empty IndependentInventory must be rejected")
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

	// 4. Freeze-Review §3 / P1-22: Incompatible toolchain migration stays BLOCKED in Core
	//    (both unmapped AND even when MigrationMappedAndAuth is set without an explicit migration mapper).
	for _, mapped := range []bool{false, true} {
		_, err = e.polEngine.ValidateEnrollment(oath.EnrollmentRequest{
			Profile:                 "rust-nextest",
			HasPredecessorOrHistory: true,
			HasInheritedObligations: true,
			TechnicalImpossibility:  true,
			ImpossibilityEvidence:   "toolchain upgraded from 1.75 to 1.85",
			IndependentInventory:    &indepInv,
			MigrationMappedAndAuth:  mapped,
		})
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonMigrationUnsupported {
			t.Fatalf("migration (mapped=%v) must stay blocked in Core with migration_unsupported, got %v", mapped, err)
		}
	}

	RecordScenario(t, "R14", "greenfield enrollment requires non-empty independent inventory; lost baseline returns baseline_unavailable; incompatible migration stays blocked in Core")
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
