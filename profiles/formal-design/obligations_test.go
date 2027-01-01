package formaldesign

import (
	"errors"
	"strings"
	"testing"

	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
)

func sampleFullGraph() *spec.ContractGraph {
	return &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     "proj-fd",
		GraphID:       "g-fd",
		Revision:      "r1",
		DomainFacts: []spec.DomainFact{
			{ID: "f1", Content: "integer arithmetic"},
		},
		Nodes: []spec.Node{
			{
				ID:         "goal-1",
				Type:       spec.NodeCompositeGoal,
				Statement:  "Parent goal",
				Guarantees: []string{"g_parent"},
				FactRefs:   []string{"f1"},
			},
			{
				ID:            "leaf-1",
				Type:          spec.NodeFormalLeaf,
				ParentID:      "goal-1",
				Statement:     "Leaf 1",
				Guarantees:    []string{"g1"},
				FactRefs:      []string{"f1"},
				RequiredCases: []string{"leaf-1/fixture_a"},
			},
			{
				ID:         "leaf-2",
				Type:       spec.NodeFormalLeaf,
				Statement:  "Leaf 2 (independent)",
				Guarantees: []string{"g2"},
			},
			{
				ID:        "iface-1",
				Type:      spec.NodeInterfaceContract,
				Statement: "Public Parse API",
				InterfaceCases: []spec.InterfaceCase{
					{ID: "iface-1/success", Category: "success", Summary: "valid input"},
					{ID: "iface-1/boundary", Category: "boundary", Summary: "max size"},
					{ID: "iface-1/error", Category: "error", Summary: "invalid syntax"},
				},
			},
			{
				ID:         "ui-1",
				Type:       spec.NodeUIBehavior,
				Statement:  "Approval banner",
				Platform:   "linux/amd64",
				Tolerances: "layout_px<=2",
				UIAssertions: []spec.UIAssertion{
					{ID: "ui-1/render", Kind: "rendering", Condition: "shows diff summary"},
				},
			},
		},
		Edges: []spec.DependencyEdge{
			{
				ID:         "e1",
				Name:       "provides_g1",
				ProviderID: "leaf-1",
				ConsumerID: "leaf-2",
				FactRefs:   []string{"f1"},
			},
		},
	}
}

func verifiedTier2Props() oath.IsolationProperties {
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

func makeDesignOutcome(ob DerivedObligation) *oath.VerifierOutcome {
	return &oath.VerifierOutcome{
		SchemaVersion:        oath.SchemaVersionVerifierOutcome,
		SubjectKind:          oath.SubjectKindDesign,
		Salt:                 "salt-v1",
		Purpose:              ob.ProtectedQueryType,
		EvidenceKind:         ob.CheckKind,
		ActualIsolationTier:  oath.Tier2,
		ActualIsolationProps: verifiedTier2Props(),
		IndependentObserver:  true,
		Complete:             true,
		ReplayStatus:         "replayed",
		DomainVerdict:        oath.VerdictPass,
		ExecutionError:       oath.NullExecutionError(),
		Design: &oath.DesignOutcomePayload{
			StatementID:           ob.StatementID,
			TargetDigest:          ob.TargetDigest,
			DomainDigest:          ob.DomainDigest,
			TransitiveDeps:        ob.TransitiveDeps,
			ObservedSolverVerdict: ob.ExpectedSolverVerdict,
		},
	}
}

func makeImplOutcome(checkKind, commit, platform string, cases []oath.ObservedCase) *oath.VerifierOutcome {
	for i := range cases {
		if cases[i].TerminalCount == 0 {
			cases[i].TerminalCount = 1
		}
	}
	return &oath.VerifierOutcome{
		SchemaVersion:        oath.SchemaVersionVerifierOutcome,
		SubjectKind:          oath.SubjectKindImplementation,
		Salt:                 "salt-v1",
		Purpose:              checkKind,
		EvidenceKind:         checkKind,
		Platform:             platform,
		ActualIsolationTier:  oath.Tier2,
		ActualIsolationProps: verifiedTier2Props(),
		IndependentObserver:  true,
		Complete:             true,
		DomainVerdict:        oath.VerdictPass,
		ExecutionError:       oath.NullExecutionError(),
		Implementation: &oath.ImplOutcomePayload{
			ProducingCommit: commit,
			ObservedCases:   cases,
		},
	}
}

func TestDeriveAndEvaluateProfileEvidence_R05_R06_R11_R15_R17(t *testing.T) {
	g := sampleFullGraph()
	obs, err := DeriveObligations(g)
	if err != nil {
		t.Fatalf("DeriveObligations failed: %v", err)
	}

	// Count derived obligations:
	// leaf-1: 4 design + 1 formal_fixtures
	// leaf-2: 4 design + 1 formal_fixtures
	// goal-1: 1 refinement
	// e1:     1 compatibility
	// iface-1: 1 blackbox_tests
	// ui-1:    1 ui_behavior
	// Total = 14
	if len(obs) != 14 {
		t.Fatalf("expected 14 derived obligations, got %d", len(obs))
	}

	var designOuts []*oath.VerifierOutcome
	for _, ob := range obs {
		if ob.SubjectKind == oath.SubjectKindDesign {
			designOuts = append(designOuts, makeDesignOutcome(ob))
		}
	}
	implOuts := []*oath.VerifierOutcome{
		makeImplOutcome(CheckFormalFixtures, "cand-1", "linux/amd64", []oath.ObservedCase{
			{ID: "leaf-1/fixture_a", Status: oath.CasePass, Independent: true},
			{ID: "leaf-2/fixture_ok", Status: oath.CasePass, Independent: true},
		}),
		makeImplOutcome(CheckBlackboxTests, "cand-1", "linux/amd64", []oath.ObservedCase{
			{ID: "iface-1/success", Leaf: "success", Status: oath.CasePass, Independent: true},
			{ID: "iface-1/boundary", Leaf: "boundary", Status: oath.CasePass, Independent: true},
			{ID: "iface-1/error", Leaf: "error", Status: oath.CasePass, Independent: true},
		}),
		makeImplOutcome(CheckUIBehavior, "cand-1", "linux/amd64", []oath.ObservedCase{
			{ID: "ui-1/render", Status: oath.CasePass, Independent: true},
		}),
	}

	// Full pass!
	eval, err := EvaluateProfileEvidence(obs, designOuts, implOuts, "cand-1")
	if err != nil {
		t.Fatalf("EvaluateProfileEvidence failed: %v", err)
	}
	if !eval.Passed || len(eval.OpenObligations) != 0 {
		t.Fatalf("expected full pass, got open=%+v", eval.OpenObligations)
	}
	if len(eval.ReusedDesignIDs) != 10 {
		t.Fatalf("expected 10 design obligations reused, got %d", len(eval.ReusedDesignIDs))
	}

	// R11 / R17: Code-only edit (cand-2) reuses valid design evidence while re-verifying impl at cand-2!
	evalOldImpl, err := EvaluateProfileEvidence(obs, designOuts, implOuts, "cand-2")
	if err != nil {
		t.Fatalf("EvaluateProfileEvidence cand-2 failed: %v", err)
	}
	if evalOldImpl.Passed {
		t.Fatalf("cand-2 must fail with stale impl outcomes from cand-1")
	}
	if len(evalOldImpl.ReusedDesignIDs) != 10 {
		t.Fatalf("valid design outcomes MUST be reused across code-only edit cand-2, got %d", len(evalOldImpl.ReusedDesignIDs))
	}

	// R15: Design proof succeeds, formal_fixtures missing for leaf-1 -> BLOCKS!
	implMissingFixture := []*oath.VerifierOutcome{
		makeImplOutcome(CheckFormalFixtures, "cand-1", "linux/amd64", []oath.ObservedCase{
			// leaf-1/fixture_a omitted!
			{ID: "leaf-2/fixture_ok", Status: oath.CasePass, Independent: true},
		}),
		implOuts[1],
		implOuts[2],
	}
	evalR15, err := EvaluateProfileEvidence(obs, designOuts, implMissingFixture, "cand-1")
	if err != nil {
		t.Fatalf("EvaluateProfileEvidence R15 failed: %v", err)
	}
	if evalR15.Passed || len(evalR15.OpenObligations) != 1 || evalR15.OpenObligations[0].ID != "leaf:leaf-1:formal_fixtures" {
		t.Fatalf("R15 must block strictly on missing formal_fixtures for leaf-1, got %+v", evalR15.OpenObligations)
	}

	// R06: Unrelated equivalence query submitted for conflict obligation -> BLOCKS!
	tamperedDesign := append([]*oath.VerifierOutcome(nil), designOuts...)
	first := *tamperedDesign[0]
	first.Purpose = "unrelated_equiv"
	tamperedDesign[0] = &first
	evalR06, err := EvaluateProfileEvidence(obs, tamperedDesign, implOuts, "cand-1")
	if err != nil {
		t.Fatalf("EvaluateProfileEvidence R06 failed: %v", err)
	}
	if evalR06.Passed {
		t.Fatalf("unrelated query purpose must never satisfy protected query type")
	}

	// R06: Uncheckable UI behavior (missing tolerances) stays OPEN!
	gUI := sampleFullGraph()
	gUI.Nodes[4].Tolerances = ""
	obsUI, err := DeriveObligations(gUI)
	if err != nil {
		t.Fatalf("DeriveObligations gUI failed: %v", err)
	}
	evalUI, err := EvaluateProfileEvidence(obsUI, designOuts, implOuts, "cand-1")
	if err != nil {
		t.Fatalf("EvaluateProfileEvidence gUI failed: %v", err)
	}
	if evalUI.Passed {
		t.Fatalf("uncheckable UI obligation must stay open and block")
	}
	foundUI := false
	for _, oo := range evalUI.OpenObligations {
		if oo.Kind == CheckUIBehavior {
			foundUI = true
		}
	}
	if !foundUI {
		t.Fatalf("expected ui_behavior in open obligations, got %+v", evalUI.OpenObligations)
	}
}

func TestNodeTypeChangeCannotDowngrade(t *testing.T) {
	oldG := sampleFullGraph()
	newG := sampleFullGraph()
	newG.Revision = "r2"
	// Attempt to downgrade leaf-1 from formal_leaf to ui_behavior!
	newG.Nodes[1].Type = spec.NodeUIBehavior
	_, err := DeriveObligationsWithPrior(oldG, newG)
	if err == nil {
		t.Fatalf("expected node type downgrade error")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAssuranceDowngrade {
		t.Fatalf("expected ReasonAssuranceDowngrade, got %v", err)
	}
	if !strings.Contains(ge.Message, "leaf-1") {
		t.Fatalf("expected leaf-1 in message: %v", ge.Message)
	}

	// P1-14: Incomparable swap interface_contract -> composite_goal drops blackbox_tests -> REJECTED!
	newG2 := sampleFullGraph()
	newG2.Revision = "r3"
	newG2.Nodes[3].Type = spec.NodeCompositeGoal // iface-1 -> composite_goal
	if _, err := DeriveObligationsWithPrior(oldG, newG2); err == nil {
		t.Fatalf("interface_contract -> composite_goal must be rejected")
	}

	// P1-14: Incomparable swap ui_behavior -> composite_goal drops ui_behavior -> REJECTED!
	newG3 := sampleFullGraph()
	newG3.Revision = "r4"
	newG3.Nodes[4].Type = spec.NodeCompositeGoal // ui-1 -> composite_goal
	if _, err := DeriveObligationsWithPrior(oldG, newG3); err == nil {
		t.Fatalf("ui_behavior -> composite_goal must be rejected")
	}
}

func TestFormalDesignAuditRegressions_P0_27_P1_14(t *testing.T) {
	g := sampleFullGraph()
	obs, err := DeriveObligations(g)
	if err != nil {
		t.Fatalf("DeriveObligations failed: %v", err)
	}
	var designOuts []*oath.VerifierOutcome
	for _, ob := range obs {
		if ob.SubjectKind == oath.SubjectKindDesign {
			designOuts = append(designOuts, makeDesignOutcome(ob))
		}
	}
	validImpl := func() []*oath.VerifierOutcome {
		return []*oath.VerifierOutcome{
			makeImplOutcome(CheckFormalFixtures, "cand-1", "linux/amd64", []oath.ObservedCase{
				{ID: "leaf-1/fixture_a", Status: oath.CasePass, Independent: true, TerminalCount: 1},
				{ID: "leaf-2/fixture_ok", Status: oath.CasePass, Independent: true, TerminalCount: 1},
			}),
			makeImplOutcome(CheckBlackboxTests, "cand-1", "linux/amd64", []oath.ObservedCase{
				{ID: "iface-1/success", Leaf: "success", Status: oath.CasePass, Independent: true, TerminalCount: 1},
				{ID: "iface-1/boundary", Leaf: "boundary", Status: oath.CasePass, Independent: true, TerminalCount: 1},
				{ID: "iface-1/error", Leaf: "error", Status: oath.CasePass, Independent: true, TerminalCount: 1},
			}),
			makeImplOutcome(CheckUIBehavior, "cand-1", "linux/amd64", []oath.ObservedCase{
				{ID: "ui-1/render", Status: oath.CasePass, Independent: true, TerminalCount: 1},
			}),
		}
	}

	// 1. ExpectedSalt mismatch rejected.
	pol := DefaultEvaluationPolicy()
	pol.ExpectedSalt = "expected-salt-xyz"
	if ev, err := EvaluateProfileEvidenceWithPolicy(obs, designOuts, validImpl(), "cand-1", pol); err != nil || ev.Passed {
		t.Fatalf("salt mismatch must fail closed: ev=%+v err=%v", ev, err)
	}

	// 2. Incomplete, non-independent observer, Tier0, unreplayed design outcomes rejected.
	for name, mutate := range map[string]func(*oath.VerifierOutcome){
		"incomplete":   func(o *oath.VerifierOutcome) { o.Complete = false },
		"non_indep":    func(o *oath.VerifierOutcome) { o.IndependentObserver = false },
		"tier0":        func(o *oath.VerifierOutcome) { o.ActualIsolationTier = oath.Tier0 },
		"unreplayed":   func(o *oath.VerifierOutcome) { o.ReplayStatus = "unreplayed" },
		"bad_axiom":    func(o *oath.VerifierOutcome) { o.ObservedAxioms = []string{"EvilAxiom"} },
		"bad_assume":   func(o *oath.VerifierOutcome) { o.ObservedAssumptions = []string{"HiddenAssume"} },
	} {
		badDesign := append([]*oath.VerifierOutcome(nil), designOuts...)
		cp := *badDesign[0]
		mutate(&cp)
		badDesign[0] = &cp
		if ev, err := EvaluateProfileEvidence(obs, badDesign, validImpl(), "cand-1"); err != nil || ev.Passed {
			t.Fatalf("case %s must fail closed: ev=%+v err=%v", name, ev, err)
		}
	}

	// 3. Duplicate ObservedCase IDs (fail then pass) rejected.
	dupImpl := validImpl()
	dupImpl[0].Implementation.ObservedCases = []oath.ObservedCase{
		{ID: "leaf-1/fixture_a", Status: oath.CaseFail, Independent: true, TerminalCount: 1},
		{ID: "leaf-1/fixture_a", Status: oath.CasePass, Independent: true, TerminalCount: 1},
		{ID: "leaf-2/fixture_ok", Status: oath.CasePass, Independent: true, TerminalCount: 1},
	}
	if ev, err := EvaluateProfileEvidence(obs, designOuts, dupImpl, "cand-1"); err != nil || ev.Passed {
		t.Fatalf("duplicate ObservedCase IDs must fail closed: ev=%+v err=%v", ev, err)
	}

	// 4. TerminalCount != 1 rejected.
	badTC := validImpl()
	badTC[0].Implementation.ObservedCases[0].TerminalCount = 2
	if ev, err := EvaluateProfileEvidence(obs, designOuts, badTC, "cand-1"); err != nil || ev.Passed {
		t.Fatalf("TerminalCount != 1 must fail closed: ev=%+v err=%v", ev, err)
	}

	// 5. Independent: false on formal_fixtures and ui_behavior rejected.
	nonIndepFix := validImpl()
	nonIndepFix[0].Implementation.ObservedCases[0].Independent = false
	if ev, err := EvaluateProfileEvidence(obs, designOuts, nonIndepFix, "cand-1"); err != nil || ev.Passed {
		t.Fatalf("non-independent formal_fixtures case must fail closed: ev=%+v err=%v", ev, err)
	}
	nonIndepUI := validImpl()
	nonIndepUI[2].Implementation.ObservedCases[0].Independent = false
	if ev, err := EvaluateProfileEvidence(obs, designOuts, nonIndepUI, "cand-1"); err != nil || ev.Passed {
		t.Fatalf("non-independent ui_behavior case must fail closed: ev=%+v err=%v", ev, err)
	}

	// 6. Prefix collision leaf-10/unrelated must NOT satisfy leaf-1 (and iface-10 must NOT satisfy iface-1).
	gPrefix := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     "p",
		GraphID:       "g",
		Revision:      "r1",
		Nodes: []spec.Node{
			{ID: "leaf-1", Type: spec.NodeFormalLeaf, Statement: "leaf one"},
		},
	}
	obsP, err := DeriveObligations(gPrefix)
	if err != nil {
		t.Fatal(err)
	}
	var designP []*oath.VerifierOutcome
	for _, ob := range obsP {
		if ob.SubjectKind == oath.SubjectKindDesign {
			designP = append(designP, makeDesignOutcome(ob))
		}
	}
	implP := []*oath.VerifierOutcome{
		makeImplOutcome(CheckFormalFixtures, "cand-1", "linux/amd64", []oath.ObservedCase{
			{ID: "leaf-10/unrelated", Status: oath.CasePass, Independent: true, TerminalCount: 1},
		}),
	}
	if ev, err := EvaluateProfileEvidence(obsP, designP, implP, "cand-1"); err != nil || ev.Passed {
		t.Fatalf("leaf-10/unrelated must NOT satisfy leaf-1: ev=%+v err=%v", ev, err)
	}

	// 7. Single combined blackbox test iface-1/success_boundary_error must NOT satisfy all 3 categories.
	gIface := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     "p",
		GraphID:       "g",
		Revision:      "r1",
		Nodes: []spec.Node{
			{ID: "iface-1", Type: spec.NodeInterfaceContract, Statement: "api"},
		},
	}
	obsI, err := DeriveObligations(gIface)
	if err != nil {
		t.Fatal(err)
	}
	implI := []*oath.VerifierOutcome{
		makeImplOutcome(CheckBlackboxTests, "cand-1", "linux/amd64", []oath.ObservedCase{
			{ID: "iface-1/success_boundary_error", Leaf: "success_boundary_error", Status: oath.CasePass, Independent: true, TerminalCount: 1},
		}),
	}
	if ev, err := EvaluateProfileEvidence(obsI, nil, implI, "cand-1"); err != nil || ev.Passed {
		t.Fatalf("combined single test must NOT satisfy all 3 interface categories: ev=%+v err=%v", ev, err)
	}

	// 8. P1-14: Mutating unrelated non-global fact f1 MUST NOT change leaf-2's DomainDigest!
	g2 := sampleFullGraph()
	g2.Revision = "r2"
	g2.DomainFacts[0].Content = "int128 arithmetic" // f1 changes; leaf-2 does not reference f1!
	obs2, err := DeriveObligations(g2)
	if err != nil {
		t.Fatal(err)
	}
	var d1, d2 string
	for _, o := range obs {
		if o.ID == "leaf:leaf-2:conflict" {
			d1 = o.DomainDigest
		}
	}
	for _, o := range obs2 {
		if o.ID == "leaf:leaf-2:conflict" {
			d2 = o.DomainDigest
		}
	}
	if d1 == "" || d1 != d2 {
		t.Fatalf("R17: unrelated fact f1 change must NOT change leaf-2 DomainDigest (%s vs %s)", d1, d2)
	}

	// 9. P1-R2-03: Removing a MutualDependencyGroup (making ob.TransitiveDeps empty while
	// stale design outcome still carries mutual_group:M1) MUST reject the stale design outcome!
	gMutualOld := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     "p",
		GraphID:       "g",
		Revision:      "r1",
		Nodes: []spec.Node{
			{ID: "leaf-m1", Type: spec.NodeFormalLeaf, Statement: "m1"},
			{ID: "leaf-m2", Type: spec.NodeFormalLeaf, Statement: "m2"},
		},
		MutualGroups: []spec.MutualDependencyGroup{
			{ID: "M1", NodeIDs: []string{"leaf-m1", "leaf-m2"}, CompositionRule: "induct", Justification: "mutual"},
		},
	}
	gMutualNew := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     "p",
		GraphID:       "g",
		Revision:      "r2",
		Nodes: []spec.Node{
			{ID: "leaf-m1", Type: spec.NodeFormalLeaf, Statement: "m1"},
			{ID: "leaf-m2", Type: spec.NodeFormalLeaf, Statement: "m2"},
		},
	}
	obsOldM, err := DeriveObligations(gMutualOld)
	if err != nil {
		t.Fatal(err)
	}
	obsNewM, err := DeriveObligations(gMutualNew)
	if err != nil {
		t.Fatal(err)
	}
	var staleDesignM []*oath.VerifierOutcome
	for _, ob := range obsOldM {
		if ob.SubjectKind == oath.SubjectKindDesign {
			staleDesignM = append(staleDesignM, makeDesignOutcome(ob))
		}
	}
	implNewM := []*oath.VerifierOutcome{
		makeImplOutcome(CheckFormalFixtures, "cand-1", "linux/amd64", []oath.ObservedCase{
			{ID: "leaf-m1/fx", Status: oath.CasePass, Independent: true, TerminalCount: 1},
			{ID: "leaf-m2/fx", Status: oath.CasePass, Independent: true, TerminalCount: 1},
		}),
	}
	if ev, err := EvaluateProfileEvidence(obsNewM, staleDesignM, implNewM, "cand-1"); err != nil || ev.Passed {
		t.Fatalf("P1-R2-03: removing MutualDependencyGroup must reject stale design outcome with non-empty TransitiveDeps: ev=%+v err=%v", ev, err)
	}

	// 10. ExpectedSolverVerdict enforcement: wrong or missing ObservedSolverVerdict MUST fail!
	var wrongVerdictDesign []*oath.VerifierOutcome
	for _, ob := range obs {
		if ob.SubjectKind == oath.SubjectKindDesign {
			out := makeDesignOutcome(ob)
			if ob.CheckKind == CheckPremiseSAT {
				out.Design.ObservedSolverVerdict = "unsat" // expects "sat"
			}
			wrongVerdictDesign = append(wrongVerdictDesign, out)
		}
	}
	if ev, err := EvaluateProfileEvidence(obs, wrongVerdictDesign, validImpl(), "cand-1"); err != nil || ev.Passed {
		t.Fatalf("ExpectedSolverVerdict mismatch (unsat vs sat) must reject design outcome: ev=%+v err=%v", ev, err)
	}
	var missingVerdictDesign []*oath.VerifierOutcome
	for _, ob := range obs {
		if ob.SubjectKind == oath.SubjectKindDesign {
			out := makeDesignOutcome(ob)
			if ob.CheckKind == CheckConflict {
				out.Design.ObservedSolverVerdict = "" // missing verdict
			}
			missingVerdictDesign = append(missingVerdictDesign, out)
		}
	}
	if ev, err := EvaluateProfileEvidence(obs, missingVerdictDesign, validImpl(), "cand-1"); err != nil || ev.Passed {
		t.Fatalf("missing ObservedSolverVerdict must reject design outcome: ev=%+v err=%v", ev, err)
	}
}
