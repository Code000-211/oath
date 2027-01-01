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

func makeDesignOutcome(ob DerivedObligation) *oath.VerifierOutcome {
	return &oath.VerifierOutcome{
		SchemaVersion: oath.SchemaVersionVerifierOutcome,
		SubjectKind:   oath.SubjectKindDesign,
		Salt:          "salt-v1",
		Purpose:       ob.ProtectedQueryType,
		EvidenceKind:  ob.CheckKind,
		DomainVerdict: oath.VerdictPass,
		ExecutionError: oath.NullExecutionError(),
		Design: &oath.DesignOutcomePayload{
			StatementID:    ob.StatementID,
			TargetDigest:   ob.TargetDigest,
			DomainDigest:   ob.DomainDigest,
			TransitiveDeps: ob.TransitiveDeps,
		},
	}
}

func makeImplOutcome(checkKind, commit, platform string, cases []oath.ObservedCase) *oath.VerifierOutcome {
	return &oath.VerifierOutcome{
		SchemaVersion:  oath.SchemaVersionVerifierOutcome,
		SubjectKind:    oath.SubjectKindImplementation,
		Salt:           "salt-v1",
		Purpose:        checkKind,
		EvidenceKind:   checkKind,
		Platform:       platform,
		DomainVerdict:  oath.VerdictPass,
		ExecutionError: oath.NullExecutionError(),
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
}
