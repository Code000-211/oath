package formaldesign

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
)

// Check kind constants derived from contract graphs (docs/SPEC.md §4, R05, R06, R15, R16).
const (
	CheckConflict        = "conflict"
	CheckInvariant       = "invariant"
	CheckAmbiguity       = "ambiguity"
	CheckPremiseSAT      = "premise_sat"
	CheckFormalFixtures  = "formal_fixtures"
	CheckRefinement      = "refinement"
	CheckCompatibility   = "compatibility"
	CheckBlackboxTests   = "blackbox_tests"
	CheckUIBehavior      = "ui_behavior"
)

// nodeTypeDepth ranks required check depth so changing a node type can NEVER downgrade it.
var nodeTypeDepth = map[spec.NodeType]int{
	spec.NodeFormalLeaf:        4, // 4 formal design checks + formal_fixtures impl
	spec.NodeCompositeGoal:     3, // refinement over child guarantees & domain assumptions
	spec.NodeInterfaceContract: 2, // blackbox_tests (success, boundary, error)
	spec.NodeUIBehavior:        1, // observable UI assertions w/ platform & tolerances
}

// DerivedObligation is one typed check lowered from a spec.ContractGraph.
type DerivedObligation struct {
	ID                  string           `json:"id"`
	StatementID         string           `json:"statement_id"`
	NodeID              string           `json:"node_id,omitempty"`
	EdgeID              string           `json:"edge_id,omitempty"`
	NodeType            spec.NodeType    `json:"node_type,omitempty"`
	CheckKind           string           `json:"check_kind"`
	SubjectKind         oath.SubjectKind `json:"subject_kind"`
	ProtectedQueryType  string           `json:"protected_query_type,omitempty"`
	ExpectedSolverVerdict string         `json:"expected_solver_verdict,omitempty"`
	FormulaExpression   string           `json:"formula_expression,omitempty"`
	TargetDigest        string           `json:"target_digest"`
	DomainDigest        string           `json:"domain_digest"`
	TransitiveDeps      []string         `json:"transitive_deps,omitempty"`
	RequiredCases       []string         `json:"required_cases,omitempty"`
	RequiredCategories  []string         `json:"required_categories,omitempty"`
	NonFormalChildren   []string         `json:"non_formal_children,omitempty"`
	Platform            string           `json:"platform,omitempty"`
	Tolerances          string           `json:"tolerances,omitempty"`
	Uncheckable         bool             `json:"uncheckable,omitempty"`
	Mandatory           bool             `json:"mandatory"`
}

// ProfileEvaluation captures the deterministic evaluation of derived obligations against evidence.
type ProfileEvaluation struct {
	Passed           bool                     `json:"passed"`
	CandidateCommit  string                   `json:"candidate_commit"`
	ReusedDesignIDs  []string                 `json:"reused_design_ids,omitempty"`
	VerifiedImplIDs  []string                 `json:"verified_impl_ids,omitempty"`
	OpenObligations  []oath.OpenObligation    `json:"open_obligations,omitempty"`
	Findings         []oath.DiagnosticFinding `json:"findings,omitempty"`
}

// DeriveObligations lowers a validated ContractGraph into typed core obligations
// (R05, R06, R15, R16, R17).
func DeriveObligations(graph *spec.ContractGraph) ([]DerivedObligation, error) {
	if err := spec.ValidateGraph(graph); err != nil {
		return nil, err
	}

	domainDigest, err := computeDomainDigest(graph)
	if err != nil {
		return nil, err
	}

	nodesByID := make(map[string]spec.Node, len(graph.Nodes))
	childrenByParent := make(map[string][]spec.Node)
	for _, n := range graph.Nodes {
		nodesByID[n.ID] = n
		if n.ParentID != "" {
			childrenByParent[n.ParentID] = append(childrenByParent[n.ParentID], n)
		}
	}

	var obligations []DerivedObligation

	// Process nodes in deterministic sorted order.
	nodeIDs := make([]string, 0, len(nodesByID))
	for id := range nodesByID {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	for _, id := range nodeIDs {
		n := nodesByID[id]
		targetDigest, err := spec.ComputeNodeDigest(n)
		if err != nil {
			return nil, err
		}
		deps := collectNodeDeps(n, graph)

		switch n.Type {
		case spec.NodeFormalLeaf:
			// 4 separate design obligations with protected query type & expected solver verdict.
			formalSpecs := []struct {
				kind     string
				expected string
			}{
				{CheckConflict, "unsat"},
				{CheckInvariant, "unsat"},
				{CheckAmbiguity, "sat"},
				{CheckPremiseSAT, "sat"},
			}
			for _, fs := range formalSpecs {
				obID := fmt.Sprintf("leaf:%s:%s", n.ID, fs.kind)
				obligations = append(obligations, DerivedObligation{
					ID:                    obID,
					StatementID:           obID,
					NodeID:                n.ID,
					NodeType:              n.Type,
					CheckKind:             fs.kind,
					SubjectKind:           oath.SubjectKindDesign,
					ProtectedQueryType:    fs.kind,
					ExpectedSolverVerdict: fs.expected,
					TargetDigest:          targetDigest,
					DomainDigest:          domainDigest,
					TransitiveDeps:        append([]string(nil), deps...),
					Mandatory:             true,
				})
			}
			// 1 separate implementation obligation: formal_fixtures on C (R15).
			reqCases := append([]string(nil), n.RequiredCases...)
			sort.Strings(reqCases)
			fixID := fmt.Sprintf("leaf:%s:%s", n.ID, CheckFormalFixtures)
			obligations = append(obligations, DerivedObligation{
				ID:            fixID,
				StatementID:   fixID,
				NodeID:        n.ID,
				NodeType:      n.Type,
				CheckKind:     CheckFormalFixtures,
				SubjectKind:   oath.SubjectKindImplementation,
				TargetDigest:  targetDigest,
				DomainDigest:  domainDigest,
				RequiredCases: reqCases,
				Mandatory:     true,
			})

		case spec.NodeCompositeGoal:
			children := childrenByParent[n.ID]
			sort.Slice(children, func(i, j int) bool { return children[i].ID < children[j].ID })
			refDeps := append([]string(nil), deps...)
			var nonFormal []string
			childGuarantees := make([]string, 0, len(children))
			for _, ch := range children {
				refDeps = append(refDeps, "child:"+ch.ID)
				if ch.Type != spec.NodeFormalLeaf && ch.Type != spec.NodeCompositeGoal {
					nonFormal = append(nonFormal, ch.ID)
				}
				childGuarantees = append(childGuarantees, fmt.Sprintf("guarantee(%s)", ch.ID))
			}
			sort.Strings(refDeps)
			refTarget, err := receipt.SHA256Canonical(struct {
				Parent   spec.Node   `json:"parent"`
				Children []spec.Node `json:"children"`
			}{
				Parent:   n,
				Children: children,
			})
			if err != nil {
				return nil, err
			}
			expr := fmt.Sprintf("(domain_assumptions ∧ %s) => parent_guarantee(%s)", strings.Join(childGuarantees, " ∧ "), n.ID)
			if len(childGuarantees) == 0 {
				expr = fmt.Sprintf("domain_assumptions => parent_guarantee(%s)", n.ID)
			}
			obID := fmt.Sprintf("goal:%s:%s", n.ID, CheckRefinement)
			obligations = append(obligations, DerivedObligation{
				ID:                    obID,
				StatementID:           obID,
				NodeID:                n.ID,
				NodeType:              n.Type,
				CheckKind:             CheckRefinement,
				SubjectKind:           oath.SubjectKindDesign,
				ProtectedQueryType:    CheckRefinement,
				ExpectedSolverVerdict: "unsat",
				FormulaExpression:     expr,
				TargetDigest:          refTarget,
				DomainDigest:          domainDigest,
				TransitiveDeps:        refDeps,
				NonFormalChildren:     nonFormal,
				Mandatory:             true,
			})

		case spec.NodeInterfaceContract:
			reqCases := make([]string, 0, len(n.InterfaceCases)+len(n.RequiredCases))
			catSet := make(map[string]bool)
			for _, ic := range n.InterfaceCases {
				reqCases = append(reqCases, ic.ID)
				catSet[ic.Category] = true
			}
			reqCases = append(reqCases, n.RequiredCases...)
			sort.Strings(reqCases)
			// Interface contracts always require success, boundary, and error coverage (R06).
			reqCats := []string{"boundary", "error", "success"}
			for cat := range catSet {
				found := false
				for _, existing := range reqCats {
					if existing == cat {
						found = true
						break
					}
				}
				if !found {
					reqCats = append(reqCats, cat)
				}
			}
			sort.Strings(reqCats)
			obID := fmt.Sprintf("iface:%s:%s", n.ID, CheckBlackboxTests)
			obligations = append(obligations, DerivedObligation{
				ID:                 obID,
				StatementID:        obID,
				NodeID:             n.ID,
				NodeType:           n.Type,
				CheckKind:          CheckBlackboxTests,
				SubjectKind:        oath.SubjectKindImplementation,
				TargetDigest:       targetDigest,
				DomainDigest:       domainDigest,
				RequiredCases:      dedupSorted(reqCases),
				RequiredCategories: reqCats,
				Mandatory:          true,
			})

		case spec.NodeUIBehavior:
			reqCases := make([]string, 0, len(n.UIAssertions)+len(n.RequiredCases))
			for _, ua := range n.UIAssertions {
				reqCases = append(reqCases, ua.ID)
			}
			reqCases = append(reqCases, n.RequiredCases...)
			uncheckable := n.Uncheckable ||
				len(n.UIAssertions) == 0 ||
				strings.TrimSpace(n.Platform) == "" ||
				strings.TrimSpace(n.Tolerances) == ""
			obID := fmt.Sprintf("ui:%s:%s", n.ID, CheckUIBehavior)
			obligations = append(obligations, DerivedObligation{
				ID:            obID,
				StatementID:   obID,
				NodeID:        n.ID,
				NodeType:      n.Type,
				CheckKind:     CheckUIBehavior,
				SubjectKind:   oath.SubjectKindImplementation,
				TargetDigest:  targetDigest,
				DomainDigest:  domainDigest,
				RequiredCases: dedupSorted(reqCases),
				Platform:      strings.TrimSpace(n.Platform),
				Tolerances:    strings.TrimSpace(n.Tolerances),
				Uncheckable:   uncheckable,
				Mandatory:     true,
			})

		default:
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unknown node type %q for node %q", n.Type, n.ID), false, nil)
		}
	}

	// Process dependency edges in deterministic sorted order.
	edges := append([]spec.DependencyEdge(nil), graph.Edges...)
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
	for _, e := range edges {
		prov := nodesByID[e.ProviderID]
		cons := nodesByID[e.ConsumerID]
		edgeTarget, err := receipt.SHA256Canonical(struct {
			Edge     spec.DependencyEdge `json:"edge"`
			Provider spec.Node           `json:"provider"`
			Consumer spec.Node           `json:"consumer"`
		}{
			Edge:     e,
			Provider: prov,
			Consumer: cons,
		})
		if err != nil {
			return nil, err
		}
		deps := []string{"provider:" + e.ProviderID, "consumer:" + e.ConsumerID, "edge:" + e.ID}
		for _, fr := range e.FactRefs {
			deps = append(deps, "fact:"+fr)
		}
		for _, dr := range e.DefinitionRefs {
			deps = append(deps, "def:"+dr)
		}
		sort.Strings(deps)
		expr := fmt.Sprintf("(provider_guarantee(%s) ∧ shared_conditions(%s)) => consumer_assumption(%s)", e.ProviderID, e.ID, e.ConsumerID)
		obID := fmt.Sprintf("edge:%s:%s", e.ID, CheckCompatibility)
		obligations = append(obligations, DerivedObligation{
			ID:                    obID,
			StatementID:           obID,
			EdgeID:                e.ID,
			CheckKind:             CheckCompatibility,
			SubjectKind:           oath.SubjectKindDesign,
			ProtectedQueryType:    CheckCompatibility,
			ExpectedSolverVerdict: "unsat",
			FormulaExpression:     expr,
			TargetDigest:          edgeTarget,
			DomainDigest:          domainDigest,
			TransitiveDeps:        dedupSorted(deps),
			Mandatory:             true,
		})
	}

	return obligations, nil
}

// DeriveObligationsWithPrior enforces that changing a node's type NEVER downgrades
// required check depth relative to priorGraph before deriving newGraph's obligations.
func DeriveObligationsWithPrior(priorGraph, newGraph *spec.ContractGraph) ([]DerivedObligation, error) {
	if priorGraph != nil {
		if err := VerifyNodeTypeChangeSafety(priorGraph, newGraph); err != nil {
			return nil, err
		}
	}
	return DeriveObligations(newGraph)
}

// VerifyNodeTypeChangeSafety rejects any node-type change that reduces required check depth.
func VerifyNodeTypeChangeSafety(priorGraph, newGraph *spec.ContractGraph) error {
	if err := spec.ValidateGraph(priorGraph); err != nil {
		return err
	}
	if err := spec.ValidateGraph(newGraph); err != nil {
		return err
	}
	oldTypes := make(map[string]spec.NodeType, len(priorGraph.Nodes))
	for _, n := range priorGraph.Nodes {
		oldTypes[n.ID] = n.Type
	}
	for _, n := range newGraph.Nodes {
		oldT, existed := oldTypes[n.ID]
		if !existed || oldT == n.Type {
			continue
		}
		if nodeTypeDepth[n.Type] < nodeTypeDepth[oldT] {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonAssuranceDowngrade,
				fmt.Sprintf("node %q type change %q -> %q would downgrade required check depth", n.ID, oldT, n.Type),
				false,
				nil,
			)
		}
	}
	return nil
}

// EvaluateProfileEvidence enforces every derived obligation independently (R06, R11, R15, R17):
//   - Reuses valid decoupled design outcomes across code-only edits (subject_kind == "design")
//   - Requires exact candCommit correspondence on implementation outcomes (subject_kind == "implementation")
//   - Rejects unrelated equivalence queries, missing check kinds, untested UI behaviors,
//     and missing formal_fixtures leaves even when every other check passes.
func EvaluateProfileEvidence(
	obligations []DerivedObligation,
	designOutcomes []*oath.VerifierOutcome,
	implOutcomes []*oath.VerifierOutcome,
	candCommit string,
) (*ProfileEvaluation, error) {
	if len(obligations) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonZeroTestSuite, "profile obligations must not be empty", false, nil)
	}
	if strings.TrimSpace(candCommit) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "candidate commit must not be empty", false, nil)
	}

	eval := &ProfileEvaluation{
		CandidateCommit: candCommit,
	}

	// Index design outcomes by StatementID.
	designByStmt := make(map[string][]*oath.VerifierOutcome)
	for _, out := range designOutcomes {
		if out == nil || out.SubjectKind != oath.SubjectKindDesign || out.Design == nil || out.Implementation != nil {
			continue
		}
		designByStmt[out.Design.StatementID] = append(designByStmt[out.Design.StatementID], out)
	}

	// Index implementation outcomes by EvidenceKind.
	implByKind := make(map[string][]*oath.VerifierOutcome)
	for _, out := range implOutcomes {
		if out == nil || out.SubjectKind != oath.SubjectKindImplementation || out.Implementation == nil || out.Design != nil {
			continue
		}
		implByKind[out.EvidenceKind] = append(implByKind[out.EvidenceKind], out)
	}

	for _, ob := range obligations {
		if !ob.Mandatory {
			continue
		}

		switch ob.SubjectKind {
		case oath.SubjectKindDesign:
			candidates := designByStmt[ob.StatementID]
			matched := false
			var failReason string
			for _, out := range candidates {
				if err := validateDesignOutcome(ob, out); err == nil {
					matched = true
					break
				} else {
					failReason = err.Error()
				}
			}
			if matched {
				eval.ReusedDesignIDs = append(eval.ReusedDesignIDs, ob.ID)
			} else {
				rc := oath.ReasonRequiredCaseMissing
				if failReason != "" && strings.Contains(failReason, "query") {
					rc = oath.ReasonSubjectKindMismatch
				}
				if failReason == "" {
					failReason = fmt.Sprintf("missing valid design outcome for check_kind %q", ob.CheckKind)
				}
				eval.OpenObligations = append(eval.OpenObligations, oath.OpenObligation{
					ID:         ob.ID,
					Kind:       ob.CheckKind,
					ReasonCode: rc,
					Detail:     failReason,
				})
				eval.Findings = append(eval.Findings, oath.DiagnosticFinding{
					ReasonCode: rc,
					CaseID:     ob.ID,
				})
			}

		case oath.SubjectKindImplementation:
			if ob.Uncheckable {
				detail := fmt.Sprintf("mandatory %s obligation %q is uncheckable (requires platform, tolerances, and observable assertions)", ob.CheckKind, ob.ID)
				eval.OpenObligations = append(eval.OpenObligations, oath.OpenObligation{
					ID:         ob.ID,
					Kind:       ob.CheckKind,
					ReasonCode: oath.ReasonIncompleteExecution,
					Detail:     detail,
				})
				eval.Findings = append(eval.Findings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonIncompleteExecution,
					CaseID:     ob.ID,
				})
				continue
			}
			candidates := implByKind[ob.CheckKind]
			matched := false
			lastReason := fmt.Sprintf("missing implementation outcome (%s) at commit %s", ob.CheckKind, candCommit)
			for _, out := range candidates {
				if err := validateImplOutcome(ob, out, candCommit); err == nil {
					matched = true
					break
				} else {
					lastReason = err.Error()
				}
			}
			if matched {
				eval.VerifiedImplIDs = append(eval.VerifiedImplIDs, ob.ID)
			} else {
				rc := oath.ReasonRequiredCaseMissing
				if strings.Contains(lastReason, "failed") {
					rc = oath.ReasonRequiredCaseFailed
				} else if strings.Contains(lastReason, "skipped") {
					rc = oath.ReasonRequiredCaseSkipped
				}
				eval.OpenObligations = append(eval.OpenObligations, oath.OpenObligation{
					ID:         ob.ID,
					Kind:       ob.CheckKind,
					ReasonCode: rc,
					Detail:     lastReason,
				})
				eval.Findings = append(eval.Findings, oath.DiagnosticFinding{
					ReasonCode: rc,
					CaseID:     ob.ID,
				})
			}

		default:
			eval.OpenObligations = append(eval.OpenObligations, oath.OpenObligation{
				ID:         ob.ID,
				Kind:       ob.CheckKind,
				ReasonCode: oath.ReasonSubjectKindMismatch,
				Detail:     fmt.Sprintf("unknown subject_kind %q", ob.SubjectKind),
			})
		}
	}

	sort.Strings(eval.ReusedDesignIDs)
	sort.Strings(eval.VerifiedImplIDs)
	eval.Passed = len(eval.OpenObligations) == 0
	return eval, nil
}

func validateDesignOutcome(ob DerivedObligation, out *oath.VerifierOutcome) error {
	if out.DomainVerdict != oath.VerdictPass {
		return fmt.Errorf("design outcome verdict %q != pass", out.DomainVerdict)
	}
	if !out.ExecutionError.IsExplicitNull() {
		return fmt.Errorf("design outcome execution_error must be explicit null")
	}
	if strings.TrimSpace(out.Salt) == "" {
		return fmt.Errorf("design outcome missing salt")
	}
	if out.EvidenceKind != ob.CheckKind {
		return fmt.Errorf("unrelated query evidence_kind %q != required %q", out.EvidenceKind, ob.CheckKind)
	}
	// Reject unrelated equivalence query or mismatched protected query type (R06).
	if ob.ProtectedQueryType != "" && out.Purpose != ob.ProtectedQueryType {
		return fmt.Errorf("unrelated query purpose %q != protected query_type %q", out.Purpose, ob.ProtectedQueryType)
	}
	if ob.TargetDigest != "" && out.Design.TargetDigest != ob.TargetDigest {
		return fmt.Errorf("design outcome target_digest stale or mismatched")
	}
	if ob.DomainDigest != "" && out.Design.DomainDigest != ob.DomainDigest {
		return fmt.Errorf("design outcome domain_digest stale or mismatched")
	}
	// Ensure transitive dependency list has not shifted.
	if len(ob.TransitiveDeps) > 0 {
		obsDeps := append([]string(nil), out.Design.TransitiveDeps...)
		sort.Strings(obsDeps)
		expDeps := append([]string(nil), ob.TransitiveDeps...)
		sort.Strings(expDeps)
		if strings.Join(obsDeps, "\x00") != strings.Join(expDeps, "\x00") {
			return fmt.Errorf("design outcome transitive_deps mismatch")
		}
	}
	return nil
}

func validateImplOutcome(ob DerivedObligation, out *oath.VerifierOutcome, candCommit string) error {
	if out.DomainVerdict != oath.VerdictPass {
		return fmt.Errorf("implementation outcome verdict %q != pass", out.DomainVerdict)
	}
	if !out.ExecutionError.IsExplicitNull() {
		return fmt.Errorf("implementation outcome execution_error must be explicit null")
	}
	if strings.TrimSpace(out.Salt) == "" {
		return fmt.Errorf("implementation outcome missing salt")
	}
	if out.Implementation.ProducingCommit != candCommit {
		return fmt.Errorf("implementation outcome producing_commit %q != candidate commit %q", out.Implementation.ProducingCommit, candCommit)
	}
	if ob.Platform != "" && out.Platform != ob.Platform {
		return fmt.Errorf("implementation outcome platform %q != required %q", out.Platform, ob.Platform)
	}

	// Map observed cases by ID.
	obsByID := make(map[string]oath.ObservedCase, len(out.Implementation.ObservedCases))
	var passedForNode int
	for _, oc := range out.Implementation.ObservedCases {
		obsByID[oc.ID] = oc
		if oc.Status == oath.CasePass && (ob.NodeID == "" || strings.HasPrefix(oc.ID, ob.NodeID+"/") || oc.ID == ob.NodeID || strings.Contains(oc.ID, ob.NodeID)) {
			passedForNode++
		}
	}

	// Verify every required case passed cleanly (zero skips, zero failures).
	for _, reqID := range ob.RequiredCases {
		oc, ok := obsByID[reqID]
		if !ok {
			return fmt.Errorf("missing required case %q for %s", reqID, ob.ID)
		}
		if oc.Status == oath.CaseSkip {
			return fmt.Errorf("required case %q skipped", reqID)
		}
		if oc.Status != oath.CasePass {
			return fmt.Errorf("required case %q failed with status %q", reqID, oc.Status)
		}
		if ob.CheckKind == CheckBlackboxTests && !oc.Independent {
			return fmt.Errorf("blackbox interface case %q lacks independent acceptance", reqID)
		}
	}

	// For interface contracts, verify all 3 categories (success, boundary, error) appear in case IDs/leaves.
	if ob.CheckKind == CheckBlackboxTests {
		for _, cat := range ob.RequiredCategories {
			found := false
			for _, oc := range out.Implementation.ObservedCases {
				if oc.Status == oath.CasePass && oc.Independent &&
					(strings.Contains(strings.ToLower(oc.ID), cat) || strings.Contains(strings.ToLower(oc.Leaf), cat)) {
					if ob.NodeID == "" || strings.Contains(oc.ID, ob.NodeID) || strings.Contains(oc.Test, ob.NodeID) {
						found = true
						break
					}
				}
			}
			if !found {
				return fmt.Errorf("missing independent passing %q blackbox case for %s", cat, ob.ID)
			}
		}
	}

	// For formal_fixtures, require explicit passing fixture for the leaf even if RequiredCases wasn't enumerated.
	if ob.CheckKind == CheckFormalFixtures && len(ob.RequiredCases) == 0 && passedForNode == 0 {
		return fmt.Errorf("missing passing formal_fixtures case for leaf %q", ob.NodeID)
	}

	return nil
}

func computeDomainDigest(g *spec.ContractGraph) (string, error) {
	return receipt.SHA256Canonical(struct {
		Facts       []spec.DomainFact `json:"facts"`
		Definitions map[string]string `json:"definitions"`
		Assumptions []string          `json:"global_assumptions"`
		Exclusions  []string          `json:"exclusions"`
	}{
		Facts:       g.DomainFacts,
		Definitions: g.Definitions,
		Assumptions: g.GlobalAssumptions,
		Exclusions:  g.Exclusions,
	})
}

func collectNodeDeps(n spec.Node, g *spec.ContractGraph) []string {
	var deps []string
	for _, fr := range n.FactRefs {
		deps = append(deps, "fact:"+fr)
	}
	for _, dr := range n.DefinitionRefs {
		deps = append(deps, "def:"+dr)
	}
	for _, mg := range g.MutualGroups {
		for _, nid := range mg.NodeIDs {
			if nid == n.ID {
				deps = append(deps, "mutual_group:"+mg.ID)
				break
			}
		}
	}
	return dedupSorted(deps)
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
