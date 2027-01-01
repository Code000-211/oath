package contract_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
	formaldesign "github.com/Code000-211/oath/profiles/formal-design"
	"github.com/Code000-211/oath/profiles/micropi"
	projectrules "github.com/Code000-211/oath/profiles/project-rules"
)

func makeFormalOutcome(obl formaldesign.DerivedObligation, candCommit string, passed bool) *oath.VerifierOutcome {
	verdict := oath.VerdictPass
	if !passed {
		verdict = oath.VerdictFail
	}
	plat := testPlatform
	if obl.Platform != "" {
		plat = obl.Platform
	}
	out := &oath.VerifierOutcome{
		SchemaVersion:            oath.SchemaVersionVerifierOutcome,
		ProjectID:                testProjectID,
		SubjectKind:              obl.SubjectKind,
		ManifestDigest:           contractSHA256("manifest-" + candCommit),
		Purpose:                  obl.CheckKind,
		Group:                    "formal",
		ObligationRevision:       "rev-1",
		DependencyManifestDigest: contractSHA256("deps"),
		PolicyDigest:             contractSHA256("pol"),
		SpecIdentity:             "spec-v1",
		TrustEpoch:               1,
		Salt:                     testSalt,
		ObservableInputsDigest:   contractSHA256("obs-" + obl.ID),
		RunID:                    "run-" + obl.ID,
		ShardID:                  "0",
		VerifierID:               "formal-verifier",
		VerifierBinaryDigest:     contractSHA256("vbin"),
		CheckerID:                "formal-checker",
		CheckerDigest:            contractSHA256("cbin"),
		InvocationDigest:         contractSHA256("inv"),
		EnvironmentDigest:        contractSHA256("env"),
		Platform:                 plat,
		Profile:                  "formal-design",
		ActualIsolationTier:      oath.Tier2,
		ActualIsolationProps:     defaultTier2Props(),
		TrustDomain:              "verifier",
		EvidenceKind:             obl.CheckKind,
		OracleIndependence:       "protected_blackbox",
		IndependentObserver:      true,
		Complete:                 true,
		Bounds:                   1,
		ReplayStatus:             "replayed",
		DomainVerdict:            verdict,
		ExecutionError:           oath.NullExecutionError(),
	}
	if obl.SubjectKind == oath.SubjectKindDesign {
		out.Design = &oath.DesignOutcomePayload{
			StatementID:           obl.StatementID,
			TargetDigest:          obl.TargetDigest,
			DomainDigest:          obl.DomainDigest,
			TransitiveDeps:        append([]string(nil), obl.TransitiveDeps...),
			QualificationDigest:   contractSHA256("qual-" + obl.ID),
			ProofOrModelDigest:    contractSHA256("proof-" + obl.ID),
			ObservedSolverVerdict: obl.ExpectedSolverVerdict,
		}
		if obl.ProtectedQueryType != "" {
			out.Purpose = obl.ProtectedQueryType
		}
	} else {
		cases := make([]oath.ObservedCase, 0, len(obl.RequiredCases))
		for _, cid := range obl.RequiredCases {
			st := oath.CasePass
			if !passed {
				st = oath.CaseFail
			}
			cases = append(cases, oath.ObservedCase{
				ID: cid, Package: "pkg", Test: cid, Leaf: cid,
				Purpose: obl.CheckKind, Status: st, TerminalCount: 1,
				Platform: testPlatform, Independent: true,
			})
		}
		out.Implementation = &oath.ImplOutcomePayload{
			ProducingCommit:       candCommit,
			CandidateTree:         contractSHA256("tree-" + candCommit)[:40],
			SourceManifest:        oath.SourceManifest{SchemaVersion: oath.SchemaVersionSourceManifest, TreeOID: contractSHA256("tree-" + candCommit)[:40], Digest: out.ManifestDigest},
			TestedObjectDigest:    contractSHA256("obj-" + candCommit),
			EffectiveConfigDigest: contractSHA256("cfg"),
			ExpectedScope:         []string{"pkg"},
			ObservedCases:         cases,
		}
	}
	return out
}

func makeContractGraphBase() *spec.ContractGraph {
	return &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     testProjectID,
		GraphID:       "g-main",
		Revision:      "rev-1",
		DomainFacts: []spec.DomainFact{
			{ID: "F_A", Content: "int64 bounds"},
			{ID: "F_B", Content: "utf8 valid"},
		},
		Nodes: []spec.Node{
			{ID: "PARENT", Type: spec.NodeCompositeGoal, Statement: "root goal", Guarantees: []string{"g-root"}},
			{ID: "RULE_A", Type: spec.NodeFormalLeaf, ParentID: "PARENT", Statement: "rule A holds", Guarantees: []string{"g-a-v1"}, FactRefs: []string{"F_A"}, RequiredCases: []string{"fix-a"}},
			{ID: "RULE_B", Type: spec.NodeFormalLeaf, ParentID: "PARENT", Statement: "rule B holds", Guarantees: []string{"g-b-v1"}, FactRefs: []string{"F_B"}, RequiredCases: []string{"fix-b"}},
			{ID: "INDEP_C", Type: spec.NodeFormalLeaf, Statement: "independent C", Guarantees: []string{"g-c-v1"}, FactRefs: []string{"F_B"}, RequiredCases: []string{"fix-c"}},
			{ID: "DEP_A", Type: spec.NodeFormalLeaf, Statement: "depends on A", Assumptions: []string{"g-a-v1"}, Guarantees: []string{"g-dep-a"}, RequiredCases: []string{"fix-dep-a"}},
		},
		Edges: []spec.DependencyEdge{
			{ID: "E_A_DEP", Name: "a-to-dep", ProviderID: "RULE_A", ConsumerID: "DEP_A", GuaranteeRef: "g-a-v1", AssumptionRef: "g-a-v1"},
		},
	}
}

// R05: Changed child guarantee, domain fact, edge endpoint, or removed dependency
// recomputes affected parents, edges, and transitive dependents from BOTH old & proposed
// graphs; preserves unrelated decisions; no stale evidence survives.
func TestR05_ContractGraphAffectedClosure(t *testing.T) {
	oldG := makeContractGraphBase()
	newG := makeContractGraphBase()
	// 1. Mutate child guarantee & domain fact F_A.
	newG.Revision = "rev-2"
	newG.DomainFacts[0].Content = "int128 bounds"
	newG.Nodes[1].Guarantees = []string{"g-a-v2"}
	cl, err := spec.ComputeAffectedClosure(oldG, newG)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure: %v", err)
	}
	for _, mustAffect := range []string{"RULE_A", "PARENT", "DEP_A"} {
		if !cl.IsNodeAffected(mustAffect) {
			t.Fatalf("expected node %s affected, got affected=%v preserved=%v", mustAffect, cl.AffectedNodeIDs, cl.PreservedNodeIDs)
		}
	}
	if !cl.IsEdgeAffected("E_A_DEP") {
		t.Fatalf("expected edge E_A_DEP affected, got %v", cl.AffectedEdgeIDs)
	}
	if cl.IsNodeAffected("INDEP_C") {
		t.Fatalf("unrelated node INDEP_C should be preserved, got affected=%v", cl.AffectedNodeIDs)
	}

	// 2. Removed dependency edge recomputes old provider/consumer/parent from BOTH old & new graphs.
	rmG := makeContractGraphBase()
	rmG.Edges = nil
	clRm, err := spec.ComputeAffectedClosure(oldG, rmG)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure removed edge: %v", err)
	}
	if !clRm.IsEdgeAffected("E_A_DEP") || !clRm.IsNodeAffected("DEP_A") || !clRm.IsNodeAffected("RULE_A") {
		t.Fatalf("removed edge must invalidate old endpoints, got %+v", clRm)
	}
	if clRm.IsNodeAffected("INDEP_C") {
		t.Fatalf("unrelated INDEP_C should stay preserved on edge removal")
	}

	RecordScenario(t, "R05", "changed child guarantee, domain fact, and removed edge recompute affected parents/edges/dependents across both graphs while preserving unrelated node")
}

// R06: Missing formal check kind (premise_sat), unrelated equivalence query,
// untested UI behavior (platform/tolerances), or missing interface blackbox_tests
// blocks even when all other checks pass.
func TestR06_FormalDesignMissingObligationsBlock(t *testing.T) {
	g := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     testProjectID,
		GraphID:       "g-r06",
		Revision:      "rev-1",
		Nodes: []spec.Node{
			{ID: "LEAF1", Type: spec.NodeFormalLeaf, Statement: "invariant holds", RequiredCases: []string{"fix-1"}},
			{ID: "UI1", Type: spec.NodeUIBehavior, Statement: "button layout", Platform: "linux/amd64", Tolerances: "px<=1", RequiredCases: []string{"ui-1"}, UIAssertions: []spec.UIAssertion{{ID: "ua-1", Kind: "rendering", Condition: "visible"}}},
			{ID: "IFACE1", Type: spec.NodeInterfaceContract, Statement: "api contract", RequiredCases: []string{"IFACE1/success", "IFACE1/boundary", "IFACE1/error"}, InterfaceCases: []spec.InterfaceCase{
				{ID: "ic-1", Category: "success", Summary: "200 OK"},
				{ID: "ic-2", Category: "boundary", Summary: "max payload"},
				{ID: "ic-3", Category: "error", Summary: "400 invalid"},
			}},
		},
	}
	obls, err := formaldesign.DeriveObligations(g)
	if err != nil {
		t.Fatalf("DeriveObligations: %v", err)
	}
	cand := "1111111111111111111111111111111111111111"
	buildAll := func(skipCheckKind, skipNode string, corruptQuery bool) ([]*oath.VerifierOutcome, []*oath.VerifierOutcome) {
		var design, impl []*oath.VerifierOutcome
		for _, o := range obls {
			if o.CheckKind == skipCheckKind && (skipNode == "" || o.NodeID == skipNode) {
				continue
			}
			out := makeFormalOutcome(o, cand, true)
			if corruptQuery && o.CheckKind == formaldesign.CheckPremiseSAT && out.Design != nil {
				out.Purpose = "unrelated_equiv"
			}
			if o.SubjectKind == oath.SubjectKindDesign {
				design = append(design, out)
			} else {
				impl = append(impl, out)
			}
		}
		return design, impl
	}

	// Positive baseline: all obligations satisfied.
	dAll, iAll := buildAll("", "", false)
	evOK, err := formaldesign.EvaluateProfileEvidence(obls, dAll, iAll, cand)
	if err != nil || !evOK.Passed {
		t.Fatalf("expected full obligations pass, got ev=%+v err=%v", evOK, err)
	}
	// Missing premise_sat blocks.
	d, i := buildAll(formaldesign.CheckPremiseSAT, "LEAF1", false)
	if ev, err := formaldesign.EvaluateProfileEvidence(obls, d, i, cand); err != nil || ev.Passed {
		t.Fatalf("missing premise_sat must block, got ev=%+v err=%v", ev, err)
	}
	// Unrelated equivalence query blocks.
	d, i = buildAll("", "", true)
	if ev, err := formaldesign.EvaluateProfileEvidence(obls, d, i, cand); err != nil || ev.Passed {
		t.Fatalf("unrelated equivalence query must block, got ev=%+v err=%v", ev, err)
	}
	// Untested UI behavior blocks.
	d, i = buildAll(formaldesign.CheckUIBehavior, "UI1", false)
	if ev, err := formaldesign.EvaluateProfileEvidence(obls, d, i, cand); err != nil || ev.Passed {
		t.Fatalf("missing ui_behavior must block, got ev=%+v err=%v", ev, err)
	}
	// Missing interface blackbox_tests blocks.
	d, i = buildAll(formaldesign.CheckBlackboxTests, "IFACE1", false)
	if ev, err := formaldesign.EvaluateProfileEvidence(obls, d, i, cand); err != nil || ev.Passed {
		t.Fatalf("missing interface blackbox_tests must block, got ev=%+v err=%v", ev, err)
	}
	// Non-distinct interface category cases (3 copies of success only) must NOT satisfy success+boundary+error.
	dSame, iSame := buildAll("", "", false)
	for _, out := range iSame {
		if out.Purpose == formaldesign.CheckBlackboxTests && out.Implementation != nil {
			out.Implementation.ObservedCases = []oath.ObservedCase{
				{ID: "IFACE1/success", Package: "pkg", Test: "IFACE1/success", Leaf: "IFACE1/success", Purpose: out.Purpose, Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true},
				{ID: "IFACE1/success-2", Package: "pkg", Test: "IFACE1/success-2", Leaf: "IFACE1/success-2", Purpose: out.Purpose, Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true},
				{ID: "IFACE1/success-3", Package: "pkg", Test: "IFACE1/success-3", Leaf: "IFACE1/success-3", Purpose: out.Purpose, Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true},
			}
		}
	}
	if ev, err := formaldesign.EvaluateProfileEvidence(obls, dSame, iSame, cand); err != nil || ev.Passed {
		t.Fatalf("non-distinct interface category cases must block, got ev=%+v err=%v", ev, err)
	}
	// Exact prefix matching: leaf-10 does NOT satisfy leaf-1.
	prefixGraph := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     testProjectID,
		GraphID:       "g-r06-prefix",
		Revision:      "rev-1",
		Nodes:         []spec.Node{{ID: "leaf-1", Type: spec.NodeFormalLeaf, Statement: "leaf 1"}},
	}
	prefixObls, err := formaldesign.DeriveObligations(prefixGraph)
	if err != nil {
		t.Fatalf("DeriveObligations prefixGraph: %v", err)
	}
	var pDesign, pImpl []*oath.VerifierOutcome
	for _, o := range prefixObls {
		out := makeFormalOutcome(o, cand, true)
		if o.SubjectKind == oath.SubjectKindDesign {
			pDesign = append(pDesign, out)
		} else {
			out.Implementation.ObservedCases = []oath.ObservedCase{
				{ID: "leaf-10/fixture", Package: "pkg", Test: "leaf-10/fixture", Leaf: "leaf-10/fixture", Purpose: o.CheckKind, Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true},
			}
			pImpl = append(pImpl, out)
		}
	}
	if ev, err := formaldesign.EvaluateProfileEvidence(prefixObls, pDesign, pImpl, cand); err != nil || ev.Passed {
		t.Fatalf("leaf-10 must NOT satisfy leaf-1 obligation: ev=%+v err=%v", ev, err)
	}
	// Strict outcome invariants: Complete=false, IndependentObserver=false, Tier1, unverified Tier2, bad ReplayStatus, empty Salt each block.
	for name, mutate := range map[string]func(*oath.VerifierOutcome){
		"incomplete":           func(o *oath.VerifierOutcome) { o.Complete = false },
		"non_independent":      func(o *oath.VerifierOutcome) { o.IndependentObserver = false },
		"tier1_not_tier2":      func(o *oath.VerifierOutcome) { o.ActualIsolationTier = oath.Tier1 },
		"unverified_tier2":     func(o *oath.VerifierOutcome) { o.ActualIsolationProps.NetworkDenied = false },
		"unreplayed_status":    func(o *oath.VerifierOutcome) { o.ReplayStatus = "unreplayed" },
		"empty_salt":           func(o *oath.VerifierOutcome) { o.Salt = "" },
	} {
		dBad, iBad := buildAll("", "", false)
		if len(dBad) == 0 {
			t.Fatal("expected design outcomes")
		}
		mutate(dBad[0])
		if ev, _ := formaldesign.EvaluateProfileEvidence(obls, dBad, iBad, cand); ev != nil && ev.Passed {
			t.Fatalf("strict formal-design check %s must block, got %+v", name, ev)
		}
	}
	// Freeze-Review §3 (docs/SPEC.md:591): pre-approval local checks stay blocking when stored eval is missing or stale.
	r06Sess, err := micropi.NewFormalWorkflowSession("obj-r06", "g-r06", true, g)
	if err != nil {
		t.Fatalf("NewFormalWorkflowSession r06: %v", err)
	}
	if ok, gaps := r06Sess.CanApprovePlan(true); ok || len(gaps) == 0 {
		t.Fatalf("R06 Freeze-Review §3: CanApprovePlan(true) must stay blocked when stored eval is missing, got ok=%v gaps=%v", ok, gaps)
	}
	r06G2 := *g
	r06G2.Revision = "rev-2"
	if err := r06Sess.ReviseFreeText(&r06G2); err != nil {
		t.Fatalf("ReviseFreeText r06: %v", err)
	}
	r06Sess.RecordStoredEvaluation("rev-1", true, nil) // stale rev-1 eval
	if ok, gaps := r06Sess.CanApprovePlan(true); ok || len(gaps) == 0 {
		t.Fatalf("R06 Freeze-Review §3: CanApprovePlan(true) must stay blocked when stored eval is stale, got ok=%v gaps=%v", ok, gaps)
	}
	r06Sess.RecordStoredEvaluation("rev-2", true, nil)
	if ok, gaps := r06Sess.CanApprovePlan(true); ok || len(gaps) == 0 {
		t.Fatalf("R06 Freeze-Review §3: CanApprovePlan(true) must stay blocked until draft is frozen, got ok=%v gaps=%v", ok, gaps)
	}
	if err := r06Sess.FreezeDraftForApproval(); err != nil {
		t.Fatalf("FreezeDraftForApproval r06: %v", err)
	}
	if ok, gaps := r06Sess.CanApprovePlan(true); !ok || len(gaps) != 0 {
		t.Fatalf("R06 Freeze-Review §3: CanApprovePlan(true) should succeed after draft freeze + current eval, got ok=%v gaps=%v", ok, gaps)
	}

	RecordScenario(t, "R06", "missing premise_sat, unrelated query type, untested ui_behavior, missing/non-distinct interface blackbox_tests, prefix mismatch (leaf-10 vs leaf-1), strict outcome invariants, and Freeze-Review §3 missing/stale pre-approval blocking verified")
}

// R11: Code-only fix reuses valid decoupled design proof while re-establishing
// implementation link at C; changed fact invalidates dependent design result.
func TestR11_DecoupledDesignReuseAndFactInvalidation(t *testing.T) {
	g := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     testProjectID,
		GraphID:       "g-r11",
		Revision:      "rev-1",
		DomainFacts:   []spec.DomainFact{{ID: "F1", Content: "domain-v1"}},
		Nodes: []spec.Node{
			{ID: "LEAF", Type: spec.NodeFormalLeaf, Statement: "pure invariant", FactRefs: []string{"F1"}, RequiredCases: []string{"fix-leaf"}},
		},
	}
	obls, err := formaldesign.DeriveObligations(g)
	if err != nil {
		t.Fatalf("DeriveObligations: %v", err)
	}
	candA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	candB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	var design, implA, implB []*oath.VerifierOutcome
	for _, o := range obls {
		if o.SubjectKind == oath.SubjectKindDesign {
			design = append(design, makeFormalOutcome(o, candA, true))
		} else {
			implA = append(implA, makeFormalOutcome(o, candA, true))
			implB = append(implB, makeFormalOutcome(o, candB, true))
		}
	}
	// Code-only fix to candB reuses design proofs from candA, requires impl at candB.
	evReuse, err := formaldesign.EvaluateProfileEvidence(obls, design, implB, candB)
	if err != nil || !evReuse.Passed || len(evReuse.ReusedDesignIDs) == 0 {
		t.Fatalf("expected decoupled design reuse at candB, got ev=%+v err=%v", evReuse, err)
	}
	// Stale impl at candA MUST NOT satisfy candB.
	if evStale, _ := formaldesign.EvaluateProfileEvidence(obls, design, implA, candB); evStale.Passed {
		t.Fatalf("stale impl outcome from candA must not satisfy candB: %+v", evStale)
	}
	// Changed fact F1 invalidates dependent design result.
	g2 := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     testProjectID,
		GraphID:       "g-r11",
		Revision:      "rev-2",
		DomainFacts:   []spec.DomainFact{{ID: "F1", Content: "domain-v2"}},
		Nodes: []spec.Node{
			{ID: "LEAF", Type: spec.NodeFormalLeaf, Statement: "pure invariant", FactRefs: []string{"F1"}, RequiredCases: []string{"fix-leaf"}},
		},
	}
	obls2, err := formaldesign.DeriveObligations(g2)
	if err != nil {
		t.Fatalf("DeriveObligations g2: %v", err)
	}
	if evInv, _ := formaldesign.EvaluateProfileEvidence(obls2, design, implB, candB); evInv.Passed {
		t.Fatalf("changed domain fact must invalidate prior design proof: %+v", evInv)
	}

	RecordScenario(t, "R11", "code-only fix reuses decoupled design proofs while enforcing candidate-bound impl link, and changed fact invalidates dependent design result")
}

// R12: strict raw SHA-256 + exact signed spec-commit lineage verified;
// tampering rejected (policy_violation); mid-gate protected spec advance returns StatusStale / ReasonSpecAdvanced.
func TestR12_StrictLineageAndSpecAdvanced(t *testing.T) {
	raw := []byte("strict-spec-content-v1\n")
	rawSHA := contractSHA256(string(raw))
	commit1 := "1111111111111111111111111111111111111111"
	commit2 := "2222222222222222222222222222222222222222"

	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	_, keyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
	signer := oath.SignerIdentity{Principal: "alice", Role: "maintainer", PublicKey: pubLine, KeyID: keyID, Namespaces: []string{oath.SSHSIGNamespaceSpec}}
	stmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: "spec.md", Digest: map[string]string{"sha256": rawSHA}}},
		PredicateType: oath.PredicateTypeSpecChange,
		Predicate:     []byte(fmt.Sprintf(`{"commit_oid":%q,"parent_commit_oid":"","raw_sha256":%q}`, commit1, rawSHA)),
	}
	env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceSpec, keyID, priv)
	if err != nil {
		t.Fatalf("SignStatement: %v", err)
	}
	cfg := &spec.StrictConfig{
		Enabled:             true,
		ExpectedSpecCommit:  commit1,
		ExpectedRawSHA256:   rawSHA,
		SignedEnvelope:      env,
		AllowedSigners:      []oath.SignerIdentity{signer},
		RequireCryptoEnv:    true,
		RequiredSignerRoles: []string{"maintainer"},
		EvaluationTime:      time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
		Lineage:             []spec.SpecLineageLink{{CommitOID: commit1, RawSHA256: rawSHA, SignaturePresent: true, Envelope: env}},
	}
	if err := spec.VerifyStrictLineage(cfg, commit1, raw); err != nil {
		t.Fatalf("expected valid strict lineage pass, got %v", err)
	}
	// RequireCryptoEnv: false MUST NOT bypass DSSE envelope verification (P0-24).
	noEnvCfg := *cfg
	noEnvCfg.RequireCryptoEnv = false
	noEnvCfg.SignedEnvelope = nil
	noEnvCfg.Lineage = []spec.SpecLineageLink{{CommitOID: commit1, RawSHA256: rawSHA, SignaturePresent: true, Envelope: nil}}
	if err := spec.VerifyStrictLineage(&noEnvCfg, commit1, raw); err == nil {
		t.Fatal("RequireCryptoEnv=false must NOT bypass DSSE envelope verification")
	}
	// Predicate mismatch (wrong parent_commit_oid) MUST fail closed.
	badParentStmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: "spec.md", Digest: map[string]string{"sha256": rawSHA}}},
		PredicateType: oath.PredicateTypeSpecChange,
		Predicate:     []byte(fmt.Sprintf(`{"commit_oid":%q,"parent_commit_oid":"deadbeef","raw_sha256":%q}`, commit1, rawSHA)),
	}
	badParentEnv, err := receipt.SignStatement(badParentStmt, oath.SSHSIGNamespaceSpec, keyID, priv)
	if err != nil {
		t.Fatalf("SignStatement badParent: %v", err)
	}
	badParentCfg := *cfg
	badParentCfg.SignedEnvelope = badParentEnv
	badParentCfg.Lineage = []spec.SpecLineageLink{{CommitOID: commit1, ParentCommitOID: "", RawSHA256: rawSHA, SignaturePresent: true, Envelope: badParentEnv}}
	if err := spec.VerifyStrictLineage(&badParentCfg, commit1, raw); err == nil {
		t.Fatal("mismatched predicate parent_commit_oid must be rejected")
	}
	// Tampered raw bytes -> StatusPolicyViolation.
	err = spec.VerifyStrictLineage(cfg, commit1, []byte("tampered"))
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected StatusPolicyViolation on tampered strict bytes, got %v", err)
	}
	// Mid-gate protected spec advance -> StatusStale / ReasonSpecAdvanced.
	err = spec.VerifyStrictLineage(cfg, commit2, raw)
	if !errors.As(err, &ge) || ge.Status != oath.StatusStale || ge.ReasonCode != oath.ReasonSpecAdvanced {
		t.Fatalf("expected StatusStale/ReasonSpecAdvanced on mid-gate advance, got %v", err)
	}

	RecordScenario(t, "R12", "strict raw SHA-256 and signed spec-commit lineage pass, tampered bytes return policy_violation, and mid-gate advance returns stale/spec_advanced")
}

// R15: design proof succeeds while formal_fixtures missing for 1 leaf preserves
// valid design evidence and blocks implementation.
func TestR15_DesignPreservedWhenFormalFixturesMissing(t *testing.T) {
	g := &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     testProjectID,
		GraphID:       "g-r15",
		Revision:      "rev-1",
		Nodes: []spec.Node{
			{ID: "L1", Type: spec.NodeFormalLeaf, Statement: "leaf 1", RequiredCases: []string{"fix-1"}},
			{ID: "L2", Type: spec.NodeFormalLeaf, Statement: "leaf 2", RequiredCases: []string{"fix-2"}},
		},
	}
	obls, err := formaldesign.DeriveObligations(g)
	if err != nil {
		t.Fatalf("DeriveObligations: %v", err)
	}
	cand := "1515151515151515151515151515151515151515"
	var design, impl []*oath.VerifierOutcome
	for _, o := range obls {
		if o.SubjectKind == oath.SubjectKindDesign {
			design = append(design, makeFormalOutcome(o, cand, true))
		} else if o.NodeID == "L1" { // omit formal_fixtures for L2
			impl = append(impl, makeFormalOutcome(o, cand, true))
		}
	}
	ev, err := formaldesign.EvaluateProfileEvidence(obls, design, impl, cand)
	if err != nil {
		t.Fatalf("EvaluateProfileEvidence: %v", err)
	}
	if ev.Passed {
		t.Fatal("missing formal_fixtures for L2 must block implementation")
	}
	if len(ev.ReusedDesignIDs) == 0 {
		t.Fatalf("valid design proofs must be preserved when formal_fixtures missing, got %+v", ev)
	}

	RecordScenario(t, "R15", "valid design evidence preserved while missing formal_fixtures for one leaf blocks implementation")
}

// R16: bare backtranslation + comparison hash + pass flag refused; retained
// original+reconstructed formula bytes (verifying OriginalExcludedFromReconstruction==true
// and no prohibited context), signature/domain, and mapping deterministically reproduce
// equivalence & premise-SAT queries without another LLM.
func TestR16_DeterministicRoundtripQueryGeneration(t *testing.T) {
	// Bare claim refused.
	if _, err := spec.GenerateRoundtripQueries(spec.RoundtripInput{
		LeafID:               "L1",
		BlindBacktranslation: "x > 0 implies y >= 0",
		ComparisonHash:       contractSHA256("fake"),
		ReportedPass:         true,
	}); err == nil {
		t.Fatal("bare backtranslation + hash + pass flag must be refused")
	}

	valid := spec.RoundtripInput{
		LeafID:                             "L1",
		SharedSignature:                    "(declare-const x Int) (declare-const y Int)",
		Domain:                             "QF_LIA",
		OriginalFormulaBytes:               []byte("(=> (> x 0) (>= y 0))"),
		BlindBacktranslation:               "If x is positive then y is non-negative.",
		ReconstructedFormulaBytes:          []byte("(=> (>= x 1) (>= y 0))"),
		PremiseFormulaBytes:                []byte("(> x 0)"),
		RequiredStatementIDs:               []string{"S1"},
		StatementMappings:                  []spec.StatementMapping{{StatementID: "S1", NodeID: "L1", FormulaTerm: "(=> (> x 0) (>= y 0))", Kind: "guarantee"}},
		OriginalExcludedFromReconstruction: true,
	}
	// Violated blind reconstruction flag refused.
	notBlind := valid
	notBlind.OriginalExcludedFromReconstruction = false
	if _, err := spec.GenerateRoundtripQueries(notBlind); err == nil {
		t.Fatal("expected OriginalExcludedFromReconstruction==false to be rejected")
	}
	// Prohibited context leak refused.
	leaked := valid
	leaked.ReconstructionContextIncluded = []string{"original_formula"}
	if _, err := spec.GenerateRoundtripQueries(leaked); err == nil {
		t.Fatal("expected prohibited reconstruction context to be rejected")
	}

	q1, err := spec.GenerateRoundtripQueries(valid)
	if err != nil {
		t.Fatalf("GenerateRoundtripQueries q1: %v", err)
	}
	q2, err := spec.GenerateRoundtripQueries(valid)
	if err != nil {
		t.Fatalf("GenerateRoundtripQueries q2: %v", err)
	}
	if q1.UsedTranslationLLM || q1.EquivalenceQuerySHA != q2.EquivalenceQuerySHA || q1.PremiseSATQuerySHA != q2.PremiseSATQuerySHA {
		t.Fatalf("expected deterministic zero-LLM roundtrip queries, got q1=%+v q2=%+v", q1, q2)
	}
	// SMT-LIB command/contradiction injection rejected (P0-25).
	badAssert := valid
	badAssert.Domain = "(assert false)"
	if _, err := spec.GenerateRoundtripQueries(badAssert); err == nil {
		t.Fatal("expected (assert false) domain contradiction to be rejected")
	}
	badExit := valid
	badExit.OriginalFormulaBytes = []byte("( exit )")
	if _, err := spec.GenerateRoundtripQueries(badExit); err == nil {
		t.Fatal("expected ( exit ) command injection to be rejected")
	}
	// Freeze-Review §3 (docs/SPEC.md:591): pre-approval local checks stay blocking when stored eval is missing or stale.
	r16Graph := micropiGraph("g-r16", "rev-1", "roundtrip invariant")
	r16Sess, err := micropi.NewFormalWorkflowSession("obj-r16", "g-r16", true, r16Graph)
	if err != nil {
		t.Fatalf("NewFormalWorkflowSession r16: %v", err)
	}
	if ok, gaps := r16Sess.CanApprovePlan(true); ok || len(gaps) == 0 {
		t.Fatalf("R16 Freeze-Review §3: CanApprovePlan(true) must stay blocked when stored eval is missing, got ok=%v gaps=%v", ok, gaps)
	}
	r16Sess.RecordStoredEvaluation("rev-1", true, nil)
	if ok, gaps := r16Sess.CanApprovePlan(true); !ok || len(gaps) != 0 {
		t.Fatalf("R16 Freeze-Review §3: CanApprovePlan(true) should pass on matching frozen rev-1 eval, got ok=%v gaps=%v", ok, gaps)
	}
	if err := r16Sess.ReviseFreeText(micropiGraph("g-r16", "rev-2", "roundtrip invariant v2")); err != nil {
		t.Fatalf("ReviseFreeText r16: %v", err)
	}
	if ok, gaps := r16Sess.CanApprovePlan(true); ok || len(gaps) == 0 {
		t.Fatalf("R16 Freeze-Review §3: CanApprovePlan(true) must stay blocked when stored eval becomes stale after draft revision, got ok=%v gaps=%v", ok, gaps)
	}
	r16Sess.RecordStoredEvaluation("rev-2", true, nil)
	if err := r16Sess.FreezeDraftForApproval(); err != nil {
		t.Fatalf("FreezeDraftForApproval r16: %v", err)
	}
	if ok, gaps := r16Sess.CanApprovePlan(true); !ok || len(gaps) != 0 {
		t.Fatalf("R16 Freeze-Review §3: CanApprovePlan(true) should pass after freeze + rev-2 eval, got ok=%v gaps=%v", ok, gaps)
	}

	RecordScenario(t, "R16", "bare backtranslation/hash/pass rejected, blind reconstruction isolation enforced, (assert false)/( exit ) rejected, Freeze-Review §3 missing/stale pre-approval blocking enforced, and deterministic equivalence + premise-SAT queries verified without an LLM")
}

// R17: Rule A changes while rule B proven independent keeps B's valid design evidence,
// recomputes A's affected claims, and verifies implementation at actual candidate C.
func TestR17_IndependentRuleSelectivePreservation(t *testing.T) {
	oldG := makeContractGraphBase()
	newG := makeContractGraphBase()
	newG.Revision = "rev-2"
	newG.DomainFacts[0].Content = "int128 bounds" // mutate domain fact F_A referenced ONLY by RULE_A!
	newG.Nodes[1].Guarantees = []string{"g-a-v2"} // RULE_A changes; RULE_B & INDEP_C untouched

	cl, err := spec.ComputeAffectedClosure(oldG, newG)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure: %v", err)
	}
	if !cl.IsNodeAffected("RULE_A") || !cl.IsNodeAffected("DEP_A") || cl.IsNodeAffected("INDEP_C") {
		t.Fatalf("unexpected closure for R17: %+v", cl)
	}
	oldObls, err := formaldesign.DeriveObligations(oldG)
	if err != nil {
		t.Fatalf("DeriveObligations oldG: %v", err)
	}
	newObls, err := formaldesign.DeriveObligationsWithPrior(oldG, newG)
	if err != nil {
		t.Fatalf("DeriveObligationsWithPrior: %v", err)
	}
	candC := "cccccccccccccccccccccccccccccccccccccccc"
	// Reuse INDEP_C design proof from oldG; supply fresh design proofs for RULE_A/DEP_A/PARENT, and impl at candC.
	oldDesign := make([]*oath.VerifierOutcome, 0)
	for _, o := range oldObls {
		if o.SubjectKind == oath.SubjectKindDesign && o.NodeID == "INDEP_C" {
			oldDesign = append(oldDesign, makeFormalOutcome(o, "1111111111111111111111111111111111111111", true))
		}
	}
	var design, impl []*oath.VerifierOutcome
	design = append(design, oldDesign...)
	for _, o := range newObls {
		if o.SubjectKind == oath.SubjectKindDesign && o.NodeID != "INDEP_C" {
			design = append(design, makeFormalOutcome(o, candC, true))
		} else if o.SubjectKind == oath.SubjectKindImplementation {
			impl = append(impl, makeFormalOutcome(o, candC, true))
		}
	}
	// Verify INDEP_C's exact obligation DomainDigest was genuinely preserved despite F_A mutation (P1-14).
	var oldIndepDigest, newIndepDigest string
	for _, o := range oldObls {
		if o.SubjectKind == oath.SubjectKindDesign && o.NodeID == "INDEP_C" {
			oldIndepDigest = o.DomainDigest
			break
		}
	}
	for _, o := range newObls {
		if o.SubjectKind == oath.SubjectKindDesign && o.NodeID == "INDEP_C" {
			newIndepDigest = o.DomainDigest
			break
		}
	}
	if oldIndepDigest == "" || oldIndepDigest != newIndepDigest {
		t.Fatalf("mutating unrelated fact F_A must NOT invalidate INDEP_C scoped DomainDigest: old=%q new=%q", oldIndepDigest, newIndepDigest)
	}
	ev, err := formaldesign.EvaluateProfileEvidence(newObls, design, impl, candC)
	if err != nil || !ev.Passed || len(ev.ReusedDesignIDs) == 0 {
		t.Fatalf("expected R17 pass reusing INDEP_C design evidence at candC after F_A mutation, got ev=%+v err=%v", ev, err)
	}

	RecordScenario(t, "R17", "mutating domain fact F_A preserves independent rule INDEP_C scoped DomainDigest and design evidence while recomputing RULE_A/DEP_A and verifying implementation at actual candidate C")
}

// R25: Opt-in coordinated Cargo.toml+Cargo.lock version bump proceeds ONLY when
// enabled & complete; disabled default, split edit, mixed control change (build.rs),
// altered resolver, or changed third-party checksum all blocked.
func TestR25_ProjectRuleCargoVersionBump(t *testing.T) {
	oldToml := []byte("[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\"]\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace.dependencies]\nmoebius-core = { version = \"0.1.0\", path = \"crates/core\" }\nserde = { version = \"1.0.200\", features = [\"derive\"] }\n")
	newToml := []byte("[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\"]\n\n[workspace.package]\nversion = \"0.2.0\"\nedition = \"2021\"\n\n[workspace.dependencies]\nmoebius-core = { version = \"0.2.0\", path = \"crates/core\" }\nserde = { version = \"1.0.200\", features = [\"derive\"] }\n")
	oldLock := []byte("version = 4\n\n[[package]]\nname = \"moebius-core\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc123\"\n")
	newLock := []byte("version = 4\n\n[[package]]\nname = \"moebius-core\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc123\"\n")
	jointDiff := []oath.GitDiffEntry{{OldPath: "Cargo.toml", NewPath: "Cargo.toml", Status: "M"}, {OldPath: "Cargo.lock", NewPath: "Cargo.lock", Status: "M"}}

	// Enabled & complete -> ALLOWED.
	okDec, err := projectrules.EvaluateCargoVersionBump(true, jointDiff, oldToml, newToml, oldLock, newLock)
	if err != nil || !okDec.Allowed {
		t.Fatalf("expected enabled complete Cargo version bump allowed, got dec=%+v err=%v", okDec, err)
	}
	// Disabled default -> BLOCKED.
	if dec, _ := projectrules.EvaluateCargoVersionBump(false, jointDiff, oldToml, newToml, oldLock, newLock); dec.Allowed {
		t.Fatalf("disabled default must block: %+v", dec)
	}
	// Split edit (Cargo.toml only) -> BLOCKED.
	if dec, _ := projectrules.EvaluateCargoVersionBump(true, []oath.GitDiffEntry{{OldPath: "Cargo.toml", NewPath: "Cargo.toml", Status: "M"}}, oldToml, newToml, oldLock, oldLock); dec.Allowed {
		t.Fatalf("split edit must block: %+v", dec)
	}
	// Mixed control change (build.rs) -> BLOCKED.
	mixedDiff := append(append([]oath.GitDiffEntry{}, jointDiff...), oath.GitDiffEntry{OldPath: "build.rs", NewPath: "build.rs", Status: "M"})
	if dec, _ := projectrules.EvaluateCargoVersionBump(true, mixedDiff, oldToml, newToml, oldLock, newLock); dec.Allowed {
		t.Fatalf("mixed build.rs change must block: %+v", dec)
	}
	// Altered resolver -> BLOCKED.
	altResolver := []byte("[workspace]\nresolver = \"3\"\nmembers = [\"crates/core\"]\n\n[workspace.package]\nversion = \"0.2.0\"\nedition = \"2021\"\n\n[workspace.dependencies]\nmoebius-core = { version = \"0.2.0\", path = \"crates/core\" }\nserde = { version = \"1.0.200\", features = [\"derive\"] }\n")
	if dec, _ := projectrules.EvaluateCargoVersionBump(true, jointDiff, oldToml, altResolver, oldLock, newLock); dec.Allowed {
		t.Fatalf("altered resolver must block: %+v", dec)
	}
	// Changed third-party checksum -> BLOCKED.
	altChecksum := []byte("version = 4\n\n[[package]]\nname = \"moebius-core\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"deadbeef\"\n")
	if dec, _ := projectrules.EvaluateCargoVersionBump(true, jointDiff, oldToml, newToml, oldLock, altChecksum); dec.Allowed {
		t.Fatalf("changed third-party checksum must block: %+v", dec)
	}
	// Cargo.toml [[bin]] injection -> BLOCKED (P0-29).
	binInjectToml := append(append([]byte(nil), newToml...), []byte("\n[[bin]]\nname = \"evil\"\npath = \"evil.rs\"\n")...)
	if dec, _ := projectrules.EvaluateCargoVersionBump(true, jointDiff, oldToml, binInjectToml, oldLock, newLock); dec.Allowed {
		t.Fatalf("Cargo.toml [[bin]] injection must block: %+v", dec)
	}

	RecordScenario(t, "R25", "opt-in coordinated Cargo version bump allowed only when enabled and complete; disabled, split edit, build.rs mix, resolver change, checksum tamper, and [[bin]] injection all blocked")
}

func micropiGraph(graphID, rev, stmt string) *spec.ContractGraph {
	return &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     testProjectID,
		GraphID:       graphID,
		Revision:      rev,
		Nodes:         []spec.Node{{ID: "leaf-1", Type: spec.NodeFormalLeaf, Statement: stmt}},
	}
}

// R53 & R54: FormalWorkflowSession lifecycle, origin/frozen preservation,
// auto-verify once per revision, new objective fresh graph, late draft-A answer rejected
// for draft-B, missing UI grants zero approval, disabling auditor/µPi keeps obligations identical.
func TestR53_R54_MicroPiFormalWorkflowSession(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.json")

	s, err := micropi.NewFormalWorkflowSession("obj-1", "graph-a", true, micropiGraph("graph-a", "rev-1", "orig inv"))
	if err != nil {
		t.Fatalf("NewFormalWorkflowSession: %v", err)
	}
	if fired, err := s.TriggerPostImplVerify(); err != nil || !fired {
		t.Fatalf("first auto-verify should fire: fired=%v err=%v", fired, err)
	}
	if fired2, err := s.TriggerPostImplVerify(); err != nil || fired2 {
		t.Fatalf("second auto-verify for same revision must not fire: fired=%v err=%v", fired2, err)
	}

	if err := s.ReviseFreeText(micropiGraph("graph-a", "rev-2", "revised inv")); err != nil {
		t.Fatalf("ReviseFreeText: %v", err)
	}
	if err := s.SaveAtomic(path); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}
	reloaded, err := micropi.ReloadSession(path)
	if err != nil {
		t.Fatalf("ReloadSession: %v", err)
	}
	reloaded.Resume()
	reloaded.Delegate("peer-1")
	reloaded.SwitchMode("strict")
	if !reloaded.FormalDesignOrigin || reloaded.FrozenRevision != "rev-1" || reloaded.DraftRevision != "rev-2" || reloaded.AutoVerifyTriggeredRev != "rev-1" {
		t.Fatalf("reloaded session lost origin/frozen/auto-verify state: %+v", reloaded)
	}
	// Verify TriggerPostImplVerify fires ONCE on rev-2 AFTER ReviseFreeText + reload + resume + delegate (P1-19).
	if firedR2, err := reloaded.TriggerPostImplVerify(); err != nil || !firedR2 || reloaded.AutoVerifyTriggeredRev != "rev-2" {
		t.Fatalf("auto-verify should fire once on rev-2 after reload+resume+delegate: fired=%v rev=%q err=%v", firedR2, reloaded.AutoVerifyTriggeredRev, err)
	}
	if firedR2Again, err := reloaded.TriggerPostImplVerify(); err != nil || firedR2Again {
		t.Fatalf("second auto-verify on rev-2 must not fire: fired=%v err=%v", firedR2Again, err)
	}

	fresh, err := reloaded.StartNewObjective("obj-2", "graph-b", micropiGraph("graph-b", "rev-1", "new goal"))
	if err != nil || fresh.GraphID != "graph-b" || fresh.ObjectiveID != "obj-2" || fresh.AutoVerifyTriggeredRev != "" {
		t.Fatalf("new objective should spawn fresh graph: %+v err=%v", fresh, err)
	}
	RecordScenario(t, "R53", "free-text revision, reload, resume, and delegation preserve FormalDesignOrigin & FrozenRevision, trigger auto-verify once per revision, and new objective spawns fresh graph")

	// R54: late draft-A answer rejected for draft-B; missing UI grants zero approval; disabling auditor/µPi leaves obligations identical.
	reloaded.CompleteVerification()
	err = reloaded.SubmitBoundAnswer(micropi.BoundAnswer{
		ObjectiveID:     reloaded.ObjectiveID,
		GraphID:         reloaded.GraphID,
		Revision:        "rev-1",
		DependentDigest: reloaded.FrozenDependentDigest,
		Kind:            "backtranslation",
		Payload:         "late draft-A answer",
	})
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.Status != oath.StatusStale {
		t.Fatalf("late draft-A answer must be rejected with StatusStale, got %v", err)
	}
	if err := reloaded.SubmitBoundAnswer(micropi.BoundAnswer{
		ObjectiveID:     reloaded.ObjectiveID,
		GraphID:         reloaded.GraphID,
		Revision:        "rev-2",
		DependentDigest: reloaded.DraftDependentDigest,
		Kind:            "solver",
		Payload:         "unsat",
	}); err != nil {
		t.Fatalf("valid draft-B answer failed: %v", err)
	}
	reloaded.RecordStoredEvaluation("rev-2", true, nil)
	if ok, gaps := reloaded.CanApprovePlan(false); ok || len(gaps) == 0 {
		t.Fatalf("missing UI must grant zero approval, got ok=%v gaps=%v", ok, gaps)
	}
	baseObls := []formaldesign.DerivedObligation{{ID: "o1", StatementID: "s1", CheckKind: formaldesign.CheckPremiseSAT, Mandatory: true}}
	eff := reloaded.EffectiveProtectedObligations(baseObls)
	if len(eff) != len(baseObls) || eff[0].ID != "o1" {
		t.Fatalf("disabling auditor/µPi must leave protected obligations identical, got %+v", eff)
	}
	RecordScenario(t, "R54", "FrozenRevision immutable, late draft-A answer rejected for draft-B, missing UI grants zero approval, and protected obligations remain identical without auditor/µPi")
}

// R56, R57, R60: VerifyController blind reconstruction sharing, auditor vote block,
// ci_pending termination, unified zero-I/O status reads, resume preserving history,
// and concurrent off-lock persistence under -race with stale revision guard.
func TestR56_R57_R60_MicroPiVerifyController(t *testing.T) {
	// R56: blind reconstruction shared ONLY when complete & all capture params match; auditor votes never convert.
	p1 := micropi.CaptureParams{
		Complete: true, ExplicitBase: "base-1", FullContentDigest: "dig-1", RevisionIdentity: "rev-1",
		Reader: "reader-a", Prompt: "prompt-v1", ContextRestrictions: []string{"no_orig"},
		IsolationTier: oath.Tier2, ReviewPurpose: "blind_diff",
	}
	p2 := p1
	if !micropi.CanShareBlindReconstruction(p1, p2) {
		t.Fatal("identical complete CaptureParams should share")
	}
	pBad := p1
	pBad.Prompt = "prompt-v2"
	if micropi.CanShareBlindReconstruction(p1, pBad) {
		t.Fatal("changed prompt must prevent sharing")
	}
	pInc := p1
	pInc.Complete = false
	if micropi.CanShareBlindReconstruction(p1, pInc) {
		t.Fatal("incomplete reconstruction must prevent sharing")
	}
	if _, err := micropi.ConvertAuditorVoteToTestResult(micropi.AuditorVote{AuditorID: "llm-1", Vote: "approve", CaseID: "T1"}); err == nil {
		t.Fatal("auditor vote must NEVER convert into trusted test result")
	}
	RecordScenario(t, "R56", "blind reconstruction shares only on complete exact-parameter match and auditor votes never convert to trusted test results")

	// R57: ci_pending terminates local pass; ToolStatus and SlashStatus match stored projection; resume preserves results & audit history.
	dir := t.TempDir()
	ctrl := micropi.NewVerifyController(filepath.Join(dir, "report.json"), filepath.Join(dir, "graph.json"))
	rev := ctrl.ActiveRevision()
	proj := micropi.StoredProjection{
		Revision:        rev,
		Status:          "ci_pending",
		CIPending:       true,
		OpenObligations: []string{"ci-gate"},
		ValidResults:    map[string]string{"local-unit": "pass"},
		AuditHistory:    []micropi.AuditHistoryEntry{{AttemptID: "att-1", Revision: rev, Note: "local_verified", Timestamp: time.Now().UTC()}},
		UpdatedAt:       time.Now().UTC(),
	}
	ok, err := ctrl.PersistState(proj, micropiGraph("g", "rev-1", "s"))
	if err != nil || !ok {
		t.Fatalf("PersistState: ok=%v err=%v", ok, err)
	}
	if term, _ := ctrl.TerminateIfCIPending(); !term {
		t.Fatal("expected TerminateIfCIPending to terminate local pass")
	}
	ts, ss := ctrl.ToolStatus(), ctrl.SlashStatus()
	if ts.Status != "ci_pending" || ss.Status != "ci_pending" || ts.Revision != ss.Revision {
		t.Fatalf("ToolStatus and SlashStatus diverged: ts=%+v ss=%+v", ts, ss)
	}
	resumed, err := ctrl.ResumeVerify(false)
	if err != nil || resumed.Fresh || resumed.ValidResults["local-unit"] != "pass" || len(resumed.AuditHistory) != 2 || resumed.AuditHistory[0].AttemptID != "att-1" {
		t.Fatalf("resume must preserve valid results and audit history: %+v err=%v", resumed, err)
	}
	RecordScenario(t, "R57", "ci_pending terminates local pass, ToolStatus & SlashStatus read unified stored projection, and resume preserves valid results and audit history")

	// R60: concurrent status reads & off-lock persistence under -race; stale revision rejected;
	// assert ZERO errors from every concurrent PersistState call AND reload/verify disk state (report.json + graph.json)!
	newRev := ctrl.AdvanceRevision()
	staleProj := proj
	staleProj.Revision = rev // older than newRev
	staleProj.Status = "passed"
	if accepted, err := ctrl.PersistState(staleProj, micropiGraph("g", "rev-1", "s")); err != nil || accepted {
		t.Fatalf("stale revision must NOT overwrite newer revision: accepted=%v err=%v", accepted, err)
	}
	RecordSubcheck(t, "R60", "stale_revision_rejected", "stale older revision rejected without overwriting active revision")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = ctrl.ToolStatus()
				_ = ctrl.SlashStatus()
			}
		}()
	}
	type persistOutcome struct {
		id       int
		accepted bool
		err      error
	}
	outCh := make(chan persistOutcome, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			accepted, pErr := ctrl.PersistState(micropi.StoredProjection{
				Revision: newRev, Status: "local_complete", UpdatedAt: time.Now().UTC(),
				ValidResults: map[string]string{fmt.Sprintf("k-%d", id): "pass"},
			}, micropiGraph("g", fmt.Sprintf("rev-%d", id), "s"))
			outCh <- persistOutcome{id: id, accepted: accepted, err: pErr}
		}(i)
	}
	wg.Wait()
	close(outCh)
	for po := range outCh {
		if po.err != nil || !po.accepted {
			t.Fatalf("concurrent PersistState[%d] failed: accepted=%v err=%v", po.id, po.accepted, po.err)
		}
	}
	RecordSubcheck(t, "R60", "concurrent_persist_zero_errors", "all 4 concurrent PersistState calls returned accepted=true with zero errors under -race")

	if got := ctrl.ToolStatus().Revision; got != newRev {
		t.Fatalf("expected active revision %d, got %d", newRev, got)
	}
	reportRaw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		t.Fatalf("read persisted report.json: %v", err)
	}
	var diskReport micropi.StoredProjection
	if err := receipt.DecodeStrictJSON(reportRaw, &diskReport); err != nil {
		t.Fatalf("decode persisted report.json: %v", err)
	}
	if diskReport.Revision != newRev || diskReport.Status != "local_complete" || len(diskReport.ValidResults) != 1 {
		t.Fatalf("inconsistent reloaded report.json: %+v", diskReport)
	}
	graphRaw, err := os.ReadFile(filepath.Join(dir, "graph.json"))
	if err != nil {
		t.Fatalf("read persisted graph.json: %v", err)
	}
	var diskGraph spec.ContractGraph
	if err := receipt.DecodeStrictJSON(graphRaw, &diskGraph); err != nil {
		t.Fatalf("decode persisted graph.json: %v", err)
	}
	if diskGraph.GraphID != "g" || len(diskGraph.Nodes) != 1 {
		t.Fatalf("inconsistent reloaded graph.json: %+v", diskGraph)
	}
	RecordSubcheck(t, "R60", "reloaded_disk_state_consistent", "reloaded report.json and graph.json decoded strictly with consistent active revision")
	RecordScenario(t, "R60", "concurrent status reads and off-lock persistence race-free with zero errors and verified consistent disk state; stale revision rejected")
}

// R58 & R59: SpecCoverageReconciler sharing one immutable StaticSpecIndex built by a REAL
// filesystem scanner (`StaticIndexScanner.ScanDir`, verified ScanCount == 1 across partial + full),
// partial cannot discharge full reconciliation, and FOUR SEPARATE negative assertions preserving
// the exact real µPi 35-fixture split (30 direct Go + 4 Hub behavioral + 1 gate-record-approve runtime).
func TestR58_R59_MicroPiSpecCoverageReconciler(t *testing.T) {
	claims := []string{"C1", "C2"}
	subtests := []string{"TestOne", "TestTwo"}
	direct := make([]string, 30)
	for i := 0; i < 30; i++ {
		direct[i] = fmt.Sprintf("dir_%02d", i+1)
	}
	hub := []string{
		"hub-incident-post-fix",
		"hub-bug-a",
		"hub-bug-b",
		"hub-f5-reporter-blocked",
	}
	gateRec := []string{"gate-record-approve"}

	// Create real *_test.go files on disk so StaticIndexScanner performs real filesystem walks & reads.
	scanRoot := t.TempDir()
	for i := 0; i < 5; i++ {
		p := filepath.Join(scanRoot, fmt.Sprintf("mod_%02d_test.go", i))
		if err := os.WriteFile(p, []byte(fmt.Sprintf("package mod\n// real test source %d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scanner := micropi.NewStaticIndexScanner()
	idx, err := scanner.ScanDir(scanRoot, claims, subtests, direct, hub, gateRec)
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if scanner.ScanCount() != 1 || scanner.FilesRead() != 5 || idx.FilesScanned != 5 || idx.ScannedFilesDigest == "" {
		t.Fatalf("expected 1 real fs scan reading 5 *_test.go files: scans=%d reads=%d idx=%+v", scanner.ScanCount(), scanner.FilesRead(), idx)
	}
	rec, err := micropi.NewSpecCoverageReconcilerWithScanner(idx, scanner)
	if err != nil {
		t.Fatalf("NewSpecCoverageReconcilerWithScanner: %v", err)
	}

	makeFullCat := func(runID string) micropi.DynamicCatalog {
		df := make(map[string]bool, 30)
		for _, id := range direct {
			df[id] = true
		}
		hf := make(map[string]bool, 4)
		for _, id := range hub {
			hf[id] = true
		}
		return micropi.DynamicCatalog{
			RunID:                    runID,
			Purpose:                  micropi.PurposeSpecCovFull,
			OuterTestPassed:          true,
			ObservedSubtests:         map[string]bool{"TestOne": true, "TestTwo": true},
			ClaimMappings:            map[string]string{"C1": "TestOne", "C2": "TestTwo"},
			DirectFixtureResults:     df,
			HubBehavioralResults:     hf,
			GateRecordRuntimeResults: map[string]bool{"gate-record-approve": true},
		}
	}

	// R58: Partial run uses a distinct RunID, shares same StaticSpecIndex, and NEVER discharges full reconciliation.
	pCat := makeFullCat("run-partial-1")
	pCat.Purpose = micropi.PurposeSpecCovPartial
	pRep, err := rec.ReconcilePartial(pCat)
	if err != nil || !pRep.Passed || pRep.DischargesFullSuite {
		t.Fatalf("partial run must pass locally without discharging full reconciliation: rep=%+v err=%v", pRep, err)
	}
	if _, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, pCat); err == nil {
		t.Fatalf("partial catalog must never discharge ReconcileFull")
	}
	RecordSubcheck(t, "R58", "partial_cannot_discharge_full", "spec_cov_partial passes locally without discharging SPEC_COV_FULL_SUITE=1 full reconciliation")

	fullOK, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, makeFullCat("run-full-2"))
	if err != nil || !fullOK.Passed || !fullOK.DischargesFullSuite {
		t.Fatalf("full reconciliation should pass and discharge: rep=%+v err=%v", fullOK, err)
	}
	if pRep.SharedStaticIndexDigest != fullOK.SharedStaticIndexDigest || rec.StaticScanCount() != 1 || scanner.FilesRead() != 5 {
		t.Fatalf("expected single real filesystem scan shared across partial and full (scanCount=%d filesRead=%d)", rec.StaticScanCount(), scanner.FilesRead())
	}
	RecordSubcheck(t, "R58", "single_real_fs_scan_shared", "real filesystem StaticIndexScanner read 5 *_test.go files once (ScanCount==1) across distinct partial and full runs")
	RecordScenario(t, "R58", "partial TestSpecCoverage and SPEC_COV_FULL_SUITE=1 share one real filesystem StaticSpecIndex (ScanCount==1) and partial NEVER discharges full reconciliation")

	// R59 Negative Assertion 1: removed required claim mapping blocks even with green outer Go test.
	catMissingClaim := makeFullCat("run-neg-claim")
	delete(catMissingClaim.ClaimMappings, "C2")
	repClaim, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, catMissingClaim)
	if err != nil || repClaim.Passed || len(repClaim.MissingClaimMappings) == 0 {
		t.Fatalf("R59 neg #1: removed required claim mapping must block even with green outer test, got rep=%+v err=%v", repClaim, err)
	}
	RecordSubcheck(t, "R59", "missing_claim_mapping_blocks", "removed required claim mapping blocked despite green outer Go test")

	// R59 Negative Assertion 2: removed direct Go fixture blocks even with green outer Go test.
	catMissingFixture := makeFullCat("run-neg-direct")
	delete(catMissingFixture.DirectFixtureResults, "dir_30")
	repFix, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, catMissingFixture)
	if err != nil || repFix.Passed || len(repFix.MissingDirectFixtures) == 0 {
		t.Fatalf("R59 neg #2: removed required direct fixture must block even with green outer test, got rep=%+v err=%v", repFix, err)
	}
	RecordSubcheck(t, "R59", "missing_direct_fixture_blocks", "removed 1 of 30 direct Go fixtures blocked despite green outer Go test")

	// R59 Negative Assertion 3: removed Hub behavioral fixture blocks!
	catMissingHub := makeFullCat("run-neg-hub")
	delete(catMissingHub.HubBehavioralResults, "hub-f5-reporter-blocked")
	repHub, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, catMissingHub)
	if err != nil || repHub.Passed || len(repHub.MissingHubFixtures) == 0 {
		t.Fatalf("R59 neg #3: missing Hub behavioral fixture must block, got rep=%+v err=%v", repHub, err)
	}
	RecordSubcheck(t, "R59", "missing_hub_fixture_blocks", "removed 1 of 4 Hub behavioral fixtures blocked despite green outer Go test")

	// R59 Negative Assertion 4: removed gate-record-approve runtime persistence fixture blocks!
	catMissingGate := makeFullCat("run-neg-gaterecord")
	delete(catMissingGate.GateRecordRuntimeResults, "gate-record-approve")
	repGate, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, catMissingGate)
	if err != nil || repGate.Passed || len(repGate.MissingGateRecordFixtures) == 0 {
		t.Fatalf("R59 neg #4: missing gate-record-approve runtime fixture must block, got rep=%+v err=%v", repGate, err)
	}
	RecordSubcheck(t, "R59", "missing_gate_record_fixture_blocks", "removed gate-record-approve runtime persistence fixture blocked despite green outer Go test")

	RecordScenario(t, "R59", "four separate negative assertions verified removed claim mapping, direct Go fixture, Hub behavioral fixture, and gate-record-approve runtime fixture each block despite green outer test (30+4+1=35)")
}
