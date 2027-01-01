package spec

import (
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

func baseValidGraph() *ContractGraph {
	return &ContractGraph{
		SchemaVersion: SchemaVersionSpecChange,
		ProjectID:     "proj-oath",
		GraphID:       "graph-1",
		Revision:      "rev-1",
		DomainFacts: []DomainFact{
			{ID: "fact-a", Content: "inputs are UTF-8"},
			{ID: "fact-b", Content: "timers are monotonic"},
		},
		Definitions: map[string]string{
			"valid_key": "non-empty ASCII identifier",
		},
		Nodes: []Node{
			{
				ID:             "goal-root",
				Type:           NodeCompositeGoal,
				Statement:      "System preserves safety",
				Guarantees:     []string{"safe(state)"},
				FactRefs:       []string{"fact-a"},
			},
			{
				ID:             "leaf-a",
				Type:           NodeFormalLeaf,
				ParentID:       "goal-root",
				Statement:      "Parser rejects invalid UTF-8",
				Assumptions:    []string{"utf8_check_enabled"},
				Guarantees:     []string{"reject_invalid_utf8"},
				FactRefs:       []string{"fact-a"},
				DefinitionRefs: []string{"valid_key"},
				RequiredCases:  []string{"TestParserInvalidUTF8"},
			},
			{
				ID:             "leaf-b",
				Type:           NodeFormalLeaf,
				Statement:      "Timer never goes backwards",
				Assumptions:    []string{"monotonic_clock"},
				Guarantees:     []string{"t2 >= t1"},
				FactRefs:       []string{"fact-b"},
				RequiredCases:  []string{"TestMonotonicTimer"},
			},
			{
				ID:        "leaf-c",
				Type:      NodeFormalLeaf,
				Statement: "Consumer of leaf-a",
				Assumptions: []string{"reject_invalid_utf8"},
				Guarantees:  []string{"downstream_safe"},
			},
		},
		Edges: []DependencyEdge{
			{
				ID:               "edge-a-c",
				Name:             "validated_input",
				ProviderID:       "leaf-a",
				ConsumerID:       "leaf-c",
				SharedConditions: []string{"single_thread"},
				FactRefs:         []string{"fact-a"},
			},
		},
	}
}

func assertGateErr(t *testing.T, err error, wantStatus oath.GateStatus, wantReason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error (%s / %s), got nil", wantStatus, wantReason)
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) {
		t.Fatalf("expected *oath.GateError, got %T: %v", err, err)
	}
	if wantStatus != "" && ge.Status != wantStatus {
		t.Fatalf("status = %q, want %q (err=%v)", ge.Status, wantStatus, err)
	}
	if wantReason != "" && ge.ReasonCode != wantReason {
		t.Fatalf("reason = %q, want %q (err=%v)", ge.ReasonCode, wantReason, err)
	}
}

func TestValidateGraphRejections(t *testing.T) {
	// Baseline valid graph passes.
	if err := ValidateGraph(baseValidGraph()); err != nil {
		t.Fatalf("baseValidGraph failed: %v", err)
	}

	// Unknown schema version.
	g := baseValidGraph()
	g.SchemaVersion = "oath.spec-change.v99"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Duplicate node ID.
	g = baseValidGraph()
	g.Nodes = append(g.Nodes, Node{ID: "leaf-a", Type: NodeFormalLeaf, Statement: "dup"})
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Duplicate edge ID.
	g = baseValidGraph()
	g.Edges = append(g.Edges, g.Edges[0])
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Dangling parent reference.
	g = baseValidGraph()
	g.Nodes[1].ParentID = "nonexistent"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Dangling edge endpoint.
	g = baseValidGraph()
	g.Edges[0].ConsumerID = "ghost"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Dangling fact reference.
	g = baseValidGraph()
	g.Nodes[1].FactRefs = []string{"missing-fact"}
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Containment cycle.
	g = baseValidGraph()
	g.Nodes[0].ParentID = "leaf-a"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Inline executable command.
	g = baseValidGraph()
	g.Nodes[1].Statement = "run $(rm -rf /)"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)

	g = baseValidGraph()
	g.Nodes[1].ExecCommand = "echo pwned"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)

	// Self-certified verdict.
	g = baseValidGraph()
	g.Nodes[1].SelfCertified = true
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	g = baseValidGraph()
	g.Nodes[1].Verdict = "pass"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	// Hidden material.
	g = baseValidGraph()
	g.HiddenMaterialRef = "secret://answer-keys"
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	g = baseValidGraph()
	g.Nodes[1].Hidden = true
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	// Mutual dependency cycle without explicit composition rule -> REJECTED.
	g = baseValidGraph()
	g.Edges = append(g.Edges, DependencyEdge{
		ID:         "edge-c-a",
		Name:       "feedback",
		ProviderID: "leaf-c",
		ConsumerID: "leaf-a",
	})
	assertGateErr(t, ValidateGraph(g), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Same mutual cycle WITH explicit covering MutualDependencyGroup & composition rule -> ACCEPTED.
	g.MutualGroups = []MutualDependencyGroup{
		{
			ID:              "mg-1",
			NodeIDs:         []string{"leaf-a", "leaf-c"},
			CompositionRule: "assume_guarantee_induction",
			Justification:   "bounded message round counter strictly decreases",
		},
	}
	if err := ValidateGraph(g); err != nil {
		t.Fatalf("valid mutual dependency group should pass, got: %v", err)
	}

	// Strict JSON parsing rejects duplicate keys.
	dupJSON := []byte(`{"schema_version":"oath.spec-change.v1","schema_version":"oath.spec-change.v1","project_id":"p","graph_id":"g","revision":"r","nodes":[]}`)
	_, err := ParseContractGraph(dupJSON)
	assertGateErr(t, err, oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey)
}

func TestComputeAffectedClosure_R05_R11_R17(t *testing.T) {
	oldG := baseValidGraph()

	// 1. Change child guarantee (leaf-a): invalidates leaf-a, parent goal-root, edge-a-c, and transitive dependent leaf-c.
	//    Preserves provably independent leaf-b!
	newG := baseValidGraph()
	newG.Revision = "rev-2"
	newG.Nodes[1].Guarantees = []string{"reject_invalid_utf8_and_surrogates"}

	cl, err := ComputeAffectedClosure(oldG, newG)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure failed: %v", err)
	}
	if cl.GlobalInvalidated {
		t.Fatalf("independent leaf-b should not trigger global invalidation")
	}
	for _, id := range []string{"leaf-a", "goal-root", "leaf-c"} {
		if !cl.IsNodeAffected(id) {
			t.Errorf("expected node %q to be affected", id)
		}
	}
	if !cl.IsEdgeAffected("edge-a-c") {
		t.Errorf("expected edge-a-c to be affected")
	}
	if cl.IsNodeAffected("leaf-b") {
		t.Errorf("expected independent node leaf-b to be preserved")
	}

	// 2. Remove dependency edge under same IDs: invalidates both endpoints from oldGraph while preserving leaf-b.
	newG2 := baseValidGraph()
	newG2.Revision = "rev-3"
	newG2.Edges = nil
	cl2, err := ComputeAffectedClosure(oldG, newG2)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure edge removal failed: %v", err)
	}
	if !cl2.IsNodeAffected("leaf-a") || !cl2.IsNodeAffected("leaf-c") || !cl2.IsNodeAffected("goal-root") {
		t.Errorf("removing edge-a-c must invalidate endpoints & parent: %+v", cl2)
	}
	if cl2.IsEdgeAffected("edge-a-c") != true {
		t.Errorf("removed edge-a-c must appear affected")
	}
	if cl2.IsNodeAffected("leaf-b") {
		t.Errorf("leaf-b must remain preserved when edge-a-c is removed")
	}

	// 3. Domain fact change: invalidates nodes referencing fact-b only.
	newG3 := baseValidGraph()
	newG3.Revision = "rev-4"
	newG3.DomainFacts[1].Content = "timers are monotonic with 1ms resolution"
	cl3, err := ComputeAffectedClosure(oldG, newG3)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure fact change failed: %v", err)
	}
	if !cl3.IsNodeAffected("leaf-b") {
		t.Errorf("leaf-b referencing changed fact-b must be invalidated")
	}
	if cl3.IsNodeAffected("leaf-a") || cl3.IsNodeAffected("leaf-c") || cl3.IsNodeAffected("goal-root") {
		t.Errorf("nodes independent of fact-b must remain preserved: %+v", cl3)
	}
}

func TestVerifyStrictLineage_R12(t *testing.T) {
	raw := []byte(`{"spec":"strict-v1"}`)
	sum := sha256.Sum256(raw)
	rawSHA := hex.EncodeToString(sum[:])

	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{Name: "spec.json", Digest: map[string]string{"sha256": rawSHA}},
		},
		PredicateType: oath.PredicateTypeSpecChange,
		Predicate:     json.RawMessage(`{"schema_version":"oath.spec-change.v1"}`),
	}
	env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceSpec, "", priv)
	if err != nil {
		t.Fatalf("SignStatement failed: %v", err)
	}
	signers := []oath.SignerIdentity{
		{Principal: "alice", Role: "maintainer", PublicKey: pubLine},
	}

	cfg := &StrictConfig{
		Enabled:            true,
		ExpectedSpecCommit: "commit-2",
		ExpectedRawSHA256:  rawSHA,
		RequireCryptoEnv:   true,
		SignedEnvelope:     env,
		AllowedSigners:     signers,
		EvaluationTime:     time.Now().UTC(),
		Lineage: []SpecLineageLink{
			{CommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env},
			{CommitOID: "commit-2", ParentCommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env},
		},
	}

	if err := VerifyStrictLineage(cfg, "commit-2", raw); err != nil {
		t.Fatalf("valid strict lineage failed: %v", err)
	}

	// Tampered raw bytes at same commit -> StatusPolicyViolation / ReasonSpecMismatch.
	assertGateErr(t, VerifyStrictLineage(cfg, "commit-2", []byte(`{"spec":"tampered"}`)), oath.StatusPolicyViolation, oath.ReasonSpecMismatch)

	// Protected spec commit advanced mid-gate -> StatusStale / ReasonSpecAdvanced.
	assertGateErr(t, VerifyStrictLineage(cfg, "commit-3", raw), oath.StatusStale, oath.ReasonSpecAdvanced)

	// Broken parent chain -> StatusPolicyViolation.
	badChain := *cfg
	badChain.Lineage = []SpecLineageLink{
		{CommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env},
		{CommitOID: "commit-2", ParentCommitOID: "commit-other", RawSHA256: rawSHA, Envelope: env},
	}
	assertGateErr(t, VerifyStrictLineage(&badChain, "commit-2", raw), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
}

func TestGenerateRoundtripQueries_R16(t *testing.T) {
	// Bare backtranslation + hash + pass flag MUST be rejected!
	_, err := GenerateRoundtripQueries(RoundtripInput{
		LeafID:               "leaf-a",
		BlindBacktranslation: "x is positive",
		ComparisonHash:       strings.Repeat("a", 64),
		ReportedPass:         true,
	})
	assertGateErr(t, err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Valid complete input with independent reconstruction isolation.
	valid := RoundtripInput{
		LeafID:                             "leaf-a",
		SharedSignature:                    "(declare-const x Int)",
		Domain:                             "(assert (> x 0))",
		OriginalFormulaBytes:               []byte("(>= (+ x 1) 2)"),
		BlindBacktranslation:               "x plus one is at least two",
		ReconstructedFormulaBytes:          []byte("(>= (+ x 1) 2)"),
		OriginalExcludedFromReconstruction: true,
		ReconstructionContextIncluded:      []string{"shared_signature", "domain", "blind_backtranslation"},
		StatementMappings: []StatementMapping{
			{StatementID: "stmt-1", NodeID: "leaf-a", FormulaTerm: "(>= (+ x 1) 2)", Kind: "guarantee"},
		},
		RequiredStatementIDs: []string{"stmt-1"},
	}
	q1, err := GenerateRoundtripQueries(valid)
	if err != nil {
		t.Fatalf("GenerateRoundtripQueries failed: %v", err)
	}
	if q1.UsedTranslationLLM {
		t.Fatalf("deterministic roundtrip must never invoke a translation LLM")
	}
	if q1.EquivalenceExpected != "unsat" || !strings.Contains(q1.EquivalenceQuery, "(assert (not (= _oath_orig _oath_recon)))") {
		t.Fatalf("unexpected equivalence query: %+v", q1)
	}
	if q1.PremiseSATExpected != "sat" || !strings.Contains(q1.PremiseSATQuery, "(check-sat)") {
		t.Fatalf("unexpected premise_sat query: %+v", q1)
	}
	// Determinism check.
	q2, err := GenerateRoundtripQueries(valid)
	if err != nil || q1.EquivalenceQuerySHA != q2.EquivalenceQuerySHA || q1.PremiseSATQuerySHA != q2.PremiseSATQuerySHA {
		t.Fatalf("roundtrip generator not deterministic: %v", err)
	}

	// Leaking original formula into reconstruction context MUST be rejected!
	leaked := valid
	leaked.ReconstructionContextIncluded = []string{"shared_signature", "original_formula"}
	assertGateErr(t, errOf(GenerateRoundtripQueries(leaked)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	// OriginalExcludedFromReconstruction == false MUST be rejected!
	notExcluded := valid
	notExcluded.OriginalExcludedFromReconstruction = false
	assertGateErr(t, errOf(GenerateRoundtripQueries(notExcluded)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	// Forbidden SMT directive inside formula bytes MUST be rejected!
	badDir := valid
	badDir.OriginalFormulaBytes = []byte("(and true (exit))")
	assertGateErr(t, errOf(GenerateRoundtripQueries(badDir)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
}

func errOf(_ any, err error) error { return err }
