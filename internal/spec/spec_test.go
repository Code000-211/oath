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
	signLink := func(commit, parent, sha string) *oath.DSSEEnvelope {
		t.Helper()
		predBytes, err := json.Marshal(map[string]string{
			"commit_oid":        commit,
			"parent_commit_oid": parent,
			"raw_sha256":        sha,
		})
		if err != nil {
			t.Fatalf("marshal predicate: %v", err)
		}
		stmt := &oath.InTotoStatement{
			Type: oath.InTotoStatementTypeV1,
			Subject: []oath.InTotoSubject{
				{Name: "spec.json", Digest: map[string]string{"sha256": sha}},
			},
			PredicateType: oath.PredicateTypeSpecChange,
			Predicate:     predBytes,
		}
		e, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceSpec, "", priv)
		if err != nil {
			t.Fatalf("SignStatement failed: %v", err)
		}
		return e
	}
	env1 := signLink("commit-1", "", rawSHA)
	env2 := signLink("commit-2", "commit-1", rawSHA)
	signers := []oath.SignerIdentity{
		{Principal: "alice", Role: "maintainer", PublicKey: pubLine},
	}

	cfg := &StrictConfig{
		Enabled:            true,
		ExpectedSpecCommit: "commit-2",
		ExpectedRawSHA256:  rawSHA,
		RequireCryptoEnv:   true,
		SignedEnvelope:     env2,
		AllowedSigners:     signers,
		EvaluationTime:     time.Now().UTC(),
		Lineage: []SpecLineageLink{
			{CommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env1},
			{CommitOID: "commit-2", ParentCommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env2},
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
		{CommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env1},
		{CommitOID: "commit-2", ParentCommitOID: "commit-other", RawSHA256: rawSHA, Envelope: env2},
	}
	assertGateErr(t, VerifyStrictLineage(&badChain, "commit-2", raw), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// P0-24 Regression: RequireCryptoEnv: false with SignaturePresent: true and nil Envelope MUST fail closed!
	noEnv := *cfg
	noEnv.RequireCryptoEnv = false
	noEnv.SignedEnvelope = nil
	noEnv.Lineage = []SpecLineageLink{
		{CommitOID: "commit-1", RawSHA256: rawSHA, SignaturePresent: true},
		{CommitOID: "commit-2", ParentCommitOID: "commit-1", RawSHA256: rawSHA, SignaturePresent: true},
	}
	assertGateErr(t, VerifyStrictLineage(&noEnv, "commit-2", raw), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// P0-24 Regression: empty AllowedSigners MUST fail closed!
	noSigners := *cfg
	noSigners.AllowedSigners = nil
	assertGateErr(t, VerifyStrictLineage(&noSigners, "commit-2", raw), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// P0-24 Regression: replaying commit-1's signed envelope onto commit-2 MUST fail closed!
	replayedEnv := *cfg
	replayedEnv.SignedEnvelope = env1
	replayedEnv.Lineage = []SpecLineageLink{
		{CommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env1},
		{CommitOID: "commit-2", ParentCommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env1},
	}
	assertGateErr(t, VerifyStrictLineage(&replayedEnv, "commit-2", raw), oath.StatusPolicyViolation, oath.ReasonSpecMismatch)

	// P0-24 Regression: wrong parent_commit_oid inside signed predicate MUST fail closed!
	badParentEnv := signLink("commit-2", "wrong-parent", rawSHA)
	badPred := *cfg
	badPred.SignedEnvelope = badParentEnv
	badPred.Lineage = []SpecLineageLink{
		{CommitOID: "commit-1", RawSHA256: rawSHA, Envelope: env1},
		{CommitOID: "commit-2", ParentCommitOID: "commit-1", RawSHA256: rawSHA, Envelope: badParentEnv},
	}
	assertGateErr(t, VerifyStrictLineage(&badPred, "commit-2", raw), oath.StatusPolicyViolation, oath.ReasonSpecMismatch)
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
		PremiseFormulaBytes:                []byte("(> x 0)"),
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

	// P0-25 Regressions: whitespace-padded commands, quoted command symbols, comment/paren tricks,
	// (assert false) in Domain, non-declaration in SharedSignature, multiple terms.
	badPadded := valid
	badPadded.OriginalFormulaBytes = []byte("(and true ( exit ))")
	assertGateErr(t, errOf(GenerateRoundtripQueries(badPadded)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badQuoted := valid
	badQuoted.OriginalFormulaBytes = []byte("(and true (|check-sat|))")
	assertGateErr(t, errOf(GenerateRoundtripQueries(badQuoted)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badMulti := valid
	badMulti.OriginalFormulaBytes = []byte("true false")
	assertGateErr(t, errOf(GenerateRoundtripQueries(badMulti)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badDomFalse := valid
	badDomFalse.Domain = "(assert false)"
	assertGateErr(t, errOf(GenerateRoundtripQueries(badDomFalse)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badDomNotTrue := valid
	badDomNotTrue.Domain = "(assert (not true))"
	assertGateErr(t, errOf(GenerateRoundtripQueries(badDomNotTrue)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badDomCmd := valid
	badDomCmd.Domain = "( check-sat )\n(exit)"
	assertGateErr(t, errOf(GenerateRoundtripQueries(badDomCmd)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badDomReset := valid
	badDomReset.Domain = "(set-option :print-success false)"
	assertGateErr(t, errOf(GenerateRoundtripQueries(badDomReset)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badSig := valid
	badSig.SharedSignature = "(declare-const x Int) (assert (> x 0))"
	assertGateErr(t, errOf(GenerateRoundtripQueries(badSig)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	// P1-13 Regressions: mapping node_id != leaf_id and injected mapping formula_term.
	badMapNode := valid
	badMapNode.StatementMappings = []StatementMapping{
		{StatementID: "stmt-1", NodeID: "other-leaf", FormulaTerm: "(>= (+ x 1) 2)", Kind: "guarantee"},
	}
	assertGateErr(t, errOf(GenerateRoundtripQueries(badMapNode)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)

	badMapTerm := valid
	badMapTerm.StatementMappings = []StatementMapping{
		{StatementID: "stmt-1", NodeID: "leaf-a", FormulaTerm: "(and true ( exit ))", Kind: "guarantee"},
	}
	assertGateErr(t, errOf(GenerateRoundtripQueries(badMapTerm)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
}

func TestSpecAuditRegressions_P0_26_P1_13(t *testing.T) {
	// P0-26: R35 UncertainIndependence on untouched node must be marked affected when ANY change occurs.
	oldG := baseValidGraph()
	oldG.Nodes[2].UncertainIndependence = true // leaf-b (untouched!)
	newG := baseValidGraph()
	newG.Revision = "rev-2"
	newG.Nodes[2].UncertainIndependence = true
	newG.Nodes[1].Guarantees = []string{"changed_guarantee"} // leaf-a changes
	cl, err := ComputeAffectedClosure(oldG, newG)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure failed: %v", err)
	}
	if !cl.IsNodeAffected("leaf-a") || !cl.IsNodeAffected("leaf-b") {
		t.Fatalf("R35: untouched UncertainIndependence node leaf-b must be affected when leaf-a changes: %+v", cl)
	}

	// P0-26: R35 UncertainIndependence on transitively reached node triggers global invalidation.
	oldG2 := baseValidGraph()
	oldG2.Nodes[3].UncertainIndependence = true // leaf-c (reached via edge-a-c from leaf-a)
	newG2 := baseValidGraph()
	newG2.Revision = "rev-2"
	newG2.Nodes[3].UncertainIndependence = true
	newG2.Nodes[1].Guarantees = []string{"changed_guarantee"}
	cl2, err := ComputeAffectedClosure(oldG2, newG2)
	if err != nil {
		t.Fatalf("ComputeAffectedClosure transitive uncertain failed: %v", err)
	}
	if !cl2.GlobalInvalidated || !cl2.IsNodeAffected("leaf-b") {
		t.Fatalf("R35: transitively reached UncertainIndependence node must widen globally: %+v", cl2)
	}

	// P1-13: Self-loop rejected even when covered by a MutualDependencyGroup.
	gSelf := baseValidGraph()
	gSelf.Edges = append(gSelf.Edges, DependencyEdge{
		ID: "edge-self", Name: "self", ProviderID: "leaf-a", ConsumerID: "leaf-a",
	})
	gSelf.MutualGroups = []MutualDependencyGroup{
		{ID: "mg-self", NodeIDs: []string{"leaf-a", "leaf-c"}, CompositionRule: "induct", Justification: "test"},
	}
	assertGateErr(t, ValidateGraph(gSelf), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// P1-13: Empty Node.Statement rejected.
	gEmptyStmt := baseValidGraph()
	gEmptyStmt.Nodes[1].Statement = "   "
	assertGateErr(t, ValidateGraph(gEmptyStmt), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// P1-13: Inline exec in RequiredCases, Platform, Tolerances, Edge.Name, Mappings rejected.
	gRC := baseValidGraph()
	gRC.Nodes[1].RequiredCases = []string{"$(whoami)"}
	assertGateErr(t, ValidateGraph(gRC), oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)

	gPlat := baseValidGraph()
	gPlat.Nodes[1].Platform = "sh -c id"
	assertGateErr(t, ValidateGraph(gPlat), oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)

	gTol := baseValidGraph()
	gTol.Nodes[1].Tolerances = "`ls`"
	assertGateErr(t, ValidateGraph(gTol), oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)

	gEdgeName := baseValidGraph()
	gEdgeName.Edges[0].Name = "curl http://evil.example"
	assertGateErr(t, ValidateGraph(gEdgeName), oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)

	gMap := baseValidGraph()
	gMap.Nodes[1].Mappings = []MappingEntry{{SourceID: "s1", TargetID: "$(id)", Kind: "k"}}
	assertGateErr(t, ValidateGraph(gMap), oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)

	// P1-13: Invalid g.Strict rejected by ValidateGraph.
	gStrict := baseValidGraph()
	gStrict.Strict = &StrictConfig{Enabled: false}
	assertGateErr(t, ValidateGraph(gStrict), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// P1-R2-02: Bare logic Domain emits valid `(set-logic QF_LIA)` and trailing `;` comments
	// never comment out closing parentheses in define-fun / assert.
	rq, err := GenerateRoundtripQueries(RoundtripInput{
		LeafID:                               "leaf-a",
		SharedSignature:                      "(declare-const x Int)",
		Domain:                               "QF_LIA",
		OriginalFormulaBytes:                 []byte("(> x 0) ; orig trailing comment"),
		BlindBacktranslation:                 "x is strictly greater than zero",
		OriginalExcludedFromReconstruction:   true,
		ReconstructedFormulaBytes:            []byte("(> x 0) ; recon trailing comment"),
		PremiseFormulaBytes:                  []byte("(> x 0) ; premise trailing comment"),
		RequiredStatementIDs:                 []string{"stmt-1"},
		StatementMappings: []StatementMapping{
			{StatementID: "stmt-1", NodeID: "leaf-a", FormulaTerm: "(> x 0)", Kind: "guarantee"},
		},
	})
	if err != nil {
		t.Fatalf("P1-R2-02 roundtrip with bare logic and trailing comments failed: %v", err)
	}
	if !strings.Contains(rq.EquivalenceQuery, "(set-logic QF_LIA)") {
		t.Fatalf("expected (set-logic QF_LIA) in EquivalenceQuery, got:\n%s", rq.EquivalenceQuery)
	}
	if !strings.Contains(rq.PremiseSATQuery, "(set-logic QF_LIA)") {
		t.Fatalf("expected (set-logic QF_LIA) in PremiseSATQuery, got:\n%s", rq.PremiseSATQuery)
	}
	if _, err := parseSMTLibExprs("eq_query", rq.EquivalenceQuery); err != nil {
		t.Fatalf("EquivalenceQuery is not valid SMT-LIB 2.7: %v\n%s", err, rq.EquivalenceQuery)
	}
	if _, err := parseSMTLibExprs("sat_query", rq.PremiseSATQuery); err != nil {
		t.Fatalf("PremiseSATQuery is not valid SMT-LIB 2.7: %v\n%s", err, rq.PremiseSATQuery)
	}
	// P1-R3-01: (set-logic ...) MUST appear strictly BEFORE (declare-const ...) per SMT-LIB 2.7.
	if idxLogic, idxDecl := strings.Index(rq.EquivalenceQuery, "(set-logic QF_LIA)"), strings.Index(rq.EquivalenceQuery, "(declare-const x Int)"); idxLogic < 0 || idxDecl < 0 || idxLogic >= idxDecl {
		t.Fatalf("P1-R3-01: (set-logic) must precede (declare-const) in EquivalenceQuery:\n%s", rq.EquivalenceQuery)
	}
	if idxLogic, idxDecl := strings.Index(rq.PremiseSATQuery, "(set-logic QF_LIA)"), strings.Index(rq.PremiseSATQuery, "(declare-const x Int)"); idxLogic < 0 || idxDecl < 0 || idxLogic >= idxDecl {
		t.Fatalf("P1-R3-01: (set-logic) must precede (declare-const) in PremiseSATQuery:\n%s", rq.PremiseSATQuery)
	}
	// Combined (set-logic ...) + (assert ...) domain splits cleanly around sigStr.
	rqCombo, err := GenerateRoundtripQueries(RoundtripInput{
		LeafID:                             "leaf-a",
		SharedSignature:                    "(declare-const x Int)",
		Domain:                             "(set-logic QF_LIA)\n(assert (>= x 0))",
		OriginalFormulaBytes:               []byte("(> x 0)"),
		BlindBacktranslation:               "x is strictly positive",
		OriginalExcludedFromReconstruction: true,
		ReconstructedFormulaBytes:          []byte("(> x 0)"),
		PremiseFreeRule:                    true,
		RequiredStatementIDs:               []string{"stmt-1"},
		StatementMappings: []StatementMapping{
			{StatementID: "stmt-1", NodeID: "leaf-a", FormulaTerm: "(> x 0)", Kind: "guarantee"},
		},
	})
	if err != nil {
		t.Fatalf("combined set-logic + assert domain failed: %v", err)
	}
	iLogic := strings.Index(rqCombo.EquivalenceQuery, "(set-logic QF_LIA)")
	iDecl := strings.Index(rqCombo.EquivalenceQuery, "(declare-const x Int)")
	iDomAssert := strings.Index(rqCombo.EquivalenceQuery, "(assert (>= x 0))")
	if !(iLogic >= 0 && iLogic < iDecl && iDecl < iDomAssert) {
		t.Fatalf("expected set-logic < declare-const < domain-assert, got:\n%s", rqCombo.EquivalenceQuery)
	}
	// Duplicate (set-logic ...) rejected fail-closed.
	_, dupLogicErr := GenerateRoundtripQueries(RoundtripInput{
		LeafID:                             "leaf-a",
		SharedSignature:                    "(declare-const x Int)",
		Domain:                             "(set-logic QF_LIA)\n(set-logic QF_NIA)",
		OriginalFormulaBytes:               []byte("(> x 0)"),
		BlindBacktranslation:               "x is positive",
		OriginalExcludedFromReconstruction: true,
		ReconstructedFormulaBytes:          []byte("(> x 0)"),
		PremiseFormulaBytes:                []byte("(> x 0)"),
		RequiredStatementIDs:               []string{"stmt-1"},
		StatementMappings: []StatementMapping{
			{StatementID: "stmt-1", NodeID: "leaf-a", FormulaTerm: "(> x 0)", Kind: "guarantee"},
		},
	})
	assertGateErr(t, dupLogicErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// External review regression (R03/R06/R16): implication with impossible precondition
	// `(=> (and (> x 0) (< x 0)) (>= y 0))` MUST NOT silently fall back to the whole implication!
	implicationInput := RoundtripInput{
		LeafID:                             "leaf-imp",
		SharedSignature:                    "(declare-const x Int)\n(declare-const y Int)",
		Domain:                             "QF_LIA",
		OriginalFormulaBytes:               []byte("(=> (and (> x 0) (< x 0)) (>= y 0))"),
		BlindBacktranslation:               "if x > 0 and x < 0 then y >= 0",
		OriginalExcludedFromReconstruction: true,
		ReconstructedFormulaBytes:          []byte("(=> (and (> x 0) (< x 0)) (>= y 0))"),
		RequiredStatementIDs:               []string{"stmt-imp"},
		StatementMappings: []StatementMapping{
			{StatementID: "stmt-imp", NodeID: "leaf-imp", FormulaTerm: "(=> (and (> x 0) (< x 0)) (>= y 0))", Kind: "guarantee"},
		},
	}
	// 1. Missing PremiseFormulaBytes without PremiseFreeRule -> rejected fail-closed!
	assertGateErr(t, errOf(GenerateRoundtripQueries(implicationInput)), oath.StatusPolicyViolation, oath.ReasonRequiredCaseMissing)
	// 2. Setting PremiseFreeRule=true on an implication formula -> rejected fail-closed!
	impFree := implicationInput
	impFree.PremiseFreeRule = true
	assertGateErr(t, errOf(GenerateRoundtripQueries(impFree)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
	// 3. Explicit PremiseFormulaBytes produces exact precondition SAT query (not the vacuous implication).
	impExplicit := implicationInput
	impExplicit.PremiseFormulaBytes = []byte("(and (> x 0) (< x 0))")
	rqImp, err := GenerateRoundtripQueries(impExplicit)
	if err != nil {
		t.Fatalf("implication with explicit premise_formula_bytes failed: %v", err)
	}
	if !strings.Contains(rqImp.PremiseSATQuery, "(and (> x 0) (< x 0))") || strings.Contains(rqImp.PremiseSATQuery, "=>") {
		t.Fatalf("premise_sat query must assert only the explicit precondition, got:\n%s", rqImp.PremiseSATQuery)
	}

	// Neon Audit P0-2 Regressions: let-binding implications, double-negated implications,
	// boolean rewrites (or (not A) B), (ite A B true), (not (and A (not B))), implications/tautologies
	// inside premise_formula_bytes, premise_free_rule with kind=="premise", and empty () S-expressions.
	bypassFormulas := map[string]string{
		"let_binding": "(let ((p (=> (and (> x 0) (< x 0)) (>= y 0)))) p)",
		"double_neg":  "(not (not (=> (and (> x 0) (< x 0)) (>= y 0))))",
		"or_not":      "(or (not (and (> x 0) (< x 0))) (>= y 0))",
		"ite_true":    "(ite (and (> x 0) (< x 0)) (>= y 0) true)",
		"not_and_not": "(not (and (and (> x 0) (< x 0)) (not (>= y 0))))",
	}
	for name, formula := range bypassFormulas {
		in := implicationInput
		in.OriginalFormulaBytes = []byte(formula)
		in.ReconstructedFormulaBytes = []byte(formula)
		in.PremiseFreeRule = true
		assertGateErr(t, errOf(GenerateRoundtripQueries(in)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
		_ = name
	}
	for _, badPrem := range []string{
		"(=> (and (> x 0) (< x 0)) (>= y 0))",
		"(or (not (> x 0)) (>= y 0))",
		"true",
		"(not false)",
		"(= x x)",
	} {
		in := implicationInput
		in.PremiseFormulaBytes = []byte(badPrem)
		assertGateErr(t, errOf(GenerateRoundtripQueries(in)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
	}
	// premise_free_rule=true forbidden when statement_mappings declares kind=="premise".
	inWithPremKind := implicationInput
	inWithPremKind.OriginalFormulaBytes = []byte("(> x 0)")
	inWithPremKind.ReconstructedFormulaBytes = []byte("(> x 0)")
	inWithPremKind.PremiseFreeRule = true
	inWithPremKind.StatementMappings = []StatementMapping{
		{StatementID: "stmt-imp", NodeID: "leaf-imp", FormulaTerm: "(> x 0)", Kind: "premise"},
	}
	assertGateErr(t, errOf(GenerateRoundtripQueries(inWithPremKind)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
	// Empty S-expression () rejected.
	inEmptyList := implicationInput
	inEmptyList.OriginalFormulaBytes = []byte("()")
	inEmptyList.ReconstructedFormulaBytes = []byte("()")
	inEmptyList.PremiseFormulaBytes = []byte("(> x 0)")
	assertGateErr(t, errOf(GenerateRoundtripQueries(inEmptyList)), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// Neon Round 2 P0-1 Regressions: ALL 11 vacuous implication rewrites + 5 constant tautologies
	// + unrelated dummy premise rejected, AND PremiseNonTautologyQuery emitted for solver-level soundness!
	r2VacuousRewrites := map[string]string{
		"let_or_not":         "(let ((na (not (and (> x 0) (< x 0))))) (or na (>= y 0)))",
		"let_not_and_not":    "(let ((nb (not (>= y 0)))) (not (and (and (> x 0) (< x 0)) nb)))",
		"ite_not_false":      "(ite (and (> x 0) (< x 0)) (>= y 0) (not false))",
		"let_ite_true":       "(let ((t true)) (ite (and (> x 0) (< x 0)) (>= y 0) t))",
		"or_eq_false":        "(or (= (and (> x 0) (< x 0)) false) (>= y 0))",
		"or_distinct_true":   "(or (distinct (and (> x 0) (< x 0)) true) (>= y 0))",
		"eq_and_absorption":  "(= (and (and (> x 0) (< x 0)) (>= y 0)) (and (> x 0) (< x 0)))",
		"eq_or_absorption":   "(= (or (and (> x 0) (< x 0)) (>= y 0)) (>= y 0))",
		"xor_true_and":       "(xor true (and (and (> x 0) (< x 0)) (not (>= y 0))))",
		"not_and_eq_false":   "(not (and (and (> x 0) (< x 0)) (= (>= y 0) false)))",
		"arith_demorgan_or":  "(or (<= x 0) (>= x 0) (>= y 0))",
	}
	for name, formula := range r2VacuousRewrites {
		in := implicationInput
		in.OriginalFormulaBytes = []byte(formula)
		in.ReconstructedFormulaBytes = []byte(formula)
		in.PremiseFreeRule = true
		if _, err := GenerateRoundtripQueries(in); err == nil {
			t.Fatalf("R2-P0-1 REGRESSION: vacuous implication rewrite %q bypassed PremiseFreeRule!", name)
		}
	}
	for _, taut := range []string{
		"(not (not (not false)))",
		"(let ((t true)) t)",
		"(distinct true false)",
		"(xor true false)",
		"(= (not false) true)",
	} {
		in := implicationInput
		in.PremiseFormulaBytes = []byte(taut)
		if _, err := GenerateRoundtripQueries(in); err == nil {
			t.Fatalf("R2-P0-1 REGRESSION: constant tautology %q bypassed premise_formula_bytes!", taut)
		}
	}
	// Unrelated dummy premise (shares no symbol with antecedent x) MUST be rejected!
	inDummyPrem := implicationInput
	inDummyPrem.SharedSignature = "(declare-const x Int)\n(declare-const y Int)\n(declare-const z Int)"
	inDummyPrem.PremiseFormulaBytes = []byte("(> z 0)")
	assertGateErr(t, errOf(GenerateRoundtripQueries(inDummyPrem)), oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
	// Verify PremiseNonTautologyQuery is emitted cleanly for solver-level soundness.
	if rqImp.PremiseNonTautologyType != "premise_non_tautology" || rqImp.PremiseNonTautologyExpect != "sat" || !strings.Contains(rqImp.PremiseNonTautologyQuery, "(assert (not") || rqImp.PremiseNonTautologySHA == "" {
		t.Fatalf("expected PremiseNonTautologyQuery emitted, got %+v", rqImp)
	}
}

func errOf(_ any, err error) error { return err }
