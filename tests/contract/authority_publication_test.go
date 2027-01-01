package contract_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

// R44: Duplicate CI events idempotent; conflicting authoritative outcomes block in BOTH arrival orders;
// proven transient infra fault retries full group within budget; late/superseded worker has zero authority;
// genuine domain failure persists across identical effective inputs.
func TestR44_SchedulerIdempotencyConflictsBothOrdersInfraRetryAndPersistentFailure(t *testing.T) {
	// 1. Duplicate CI events idempotent + transient infra retry + late worker zero authority.
	sched := runner.NewGroupScheduler(2, 4)
	gKey := runner.GroupKey{ProjectID: testProjectID, EffectiveInputDigest: "digest-r44-a", Profile: testProfile, Purpose: "contract", Group: testGroup}
	runID, dup, err := sched.Plan(gKey, "run-1", "worker-a")
	if err != nil || dup || runID != "run-1" {
		t.Fatalf("Plan failed: %s dup=%v err=%v", runID, dup, err)
	}
	payload := []byte(`{"case":"TestA","status":"pass"}`)
	if d, err := sched.RecordEvent(gKey, "run-1", "evt-1", "TestA", oath.CasePass, payload); err != nil || d {
		t.Fatalf("first event failed: dup=%v err=%v", d, err)
	}
	// Redeliver identical event -> idempotent.
	if d, err := sched.RecordEvent(gKey, "run-1", "evt-1", "TestA", oath.CasePass, payload); err != nil || d {
		t.Fatalf("idempotent redelivery failed: dup=%v err=%v", d, err)
	}
	// Complete as proven transient infra fault -> retryable within budget.
	if err := sched.CompleteAttempt(gKey, "run-1", &oath.RunResult{
		RunID:          "run-1",
		InfraFault:     true,
		ExecutionError: oath.SomeExecutionError(oath.ReasonInfraFault),
		DomainVerdict:  oath.VerdictUnknown,
	}); err != nil {
		t.Fatalf("CompleteAttempt infra fault: %v", err)
	}
	if err := sched.RetryInfraFault(gKey, "run-1", "run-2", "worker-b"); err != nil {
		t.Fatalf("RetryInfraFault: %v", err)
	}
	// Late superseded worker has zero authority.
	var ge *oath.GateError
	if _, err := sched.RecordEvent(gKey, "run-1", "evt-late", "TestA", oath.CasePass, payload); !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
		t.Fatalf("late superseded worker must be rejected, got %v", err)
	}

	// 2. Conflicting authoritative outcomes freeze in BOTH arrival orders (pass-then-fail AND fail-then-pass).
	for _, order := range [][]oath.DomainVerdict{
		{oath.VerdictPass, oath.VerdictFail},
		{oath.VerdictFail, oath.VerdictPass},
	} {
		sOrder := runner.NewGroupScheduler(1, 4)
		okKey := runner.GroupKey{ProjectID: testProjectID, EffectiveInputDigest: "digest-order-" + string(order[0]), Profile: testProfile, Purpose: "contract", Group: testGroup}
		if err := sOrder.RecordAuthoritativeOutcome(okKey, "r1", order[0], nil); err != nil {
			t.Fatalf("first authoritative outcome failed: %v", err)
		}
		if err := sOrder.RecordAuthoritativeOutcome(okKey, "r2", order[1], nil); !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
			t.Fatalf("contradiction (%s then %s) must freeze with authoritative_conflict, got %v", order[0], order[1], err)
		}
		if frozen, _ := sOrder.IsFrozen(okKey); !frozen {
			t.Fatalf("group must be frozen after contradiction (%s then %s)", order[0], order[1])
		}
	}

	// 3. Genuine domain failure persists across identical effective inputs.
	dfKey := runner.GroupKey{ProjectID: testProjectID, EffectiveInputDigest: "digest-domain-fail", Profile: testProfile, Purpose: "contract", Group: testGroup}
	if _, _, err := sched.Plan(dfKey, "run-df-1", "worker-c"); err != nil {
		t.Fatalf("Plan df1: %v", err)
	}
	if err := sched.CompleteAttempt(dfKey, "run-df-1", &oath.RunResult{
		RunID:          "run-df-1",
		DomainVerdict:  oath.VerdictFail,
		ExecutionError: oath.NullExecutionError(),
	}); err != nil {
		t.Fatalf("CompleteAttempt df1: %v", err)
	}
	if _, _, err := sched.Plan(dfKey, "run-df-2", "worker-d"); !errors.As(err, &ge) || ge.Status != oath.StatusFailed {
		t.Fatalf("genuine domain failure must persist across identical effective inputs, got %v", err)
	}

	// 4. Gate evaluator also detects conflicting authoritative verdicts in BOTH orders.
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"x.go": "package x\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"x.go": "package x\n// v2\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestX")
	oPass := e.makeImplOutcome("run-pass", cand, m, specDigest, e.passingObs("pkg/TestX"))
	oFail := e.makeImplOutcome("run-fail", cand, m, specDigest, e.passingObs("pkg/TestX"))
	oFail.DomainVerdict = oath.VerdictFail
	oFail.Implementation.ObservedCases[0].Status = oath.CaseFail

	for _, pair := range [][]*oath.VerifierOutcome{{oPass, oFail}, {oFail, oPass}} {
		in := e.baseGateInput(base, cand, specDigest, m, d, inv, pair[0])
		in.VerifierOutcomes = pair
		in.VerifiedSigners[pair[1].RunID] = e.verifierID
		res := e.evaluator.Evaluate(in)
		assertGateStatus(t, res, oath.StatusInconclusive, oath.ReasonAuthoritativeConflict)
	}

	RecordScenario(t, "R44", "duplicate events idempotent, conflicts freeze in both orders (scheduler & gate), infra retry within budget, late worker rejected, domain failure persists")
}

// R45: REAL Git git_beleg.py test: two distinct commits C1 != C2 with IDENTICAL tree T & diff —
// evidence for C1 or mismatched salt or different observable inputs is REJECTED for C2 even with no result cache!
func TestR45_IdenticalTreeDistinctCommitsSaltAndObservableInputsRejected(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"code.go": "package c\n"})
	c1 := commitFiles(t, e.repoDir, "c1", map[string]string{"code.go": "package c\n// exact same tree\n"})
	treeOID := runGit(t, e.repoDir, "rev-parse", c1+"^{tree}")
	c2 := commitTreeWithParent(t, e.repoDir, treeOID, base, "c2 identical tree different commit SHA")
	if c1 == c2 {
		t.Fatal("expected distinct commits C1 != C2")
	}
	if runGit(t, e.repoDir, "rev-parse", c2+"^{tree}") != treeOID {
		t.Fatal("expected identical tree OID for C1 and C2")
	}

	m2 := e.makeManifest(c2)
	d2 := e.makeDiff(base, c2)
	inv := e.defaultInventory("pkg/TestBeleg")

	// Evidence produced for C1 (same tree T!) MUST be rejected for C2.
	outC1 := e.makeImplOutcome("run-r45-c1", c1, e.makeManifest(c1), specDigest, e.passingObs("pkg/TestBeleg"))
	inC2 := e.baseGateInput(base, c2, specDigest, m2, d2, inv, outC1)
	resC1ForC2 := e.evaluator.Evaluate(inC2)
	assertGateStatus(t, resC1ForC2, oath.StatusFailed, oath.ReasonObservableInputsMismatch)

	// Mismatched salt MUST be rejected even with matching commit C2 and no result cache.
	outBadSalt := e.makeImplOutcome("run-r45-salt", c2, m2, specDigest, e.passingObs("pkg/TestBeleg"))
	outBadSalt.Salt = "stale-salt-xyz"
	inBadSalt := e.baseGateInput(base, c2, specDigest, m2, d2, inv, outBadSalt)
	resBadSalt := e.evaluator.Evaluate(inBadSalt)
	assertGateStatus(t, resBadSalt, oath.StatusFailed, oath.ReasonSaltMismatch)

	// Direct ValidateVerifierOutcome also rejects mismatched salt and observable_inputs_digest.
	rawBad, _ := json.Marshal(outBadSalt)
	if _, err := receipt.ValidateVerifierOutcome(rawBad, e.pol.Salt, ""); err == nil {
		t.Fatal("ValidateVerifierOutcome must reject mismatched salt")
	}
	outC2 := e.makeImplOutcome("run-r45-ok", c2, m2, specDigest, e.passingObs("pkg/TestBeleg"))
	rawC2, _ := json.Marshal(outC2)
	if _, err := receipt.ValidateVerifierOutcome(rawC2, e.pol.Salt, sha256Hex([]byte("different-observable-inputs"))); err == nil {
		t.Fatal("ValidateVerifierOutcome must reject mismatched observable_inputs_digest")
	}

	RecordScenario(t, "R45", "distinct commits C1!=C2 with identical tree T reject C1 evidence for C2; mismatched salt and observable_inputs_digest rejected")
}

// R46: Wrong DSSE payloadType, duplicate JSON key at nested depth, missing execution_error vs explicit null,
// wrong signer role, signed failing verdict, unverified Tier 2, truncated stream ALL rejected!
func TestR46_DSSEDuplicateKeyNullableErrorSignerRoleIsolationAndTruncatedStream(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"v.go": "package v\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"v.go": "package v\n// ok\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestV")

	out := e.makeImplOutcome("run-r46", cand, m, specDigest, e.passingObs("pkg/TestV"))
	predBytes, _ := json.Marshal(out)
	stmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: "cand", Digest: map[string]string{"sha256": sha256Hex([]byte(cand))}}},
		PredicateType: oath.PredicateTypeVerifierOutcome,
		Predicate:     predBytes,
	}
	env := e.signStatementDSSE(stmt, oath.SSHSIGNamespaceVerifier, e.verifierID, e.verifierPriv)

	// Valid envelope verifies.
	if _, _, err := receipt.VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.verifierID}, []string{"verifier"}); err != nil {
		t.Fatalf("valid DSSE envelope failed: %v", err)
	}

	// 1. Wrong DSSE payloadType rejected.
	badType := *env
	badType.PayloadType = "application/json"
	if _, _, err := receipt.VerifyEnvelope(&badType, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.verifierID}, []string{"verifier"}); err == nil {
		t.Fatal("wrong DSSE payloadType must be rejected")
	}

	// 2. Duplicate JSON key at nested depth rejected BEFORE decode.
	dupNested := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"` + sha256Hex([]byte("x")) + `","sha256":"` + sha256Hex([]byte("x")) + `"}}],"predicateType":"https://oath.dev/verifier/v1.2","predicate":{}}`
	if err := receipt.RejectDuplicateKeys([]byte(dupNested)); err == nil {
		t.Fatal("nested duplicate JSON key must be rejected")
	}
	dupEnv := &oath.DSSEEnvelope{
		PayloadType: oath.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString([]byte(dupNested)),
		Signatures:  env.Signatures,
	}
	if _, _, err := receipt.VerifyEnvelope(dupEnv, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.verifierID}, []string{"verifier"}); err == nil {
		t.Fatal("DSSE with nested duplicate JSON key must be rejected")
	}

	// 3. Missing execution_error key vs explicit null rejected.
	var rawMap map[string]any
	_ = json.Unmarshal(predBytes, &rawMap)
	delete(rawMap, "execution_error")
	noErrBytes, _ := json.Marshal(rawMap)
	if _, err := receipt.ValidateVerifierOutcome(noErrBytes, e.pol.Salt, ""); err == nil {
		t.Fatal("missing execution_error key must be rejected (absent != null)")
	}

	// 4. Wrong signer role (agent signing verifier outcome) rejected.
	agentEnv := e.signStatementDSSE(stmt, oath.SSHSIGNamespaceVerifier, e.agentID, e.agentPriv)
	if _, _, err := receipt.VerifyEnvelope(agentEnv, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.agentID}, []string{"verifier"}); err == nil {
		t.Fatal("agent signer role must be rejected for verifier outcome")
	}
	inRole := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	inRole.VerifiedSigners[out.RunID] = e.agentID
	assertGateStatus(t, e.evaluator.Evaluate(inRole), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// 5. Signed failing verdict rejected.
	failOut := e.makeImplOutcome("run-r46-fail", cand, m, specDigest, e.passingObs("pkg/TestV"))
	failOut.DomainVerdict = oath.VerdictFail
	inFail := e.baseGateInput(base, cand, specDigest, m, d, inv, failOut)
	assertGateStatus(t, e.evaluator.Evaluate(inFail), oath.StatusFailed, oath.ReasonRequiredCaseFailed)

	// 6. Unverified Tier 2 (missing property) rejected.
	unverOut := e.makeImplOutcome("run-r46-tier", cand, m, specDigest, e.passingObs("pkg/TestV"))
	unverOut.ActualIsolationProps.NetworkDenied = false
	inUnver := e.baseGateInput(base, cand, specDigest, m, d, inv, unverOut)
	assertGateStatus(t, e.evaluator.Evaluate(inUnver), oath.StatusInconclusive, oath.ReasonUnverifiedIsolation)

	// 7. Truncated / incomplete evidence rejected.
	incOut := e.makeImplOutcome("run-r46-trunc", cand, m, specDigest, e.passingObs("pkg/TestV"))
	incOut.Complete = false
	inInc := e.baseGateInput(base, cand, specDigest, m, d, inv, incOut)
	assertGateStatus(t, e.evaluator.Evaluate(inInc), oath.StatusInconclusive, oath.ReasonIncompleteExecution)

	RecordScenario(t, "R46", "wrong DSSE payloadType, nested duplicate key, missing execution_error, wrong role, signed fail, unverified Tier2, and incomplete evidence all rejected")
}

// R47: Agent-signed, generic, expired, wrong-target, replayed waiver rejected;
// meaning approval CANNOT waive a downgrade; service sig without personal proof/quorum rejected;
// one-use waiver consumed strictly on exact transition.
func TestR47_WaiverRestrictionsQuorumPersonalProofAndOneUse(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"go.work": "go 1.24\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"go.work": "go 1.25\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	diffRes, err := e.polEngine.ClassifyDiff(e.pol, d, m)
	if err != nil {
		t.Fatalf("ClassifyDiff: %v", err)
	}
	valid := e.makeValidWaiver(base, cand, m.TreeOID, diffRes.DiffDigest, specDigest, specDigest, diffRes.ControlPathsTouched)

	// Baseline valid waiver passes.
	if err := e.receiptSvc.ValidateWaiver(valid, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err != nil {
		t.Fatalf("valid waiver rejected: %v", err)
	}

	// Agent-signed rejected.
	wAgent := *valid
	wAgent.SignerRole = "agent"
	if err := e.receiptSvc.ValidateWaiver(&wAgent, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("agent-signed waiver must be rejected")
	}

	// Generic waiver rejected.
	wGen := *valid
	wGen.PermittedChange = "*"
	if err := e.receiptSvc.ValidateWaiver(&wGen, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("generic waiver must be rejected")
	}

	// Expired waiver rejected.
	wExp := *valid
	past := e.now.Add(-time.Minute)
	wExp.ExpiresAt = &past
	if err := e.receiptSvc.ValidateWaiver(&wExp, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("expired waiver must be rejected")
	}

	// Wrong-target waiver rejected.
	if err := e.receiptSvc.ValidateWaiver(valid, e.pol, base, "wrong-commit", m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("wrong-target waiver must be rejected")
	}

	// Meaning approval cannot waive control/downgrade.
	wMean := *valid
	wMean.DistinctFromMeaning = false
	if err := e.receiptSvc.ValidateWaiver(&wMean, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("meaning approval offered as waiver must be rejected")
	}

	// Service sig without personal proof / quorum rejected.
	wSvc := *valid
	wSvc.SignerRole = "service"
	wSvc.PersonalProofRef = ""
	wSvc.QuorumSigners = nil
	if err := e.receiptSvc.ValidateWaiver(&wSvc, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("service waiver without personal proof/quorum must be rejected")
	}

	// One-use waiver accepted once, rejected when already consumed (replayed).
	inv := e.defaultInventory("pkg/TestW")
	out := e.makeImplOutcome("run-r47", cand, m, specDigest, e.passingObs("pkg/TestW"))
	in1 := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	in1.Waivers = []*oath.Waiver{valid}
	assertGateStatus(t, e.evaluator.Evaluate(in1), oath.StatusEligible, oath.ReasonOK)

	in2 := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	in2.Waivers = []*oath.Waiver{valid}
	in2.ConsumedWaiverIDs = map[string]bool{valid.WaiverID: true}
	assertGateStatus(t, e.evaluator.Evaluate(in2), oath.StatusReviewRequired, oath.ReasonWaiverAlreadyConsumed)

	RecordScenario(t, "R47", "agent/generic/expired/wrong-target/meaning-only/service-no-proof/replayed waivers rejected; one-use waiver consumed on exact transition")
}

// R48: Real Git head advance during evaluation -> StatusStale / ReasonHeadAdvanced preserving valid semantic approval.
func TestR48_HeadAdvanceDuringEvaluationPreservesSemanticApproval(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	newSpec := sha256Hex([]byte("spec-v2"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"h.go": "package h\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"h.go": "package h\n// cand\n"})
	advanced := commitFiles(t, e.repoDir, "other merge advanced head", map[string]string{"other.go": "package other\n"})
	runGit(t, e.repoDir, "update-ref", testTargetRef, advanced)

	key := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-48"}
	if _, err := e.reviewStore.RecordEvent(oath.AssignmentRecord{
		Key:                 key,
		Scope:               "spec",
		Revision:            1,
		State:               oath.AssignmentApproved,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-r48",
		ParentSpecDigest:    parentSpec,
		EffectiveSpecDigest: newSpec,
		AuthorizationProof:  "sshsig:alice-48",
		RecordedAt:          e.now,
	}); err != nil {
		t.Fatalf("record approval: %v", err)
	}

	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestH")
	out := e.makeImplOutcome("run-r48", cand, m, newSpec, e.passingObs("pkg/TestH"))
	in := e.baseGateInput(base, cand, newSpec, m, d, inv, out)
	in.ParentSpecDigest = parentSpec
	in.CandidateSpecDigest = newSpec
	in.AssignmentSnapshot = e.reviewStore.Snapshot("s-48", []oath.AssignmentKey{key})
	in.LiveHeadCommit = runGit(t, e.repoDir, "rev-parse", testTargetRef)

	res := e.evaluator.Evaluate(in)
	assertGateStatus(t, res, oath.StatusStale, oath.ReasonHeadAdvanced)

	// Semantic approval remains intact in store for recompute on new head.
	latest, ok := e.reviewStore.Latest(key)
	if !ok || latest.State != oath.AssignmentApproved || latest.EffectiveSpecDigest != newSpec {
		t.Fatalf("semantic approval should be preserved after head_advanced: %+v", latest)
	}

	RecordScenario(t, "R48", "head advance returns stale/head_advanced while preserving valid semantic approval")
}

// R49: Setup check blocks competing unverified write/rewind paths;
// green PR with rewritten SHA or non-sole-parent rejected; B1 fallback when unverified.
func TestR49_SetupQualificationCompetingWritePathsAndSoleParent(t *testing.T) {
	e := newTestEnv(t)
	base := commitFiles(t, e.repoDir, "base", map[string]string{"p.go": "package p\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"p.go": "package p\n// c1\n"})
	side := commitTreeWithParent(t, e.repoDir, runGit(t, e.repoDir, "rev-parse", base+"^{tree}"), base, "side branch")
	// Create a 2-parent merge commit (NOT sole-parent B -> C!).
	mergeCommit := runGit(t, e.repoDir, "commit-tree", runGit(t, e.repoDir, "rev-parse", cand+"^{tree}"), "-p", base, "-p", side, "-m", "merge commit")
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)

	bStore, _ := publish.NewBindingStore(filepath.Join(t.TempDir(), "b49.json"))
	pub := publish.NewPublisher(e.git, bStore, e.pol.TrustEpoch)

	// Competing write path forces B1 fallback.
	qualComp, err := pub.QualifySetup(context.Background(), testTargetRef, []string{"direct-push-bypass"}, true)
	if err != nil {
		t.Fatalf("QualifySetup competing: %v", err)
	}
	if qualComp.Qualified || qualComp.RecommendedMode != oath.ModeObserve || qualComp.ReasonCode != oath.ReasonCompetingWritePath {
		t.Fatalf("competing write path must fall back to B1 observe: %+v", qualComp)
	}

	// Unverified writer forces B1 fallback (local git plumbing also honestly flags direct_ref as competing write path).
	qualUnver, err := pub.QualifySetup(context.Background(), testTargetRef, nil, false)
	if err != nil {
		t.Fatalf("QualifySetup unverified: %v", err)
	}
	if qualUnver.Qualified || qualUnver.RecommendedMode != oath.ModeObserve ||
		(qualUnver.ReasonCode != oath.ReasonWriterNotQualified && qualUnver.ReasonCode != oath.ReasonCompetingWritePath) {
		t.Fatalf("unverified writer must fall back to B1 observe: %+v", qualUnver)
	}
	hasWriterBlocker := false
	for _, b := range qualUnver.Blockers {
		if strings.Contains(b, "writer identity is not verified") {
			hasWriterBlocker = true
		}
	}
	if !hasWriterBlocker {
		t.Fatalf("expected writer identity blocker in %+v", qualUnver.Blockers)
	}

	// Non-sole-parent merge commit rejected at PublishTransition.
	specDigest := sha256Hex([]byte("spec-v1"))
	view := e.makeView(base, "")
	rec := &oath.AdmissionReceipt{
		SchemaVersion:      oath.SchemaVersionAdmission,
		ProjectID:          testProjectID,
		TargetRef:          testTargetRef,
		BaseCommit:         base,
		CandidateCommit:    mergeCommit,
		View:               view,
		TrustEpoch:         e.pol.TrustEpoch,
		ExpectedSpecDigest: specDigest,
		ActualSpecDigest:   specDigest,
		Status:             oath.StatusEligible,
	}
	pubRes, err := pub.PublishTransition(context.Background(), testTargetRef, rec, sha256Hex([]byte("r49-merge")), view, e.pol.TrustEpoch, e.now)
	if err == nil || pubRes.Status != oath.StatusPolicyViolation {
		t.Fatalf("non-sole-parent commit must be rejected: %+v err=%v", pubRes, err)
	}

	RecordScenario(t, "R49", "competing write path and unverified writer fall back to B1; non-sole-parent merge commit rejected")
}

// R50: Real Git crash-after-publish reconciliation: exact B -> C already landed + even after subsequent commit C2 ->
// returns existing StatusLanded with write-once bound receipt; crash-before-publish at B -> retryable after revalidation.
func TestR50_CrashBeforeAndAfterPublishReconciliation(t *testing.T) {
	e := newTestEnv(t)
	base := commitFiles(t, e.repoDir, "base", map[string]string{"r.go": "package r\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"r.go": "package r\n// cand\n"})
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)

	bStore, err := publish.NewBindingStore(filepath.Join(t.TempDir(), "b50.json"))
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}
	pub := publish.NewPublisher(e.git, bStore, e.pol.TrustEpoch)

	view := e.makeView(base, "")
	recDigest := sha256Hex([]byte("receipt-r50"))
	rec := &oath.AdmissionReceipt{
		SchemaVersion:   oath.SchemaVersionAdmission,
		ProjectID:       testProjectID,
		TargetRef:       testTargetRef,
		BaseCommit:      base,
		CandidateCommit: cand,
		View:            view,
		TrustEpoch:      e.pol.TrustEpoch,
		Status:          oath.StatusEligible,
	}
	key := oath.ReceiptBindingKey{ProjectID: testProjectID, TargetRef: testTargetRef, BaseCommit: base, CandidateCommit: cand}

	// 1. Crash before publication: binding exists, targetRef still at B -> retryable_after_revalidation.
	if _, created, err := bStore.BindEligible(key, rec, recDigest); err != nil || !created {
		t.Fatalf("BindEligible: created=%v err=%v", created, err)
	}
	recBefore, err := pub.ReconcileAfterCrash(context.Background(), testTargetRef, key, recDigest)
	if err != nil || recBefore.State != publish.ReconcileRetryableAfterReval {
		t.Fatalf("crash-before-publish expected retryable_after_revalidation: %+v err=%v", recBefore, err)
	}

	// 2. Real conditional publish B -> C succeeds (simulating response loss after ref update).
	pubRes, err := pub.PublishTransition(context.Background(), testTargetRef, rec, recDigest, view, e.pol.TrustEpoch, e.now)
	if err != nil || !pubRes.Landed || pubRes.Status != oath.StatusLanded {
		t.Fatalf("PublishTransition failed: %+v err=%v", pubRes, err)
	}
	recAtC, err := pub.ReconcileAfterCrash(context.Background(), testTargetRef, key, recDigest)
	if err != nil || recAtC.State != publish.ReconcileLanded || recAtC.Status != oath.StatusLanded || !recAtC.BindingMatched {
		t.Fatalf("crash-after-publish at C expected landed: %+v err=%v", recAtC, err)
	}

	// 3. Even after subsequent commit C2 lands on top of C, reconciliation still returns StatusLanded!
	c2 := commitFiles(t, e.repoDir, "c2 subsequent merge", map[string]string{"r2.go": "package r\n"})
	runGit(t, e.repoDir, "update-ref", testTargetRef, c2)
	recAfterC2, err := pub.ReconcileAfterCrash(context.Background(), testTargetRef, key, recDigest)
	if err != nil || recAfterC2.State != publish.ReconcileLanded || recAfterC2.Status != oath.StatusLanded || !recAfterC2.BindingMatched {
		t.Fatalf("crash-after-publish after C2 expected landed: %+v err=%v", recAfterC2, err)
	}

	RecordScenario(t, "R50", "crash-before-publish retryable at B; crash-after-publish reconciled landed at C and after subsequent commit C2")
}

// R51: Revocation/expiry at publication blocks; AdminRecover suspends & bumps trust epoch.
func TestR51_ExpiryRevocationAndAdminRecoverTrustEpoch(t *testing.T) {
	e := newTestEnv(t)
	base := commitFiles(t, e.repoDir, "base", map[string]string{"s.go": "package s\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"s.go": "package s\n// v2\n"})
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)

	bStore, _ := publish.NewBindingStore(filepath.Join(t.TempDir(), "b51.json"))
	pub := publish.NewPublisher(e.git, bStore, e.pol.TrustEpoch)
	view := e.makeView(base, "")

	// 1. Expired receipt at publication blocks.
	past := e.now.Add(-time.Second)
	expiredRec := &oath.AdmissionReceipt{
		SchemaVersion:   oath.SchemaVersionAdmission,
		ProjectID:       testProjectID,
		TargetRef:       testTargetRef,
		BaseCommit:      base,
		CandidateCommit: cand,
		View:            view,
		TrustEpoch:      e.pol.TrustEpoch,
		ExpiresAt:       &past,
		Status:          oath.StatusEligible,
	}
	pubExp, err := pub.PublishTransition(context.Background(), testTargetRef, expiredRec, sha256Hex([]byte("exp")), view, e.pol.TrustEpoch, e.now)
	if err == nil || pubExp.Status != oath.StatusFailed || pubExp.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("expired receipt must be blocked at publication: %+v err=%v", pubExp, err)
	}

	// 2. AdminRecover suspends publication and bumps trust epoch.
	newEpoch := pub.AdminRecover(0)
	if !pub.IsSuspended() || newEpoch <= e.pol.TrustEpoch {
		t.Fatalf("AdminRecover must suspend and bump trust epoch: suspended=%v epoch=%d", pub.IsSuspended(), newEpoch)
	}
	validRec := *expiredRec
	validRec.ExpiresAt = nil
	pubSusp, err := pub.PublishTransition(context.Background(), testTargetRef, &validRec, sha256Hex([]byte("ok")), view, e.pol.TrustEpoch, e.now)
	if err == nil || pubSusp.Status != oath.StatusInconclusive {
		t.Fatalf("suspended publisher must block publication: %+v err=%v", pubSusp, err)
	}

	// After Resume, receipts from OLD trust epoch are STILL rejected as stale!
	pub.Resume()
	pubOldEpoch, err := pub.PublishTransition(context.Background(), testTargetRef, &validRec, sha256Hex([]byte("ok")), view, e.pol.TrustEpoch, e.now)
	if err == nil || pubOldEpoch.Status != oath.StatusStale {
		t.Fatalf("old trust epoch receipt must be rejected after AdminRecover+Resume: %+v err=%v", pubOldEpoch, err)
	}

	RecordScenario(t, "R51", "expired receipt blocked at publication; AdminRecover suspends and bumps trust epoch invalidating prior grants")
}

// R52: Non-cancellable pre-flight precedence: policy_violation overrides disclosure with allowlisted code only,
// quarantined AuditRecord records digest/bytes/truncation/retention, non-secret counterexample sanitized & capped <= 4 KiB.
func TestR52_PreflightPrecedenceAuditRecordAndCounterexampleSanitization(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"a.go": "package a\n"})
	cand := commitFiles(t, e.repoDir, "prohibited+review", map[string]string{
		"go.work":     "go 1.25\n",      // review_required
		"conftest.py": "import os\n",    // prohibited policy_violation
	})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestA")
	out := e.makeImplOutcome("run-r52", cand, m, specDigest, e.passingObs("pkg/TestA"))

	// policy_violation MUST take precedence over review_required and disclose only allowlisted code.
	res := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, out))
	assertGateStatus(t, res, oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation)
	for _, f := range res.Findings {
		if !oath.AllowlistedReasonCodes[f.ReasonCode] {
			t.Fatalf("non-allowlisted reason code disclosed: %q", f.ReasonCode)
		}
		if f.CaseID != "" || f.Path != "" || f.Counterexample != "" {
			t.Fatalf("policy_violation finding leaked extra details: %+v", f)
		}
	}

	// Quarantined AuditRecord captures full digest, original byte length, truncation flag, and retention policy.
	raw := []byte(strings.Repeat("AUDIT_LINE_DATA_", 100))
	ar, stored := receipt.BuildAuditRecord(raw, 256, oath.ReasonProhibitedControlMutation, "365d")
	if ar.IntegrityDigest != sha256Hex(raw) || uint64(ar.ByteSize) != uint64(len(raw)) || !ar.Truncated || ar.RetentionPolicy != "365d" || len(stored) != 256 {
		t.Fatalf("unexpected audit record: %+v storedLen=%d", ar, len(stored))
	}

	// Non-secret counterexample sanitized (ANSI/script removed) and capped <= 4 KiB.
	noisy := "\x1b[31mFAIL\x1b[0m <script>alert(1)</script> " + strings.Repeat("x", 6000)
	san := receipt.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonRequiredCaseFailed,
		CaseID:         "TestX",
		Counterexample: noisy,
	}, false)
	if strings.Contains(san.Counterexample, "\x1b") || strings.Contains(san.Counterexample, "<script") {
		t.Fatalf("counterexample not sanitized: %q", san.Counterexample[:64])
	}
	if len(san.Counterexample) > oath.MaxPeerWitnessBytes {
		t.Fatalf("counterexample exceeded 4 KiB cap: %d", len(san.Counterexample))
	}

	RecordScenario(t, "R52", "policy_violation overrides review_required with allowlisted code only, AuditRecord verified, counterexample sanitized <= 4 KiB")
}

// R55: Integrated tree & full untracked/staged file bytes verified across separate peer worktrees
// even when root git status is clean.
func TestR55_IntegratedPeerWorktreesVerifiedWithCleanRoot(t *testing.T) {
	e := newTestEnv(t)
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		"root.go": "package root\n",
	})
	wtDir := filepath.Join(t.TempDir(), "peer-wt")
	runGit(t, e.repoDir, "worktree", "add", "-b", "peer-branch", wtDir, base)
	defer func() {
		_ = os.RemoveAll(wtDir)
	}()

	// Root stays completely clean.
	if st := runGit(t, e.repoDir, "status", "--porcelain"); st != "" {
		t.Fatalf("expected clean root worktree, got %q", st)
	}

	// Peer worktree makes staged edit + brand new untracked file.
	writeFile(t, wtDir, "root.go", []byte("package root\n// peer staged edit\n"))
	runGit(t, wtDir, "add", "root.go")
	writeFile(t, wtDir, "peer_new.go", []byte("package root\n// peer new file\n"))
	if st := runGit(t, wtDir, "status", "--porcelain"); !strings.Contains(st, "root.go") || !strings.Contains(st, "peer_new.go") {
		t.Fatalf("expected staged + untracked files in peer worktree, got %q", st)
	}

	// Root STILL clean while peer commits integrated tree; verify full manifest bytes from root Git plumbing!
	runGit(t, wtDir, "add", "peer_new.go")
	runGit(t, wtDir, "commit", "-m", "peer integrated commit")
	peerCommit := runGit(t, wtDir, "rev-parse", "HEAD")
	if st := runGit(t, e.repoDir, "status", "--porcelain"); st != "" {
		t.Fatalf("expected root to stay clean, got %q", st)
	}

	m := e.makeManifest(peerCommit)
	if len(m.Entries) != 2 {
		t.Fatalf("expected 2 entries in integrated peer manifest, got %d", len(m.Entries))
	}
	wantNewSHA := sha256Hex([]byte("package root\n// peer new file\n"))
	foundNew := false
	for _, ent := range m.Entries {
		rawPath, _ := base64.StdEncoding.DecodeString(ent.PathBase64)
		if string(rawPath) == "peer_new.go" && ent.SHA256 == wantNewSHA {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("integrated manifest missing exact bytes of peer_new.go: %+v", m.Entries)
	}

	RecordScenario(t, "R55", "peer worktree staged + new file bytes verified via root Git plumbing manifest while root status stayed clean")
}

// R62: Physical cache tier/trust-domain separation, -count=1 on fresh protected Go runs,
// local cache rejected in CI, --no-cache enforcement.
func TestR62_PhysicalCacheSeparationCountOneAndNoCache(t *testing.T) {
	reg := runner.NewCachePartitionRegistry()
	baseDir := t.TempDir()
	tier2A := filepath.Join(baseDir, "tier2", "domain-a")
	tier2B := filepath.Join(baseDir, "tier2", "domain-b")
	tier3A := filepath.Join(baseDir, "tier3", "domain-a")
	if err := os.MkdirAll(tier2A, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(tier2B, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(tier3A, 0o700); err != nil {
		t.Fatal(err)
	}

	// Distinct (tier, trustDomain) directories register cleanly.
	if err := reg.Register(oath.Tier2, "domain-a", tier2A, true, false); err != nil {
		t.Fatalf("register tier2/domain-a: %v", err)
	}
	if err := reg.Register(oath.Tier2, "domain-b", tier2B, true, false); err != nil {
		t.Fatalf("register tier2/domain-b: %v", err)
	}
	if err := reg.Register(oath.Tier3, "domain-a", tier3A, true, false); err != nil {
		t.Fatalf("register tier3/domain-a: %v", err)
	}

	// Crossing tier boundary rejected.
	if err := runner.ValidateCacheConfig(oath.Tier3, "domain-a", tier2A, true, false); err == nil {
		t.Fatal("tier3 using tier2 cache dir must be rejected")
	}

	// Local user cache path rejected in CI mode.
	localCache := filepath.Join(baseDir, ".cache", "tier2", "domain-a")
	if err := runner.ValidateCacheConfig(oath.Tier2, "domain-a", localCache, true, false); err == nil {
		t.Fatal("local user cache path must be rejected in CI mode")
	}

	// --no-cache rejects non-empty cache directory.
	writeFile(t, tier2A, "warm.bin", []byte("cached"))
	if err := runner.ValidateCacheConfig(oath.Tier2, "domain-a", tier2A, true, true); err == nil {
		t.Fatal("--no-cache must reject populated cache directory")
	}

	// Protected Go runs force -count=1.
	if !runner.ShouldForceCountOne(oath.Tier2, false, true) || !runner.ShouldForceCountOne(oath.Tier1, true, false) {
		t.Fatal("expected ShouldForceCountOne true for Tier2/protected and noCache runs")
	}

	RecordScenario(t, "R62", "physical tier/domain cache separation enforced, local cache rejected in CI, --no-cache rejects warm dir, -count=1 forced")
}
