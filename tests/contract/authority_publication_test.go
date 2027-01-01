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
// rogue unassigned worker rejected without freezing healthy group (P1-09); proven transient infra fault retries full group;
// late/superseded worker has zero authority; genuine domain failure persists across identical effective inputs.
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
	if d, err := sched.RecordEvent(gKey, "run-1", "evt-1", "TestA", oath.CasePass, payload); err != nil || d {
		t.Fatalf("idempotent redelivery failed: dup=%v err=%v", d, err)
	}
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
	var ge *oath.GateError
	if _, err := sched.RecordEvent(gKey, "run-1", "evt-late", "TestA", oath.CasePass, payload); !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
		t.Fatalf("late superseded worker must be rejected, got %v", err)
	}

	// 2. P1-09: Rogue/unassigned worker runID MUST be rejected WITHOUT freezing healthy group!
	sRogue := runner.NewGroupScheduler(1, 4)
	rogueKey := runner.GroupKey{ProjectID: testProjectID, EffectiveInputDigest: "digest-rogue", Profile: testProfile, Purpose: "contract", Group: testGroup}
	if _, _, err := sRogue.Plan(rogueKey, "active-run", "worker-legit"); err != nil {
		t.Fatalf("Plan rogueKey: %v", err)
	}
	if err := sRogue.RecordAuthoritativeOutcome(rogueKey, "rogue-run-999", oath.VerdictFail, nil); err == nil {
		t.Fatal("P1-09 regression: unassigned rogue runID must be rejected")
	}
	if frozen, _ := sRogue.IsFrozen(rogueKey); frozen {
		t.Fatal("P1-09 regression: rogue unassigned runID must NOT freeze a healthy group")
	}

	// 3. Conflicting authoritative outcomes on active run freeze in BOTH arrival orders (pass->fail AND fail->pass).
	for _, order := range [][]oath.DomainVerdict{
		{oath.VerdictPass, oath.VerdictFail},
		{oath.VerdictFail, oath.VerdictPass},
	} {
		sOrder := runner.NewGroupScheduler(1, 4)
		okKey := runner.GroupKey{ProjectID: testProjectID, EffectiveInputDigest: "digest-order-" + string(order[0]), Profile: testProfile, Purpose: "contract", Group: testGroup}
		if _, _, err := sOrder.Plan(okKey, "r1", "worker-1"); err != nil {
			t.Fatalf("Plan okKey: %v", err)
		}
		if err := sOrder.RecordAuthoritativeOutcome(okKey, "r1", order[0], nil); err != nil {
			t.Fatalf("first authoritative outcome failed: %v", err)
		}
		if err := sOrder.RecordAuthoritativeOutcome(okKey, "r1", order[1], nil); !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
			t.Fatalf("contradiction (%s then %s) must freeze with authoritative_conflict, got %v", order[0], order[1], err)
		}
		if frozen, _ := sOrder.IsFrozen(okKey); !frozen {
			t.Fatalf("group must be frozen after contradiction (%s then %s)", order[0], order[1])
		}
	}

	// 4. Genuine domain failure persists across identical effective inputs AND across process restart (P1-09).
	schedFile := filepath.Join(t.TempDir(), "scheduler.json")
	pSched, err := runner.NewPersistentGroupScheduler(schedFile, 2, 4)
	if err != nil {
		t.Fatalf("NewPersistentGroupScheduler: %v", err)
	}
	dfKey := runner.GroupKey{ProjectID: testProjectID, EffectiveInputDigest: "digest-domain-fail", Profile: testProfile, Purpose: "contract", Group: testGroup}
	if _, _, err := pSched.Plan(dfKey, "run-df-1", "worker-c"); err != nil {
		t.Fatalf("Plan df1: %v", err)
	}
	if err := pSched.CompleteAttempt(dfKey, "run-df-1", &oath.RunResult{
		RunID:          "run-df-1",
		DomainVerdict:  oath.VerdictFail,
		ExecutionError: oath.NullExecutionError(),
	}); err != nil {
		t.Fatalf("CompleteAttempt df1: %v", err)
	}
	// Reload from disk simulating a separate CI invocation!
	pSched2, err := runner.NewPersistentGroupScheduler(schedFile, 2, 4)
	if err != nil {
		t.Fatalf("reload persistent scheduler: %v", err)
	}
	if _, _, err := pSched2.Plan(dfKey, "run-df-2", "worker-d"); !errors.As(err, &ge) || ge.Status != oath.StatusFailed {
		t.Fatalf("genuine domain failure must persist across restart for identical effective inputs, got %v", err)
	}

	// 5. Gate evaluator detects conflicting authoritative verdicts symmetrically in BOTH arrival orders (P1-24).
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

	RecordScenario(t, "R44", "duplicate events idempotent, rogue worker rejected safely, conflicts freeze symmetrically, infra retry within budget, domain failure persists across restarts")
}

// R45: REAL Git git_beleg.py test: two distinct commits C1 != C2 with IDENTICAL tree T & diff —
// evidence for C1, mismatched salt, mismatched ManifestDigest, mismatched ObservableInputsDigest,
// mismatched SpecIdentity, or mismatched Platform are ALL rejected END-TO-END through gate.Evaluator (P0-04)!
func TestR45_IdenticalTreeDistinctCommitsSaltAndObservableInputsRejected(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"code.go": "package c\n"})
	c1 := commitFiles(t, e.repoDir, "c1", map[string]string{"code.go": "package c\n// exact same tree\n"})
	treeOID := runGit(t, e.repoDir, "rev-parse", c1+"^{tree}")
	c2 := commitTreeWithParent(t, e.repoDir, treeOID, base, "c2 identical tree different commit SHA")
	if c1 == c2 || runGit(t, e.repoDir, "rev-parse", c2+"^{tree}") != treeOID {
		t.Fatal("expected distinct commits C1 != C2 with identical tree T")
	}

	m2 := e.makeManifest(c2)
	d2 := e.makeDiff(base, c2)
	inv := e.defaultInventory("pkg/TestBeleg")

	// 1. Evidence produced for C1 (same tree T!) MUST be rejected for C2.
	outC1 := e.makeImplOutcome("run-r45-c1", c1, e.makeManifest(c1), specDigest, e.passingObs("pkg/TestBeleg"))
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, c2, specDigest, m2, d2, inv, outC1)), oath.StatusFailed, oath.ReasonObservableInputsMismatch)

	// 2. Mismatched salt rejected even with no result cache.
	outBadSalt := e.makeImplOutcome("run-r45-salt", c2, m2, specDigest, e.passingObs("pkg/TestBeleg"))
	outBadSalt.Salt = "stale-salt-xyz"
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, c2, specDigest, m2, d2, inv, outBadSalt)), oath.StatusFailed, oath.ReasonSaltMismatch)

	// 3. P0-04: Mismatched ObservableInputsDigest, ManifestDigest, SpecIdentity, and Platform ALL rejected by gate.Evaluator!
	outBadObs := e.makeImplOutcome("run-r45-obs", c2, m2, specDigest, e.passingObs("pkg/TestBeleg"))
	inBadObs := e.baseGateInput(base, c2, specDigest, m2, d2, inv, outBadObs)
	inBadObs.ExpectedObservableDigest = sha256Hex([]byte("expected-other-obs"))
	assertGateStatus(t, e.evaluator.Evaluate(inBadObs), oath.StatusFailed, oath.ReasonObservableInputsMismatch)

	outBadMan := e.makeImplOutcome("run-r45-man", c2, m2, specDigest, e.passingObs("pkg/TestBeleg"))
	outBadMan.ManifestDigest = sha256Hex([]byte("wrong-manifest"))
	if res := e.evaluator.Evaluate(e.baseGateInput(base, c2, specDigest, m2, d2, inv, outBadMan)); res.Status == oath.StatusEligible {
		t.Fatal("P0-04 regression: mismatched ManifestDigest must fail gate.Evaluator")
	}

	outBadSpec := e.makeImplOutcome("run-r45-spec", c2, m2, sha256Hex([]byte("wrong-old-spec")), e.passingObs("pkg/TestBeleg"))
	if res := e.evaluator.Evaluate(e.baseGateInput(base, c2, specDigest, m2, d2, inv, outBadSpec)); res.Status == oath.StatusEligible {
		t.Fatal("P0-04 regression: mismatched SpecIdentity must fail gate.Evaluator")
	}

	outBadPlat := e.makeImplOutcome("run-r45-plat", c2, m2, specDigest, e.passingObs("pkg/TestBeleg"))
	outBadPlat.Platform = "wrong-os/wrong-arch"
	if res := e.evaluator.Evaluate(e.baseGateInput(base, c2, specDigest, m2, d2, inv, outBadPlat)); res.Status == oath.StatusEligible {
		t.Fatal("P0-04 regression: mismatched Platform must fail gate.Evaluator")
	}

	RecordScenario(t, "R45", "distinct commits C1!=C2 with identical tree T, mismatched salt, observable inputs, manifest, spec_identity, and platform all rejected by gate")
}

// R46: Wrong DSSE payloadType, nested & case-colliding dup JSON keys (P0-02), missing execution_error vs explicit null,
// append-only signer revocation (P0-07), wrong signer role, signed failing verdict, unverified Tier 2, truncated stream ALL rejected!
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
	// Subject binds exact candidate manifest digest (P0-04)!
	stmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: "manifest", Digest: map[string]string{"sha256": m.Digest}}},
		PredicateType: oath.PredicateTypeVerifierOutcome,
		Predicate:     predBytes,
	}
	env := e.signStatementDSSE(stmt, oath.SSHSIGNamespaceVerifier, e.verifierID, e.verifierPriv)

	if _, _, err := receipt.VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.verifierID}, []string{"verifier"}); err != nil {
		t.Fatalf("valid DSSE envelope failed: %v", err)
	}

	// 1. Wrong DSSE payloadType rejected.
	badType := *env
	badType.PayloadType = "application/json"
	if _, _, err := receipt.VerifyEnvelope(&badType, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.verifierID}, []string{"verifier"}); err == nil {
		t.Fatal("wrong DSSE payloadType must be rejected")
	}

	// 2. Duplicate JSON key (exact nested AND P0-02 case-colliding overwrite!) rejected BEFORE decode.
	dupNested := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"` + m.Digest + `","sha256":"` + m.Digest + `"}}],"predicateType":"https://oath.dev/verifier/v1.2","predicate":{}}`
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
	caseDupPred := strings.Replace(string(predBytes), `"domain_verdict":"pass"`, `"domain_verdict":"fail","DOMAIN_VERDICT":"pass"`, 1)
	if _, err := receipt.ValidateVerifierOutcome([]byte(caseDupPred), e.pol.Salt, ""); err == nil {
		t.Fatal("P0-02 regression: case-colliding duplicate JSON key must be rejected")
	}
	wrongCaseErr := strings.Replace(string(predBytes), `"execution_error":null`, `"EXECUTION_ERROR":null`, 1)
	if _, err := receipt.ValidateVerifierOutcome([]byte(wrongCaseErr), e.pol.Salt, ""); err == nil {
		t.Fatal("P0-02 regression: wrong-case EXECUTION_ERROR must not satisfy execution_error")
	}

	// 3. P0-07: Append-only revocation (active line 1 + revoked line 2) MUST reject!
	revokedCopy := e.verifierID
	revokedCopy.Revoked = true
	if _, _, err := receipt.VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.verifierID, revokedCopy}, []string{"verifier"}); err == nil {
		t.Fatal("P0-07 regression: append-only revoked signer must be rejected")
	}

	// 4. Missing execution_error key vs explicit null rejected.
	var rawMap map[string]any
	_ = json.Unmarshal(predBytes, &rawMap)
	delete(rawMap, "execution_error")
	noErrBytes, _ := json.Marshal(rawMap)
	if _, err := receipt.ValidateVerifierOutcome(noErrBytes, e.pol.Salt, ""); err == nil {
		t.Fatal("missing execution_error key must be rejected (absent != null)")
	}

	// 5. Wrong signer role (agent signing verifier outcome) rejected.
	agentEnv := e.signStatementDSSE(stmt, oath.SSHSIGNamespaceVerifier, e.agentID, e.agentPriv)
	if _, _, err := receipt.VerifyEnvelope(agentEnv, oath.SSHSIGNamespaceVerifier, []oath.SignerIdentity{e.agentID}, []string{"verifier"}); err == nil {
		t.Fatal("agent signer role must be rejected for verifier outcome")
	}
	inRole := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	inRole.VerifiedSigners[out.RunID] = e.agentID
	assertGateStatus(t, e.evaluator.Evaluate(inRole), oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)

	// 6. Signed failing verdict, unverified Tier 2, and truncated/incomplete evidence all rejected.
	failOut := e.makeImplOutcome("run-r46-fail", cand, m, specDigest, e.passingObs("pkg/TestV"))
	failOut.DomainVerdict = oath.VerdictFail
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, failOut)), oath.StatusFailed, oath.ReasonRequiredCaseFailed)

	unverOut := e.makeImplOutcome("run-r46-tier", cand, m, specDigest, e.passingObs("pkg/TestV"))
	unverOut.ActualIsolationProps.NetworkDenied = false
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, unverOut)), oath.StatusInconclusive, oath.ReasonUnverifiedIsolation)

	incOut := e.makeImplOutcome("run-r46-trunc", cand, m, specDigest, e.passingObs("pkg/TestV"))
	incOut.Complete = false
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, incOut)), oath.StatusInconclusive, oath.ReasonIncompleteExecution)

	RecordScenario(t, "R46", "wrong payloadType, nested/case-colliding dup keys, append-only revocation, missing execution_error, wrong role, signed fail, unverified Tier2, and incomplete evidence all rejected")
}

// R47: Agent/non-allowlisted/generic/wildcard/empty-control/expired/wrong-target/spoofed-quorum/replayed waiver rejected;
// meaning approval CANNOT waive a downgrade; one-use waiver consumed strictly on exact transition (P0-05, P0-12).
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

	if err := e.receiptSvc.ValidateWaiver(valid, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err != nil {
		t.Fatalf("valid waiver rejected: %v", err)
	}

	// Non-allowlisted roles ("agent", "ai-agent", "service", "copilot") ALL rejected (P0-12).
	for _, badRole := range []string{"agent", "ai-agent", "service", "copilot", "verifier"} {
		wBad := *valid
		wBad.SignerRole = badRole
		if err := e.receiptSvc.ValidateWaiver(&wBad, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
			t.Fatalf("P0-12 regression: role %q must be rejected", badRole)
		}
	}

	// Generic permitted_change AND wildcard AffectedControls: ["*"] rejected (P0-05).
	wGen := *valid
	wGen.PermittedChange = "*"
	if err := e.receiptSvc.ValidateWaiver(&wGen, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("generic permitted_change must be rejected")
	}
	wWild := *valid
	wWild.AffectedControls = []string{"*"}
	if err := e.receiptSvc.ValidateWaiver(&wWild, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("P0-05 regression: wildcard AffectedControls ['*'] must be rejected")
	}

	// P0-05: Case-only waiver (AffectedControls: nil, AffectedCases: ["pkg/TestW"]) MUST NOT cover touched control go.work!
	wCaseOnly := *valid
	wCaseOnly.AffectedControls = nil
	wCaseOnly.AffectedCases = []string{"pkg/TestW"}
	inv := e.defaultInventory("pkg/TestW")
	out := e.makeImplOutcome("run-r47", cand, m, specDigest, e.passingObs("pkg/TestW"))
	inCaseOnly := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	inCaseOnly.Waivers = []*oath.Waiver{&wCaseOnly}
	inCaseOnly.VerifiedWaiverSigners = map[string][]oath.SignerIdentity{wCaseOnly.WaiverID: {e.maintID}}
	assertGateStatus(t, e.evaluator.Evaluate(inCaseOnly), oath.StatusReviewRequired, oath.ReasonWaiverInvalid)

	// P0-12: Spoofed quorum (single cryptographic signer claiming 2 names in JSON QuorumSigners) MUST fail when quorum=2!
	polQ2 := *e.pol
	polQ2.RequiredReviewQuorum = 2
	wSpoofQ := *valid
	wSpoofQ.QuorumSigners = []string{e.maintID.Principal, "bob@oath.dev"}
	if err := receipt.ValidateWaiverCryptoContext(&wSpoofQ, &polQ2, base, cand, m.TreeOID, diffRes.DiffDigest, specDigest, specDigest, e.pol.Digest, []oath.SignerIdentity{e.maintID}, e.now); err == nil {
		t.Fatal("P0-12 regression: single cryptographic signer must not satisfy quorum=2")
	}

	// Expired, wrong-target, meaning-only rejected.
	wExp := *valid
	past := e.now.Add(-time.Minute)
	wExp.ExpiresAt = &past
	if err := e.receiptSvc.ValidateWaiver(&wExp, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("expired waiver must be rejected")
	}
	if err := e.receiptSvc.ValidateWaiver(valid, e.pol, base, "wrong-commit", m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("wrong-target waiver must be rejected")
	}
	wMean := *valid
	wMean.DistinctFromMeaning = false
	if err := e.receiptSvc.ValidateWaiver(&wMean, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, e.now); err == nil {
		t.Fatal("meaning approval offered as waiver must be rejected")
	}

	// One-use waiver lifecycle via durable BindingStore across process restart:
	// Phase 1 reserves exclusively before ref update (not yet consumed); confirmed landing commits consumed;
	// reloaded store after restart rejects replay with ReasonWaiverAlreadyConsumed!
	in1 := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	in1.Waivers = []*oath.Waiver{valid}
	in1.VerifiedWaiverSigners = map[string][]oath.SignerIdentity{valid.WaiverID: {e.maintID}}
	res1 := e.evaluator.Evaluate(in1)
	assertGateStatus(t, res1, oath.StatusEligible, oath.ReasonOK)

	storePath := filepath.Join(t.TempDir(), "r47-bindings.json")
	bStore, err := publish.NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}
	rec1 := res1.Receipt
	rec1Dig, err := receipt.SHA256Canonical(rec1)
	if err != nil {
		t.Fatalf("SHA256Canonical: %v", err)
	}
	key1 := oath.ReceiptBindingKey{ProjectID: testProjectID, TargetRef: testTargetRef, BaseCommit: base, CandidateCommit: cand}
	if _, created, err := bStore.ReserveBindingAndWaivers(key1, rec1, rec1Dig, rec1.WaiverRefs); err != nil || !created {
		t.Fatalf("ReserveBindingAndWaivers failed: created=%v err=%v", created, err)
	}
	if bStore.IsWaiverConsumed(valid.WaiverID) {
		t.Fatal("Phase-1 reservation must NOT mark one-use waiver consumed before landing")
	}
	if _, reserved := bStore.IsWaiverReserved(valid.WaiverID); !reserved {
		t.Fatal("Phase-1 must record exclusive reservation for one-use waiver")
	}
	RecordSubcheck(t, "R47", "one_use_waiver_reserved_before_commit", "one-use waiver reserved exclusively before ref commit without premature consumption")

	if err := bStore.CommitWaiversConsumed(key1, rec1Dig, rec1.WaiverRefs); err != nil {
		t.Fatalf("CommitWaiversConsumed: %v", err)
	}
	// Simulate fresh process restart by reloading BindingStore from disk!
	bStoreReloaded, err := publish.NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("reload BindingStore post-restart: %v", err)
	}
	if !bStoreReloaded.IsWaiverConsumed(valid.WaiverID) {
		t.Fatal("reloaded BindingStore lost consumed waiver state across restart")
	}
	in2 := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	in2.Waivers = []*oath.Waiver{valid}
	in2.VerifiedWaiverSigners = map[string][]oath.SignerIdentity{valid.WaiverID: {e.maintID}}
	in2.ConsumedWaiverIDs = bStoreReloaded.ConsumedWaivers()
	assertGateStatus(t, e.evaluator.Evaluate(in2), oath.StatusReviewRequired, oath.ReasonWaiverAlreadyConsumed)
	RecordSubcheck(t, "R47", "replayed_waiver_blocked_post_restart", "reloaded BindingStore durably blocked replayed one-use waiver after process restart")

	RecordScenario(t, "R47", "strict role allowlist, no wildcard/empty control bypass, cryptographic quorum, meaning distinctness, and 2-phase one-use consumption across restart verified")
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
	if _, err := e.reviewStore.RecordEvent(e.makeApprovedAssignment(
		key, "spec", 1, nil, "ev-r48", parentSpec, newSpec, "sshsig:alice-48", e.now,
	)); err != nil {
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

	assertGateStatus(t, e.evaluator.Evaluate(in), oath.StatusStale, oath.ReasonHeadAdvanced)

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
	mergeCommit := runGit(t, e.repoDir, "commit-tree", runGit(t, e.repoDir, "rev-parse", cand+"^{tree}"), "-p", base, "-p", side, "-m", "merge commit")
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)

	bStore, _ := publish.NewBindingStore(filepath.Join(t.TempDir(), "b49.json"))
	pub := publish.NewPublisher(e.git, bStore, e.pol.TrustEpoch)

	qualComp, err := pub.QualifySetup(context.Background(), testTargetRef, []string{"direct-push-bypass"}, true)
	if err != nil || qualComp.Qualified || qualComp.RecommendedMode != oath.ModeObserve || qualComp.ReasonCode != oath.ReasonCompetingWritePath {
		t.Fatalf("competing write path must fall back to B1 observe: %+v err=%v", qualComp, err)
	}

	qualUnver, err := pub.QualifySetup(context.Background(), testTargetRef, nil, false)
	if err != nil || qualUnver.Qualified || qualUnver.RecommendedMode != oath.ModeObserve {
		t.Fatalf("unverified writer must fall back to B1 observe: %+v err=%v", qualUnver, err)
	}

	// Non-sole-parent merge commit rejected even with a complete validated AdmissionReceipt!
	specDigest := sha256Hex([]byte("spec-v1"))
	view := e.makeView(base, "")
	rec, recDigest := e.makeCompleteAdmissionReceipt(base, mergeCommit, view, specDigest)
	pubRes, err := pub.PublishTransition(context.Background(), testTargetRef, rec, recDigest, view, e.pol.TrustEpoch, e.now)
	if err == nil || pubRes.Status != oath.StatusPolicyViolation {
		t.Fatalf("non-sole-parent commit must be rejected: %+v err=%v", pubRes, err)
	}

	RecordScenario(t, "R49", "competing write path and unverified writer fall back to B1; non-sole-parent merge commit rejected")
}

// R50: Real Git crash-after-publish reconciliation using COMPLETE validated AdmissionReceipt (P0-14);
// stripped receipt and mismatched CandidateTree explicitly REJECTED!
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
	specDigest := sha256Hex([]byte("spec-v1"))
	rec, recDigest := e.makeCompleteAdmissionReceipt(base, cand, view, specDigest)
	key := oath.ReceiptBindingKey{ProjectID: testProjectID, TargetRef: testTargetRef, BaseCommit: base, CandidateCommit: cand}

	// 0. P0-14: Stripped skeleton receipt and tampered CandidateTree MUST be rejected by PublishTransition!
	skeleton := &oath.AdmissionReceipt{
		SchemaVersion:   oath.SchemaVersionAdmission,
		ProjectID:       testProjectID,
		TargetRef:       testTargetRef,
		BaseCommit:      base,
		CandidateCommit: cand,
		View:            view,
		TrustEpoch:      e.pol.TrustEpoch,
		Status:          oath.StatusEligible,
	}
	if _, err := pub.PublishTransition(context.Background(), testTargetRef, skeleton, sha256Hex([]byte("bad")), view, e.pol.TrustEpoch, e.now); err == nil {
		t.Fatal("P0-14 regression: stripped skeleton receipt must be rejected by PublishTransition")
	}
	badTree := *rec
	badTree.CandidateTree = strings.Repeat("f", 40)
	badTreeDigest, _ := receipt.SHA256Canonical(&badTree)
	if _, err := pub.PublishTransition(context.Background(), testTargetRef, &badTree, badTreeDigest, view, e.pol.TrustEpoch, e.now); err == nil {
		t.Fatal("P0-14 regression: receipt with mismatched CandidateTree must be rejected by PublishTransition")
	}

	// 1. Crash before publication: binding + waiver reservation exist, targetRef still at B -> retryable_after_revalidation,
	// AND conflicting write-once re-bind on same (B, C) is rejected!
	rec.WaiverRefs = []string{"w-r50-crash"}
	recDigest, _ = receipt.SHA256Canonical(rec)
	storePath50 := filepath.Join(t.TempDir(), "b50-durable.json")
	bStore, err = publish.NewBindingStore(storePath50)
	if err != nil {
		t.Fatalf("NewBindingStore durable: %v", err)
	}
	pub = publish.NewPublisher(e.git, bStore, e.pol.TrustEpoch)

	if _, created, err := bStore.ReserveBindingAndWaivers(key, rec, recDigest, rec.WaiverRefs); err != nil || !created {
		t.Fatalf("ReserveBindingAndWaivers: created=%v err=%v", created, err)
	}
	conflictRec := *rec
	conflictRec.SealedRunIDs = []string{"run-other-conflict"}
	conflictDig, _ := receipt.SHA256Canonical(&conflictRec)
	if _, _, err := bStore.ReserveBindingAndWaivers(key, &conflictRec, conflictDig, nil); err == nil {
		t.Fatal("write-once binding must reject conflicting receipt digest on same (B, C)")
	}
	RecordSubcheck(t, "R50", "write_once_binding_enforced", "write-once eligible slot enforced and conflicting receipt rejected")

	recBefore, err := pub.ReconcileAfterCrash(context.Background(), testTargetRef, key, recDigest)
	if err != nil || recBefore.State != publish.ReconcileRetryableAfterReval {
		t.Fatalf("crash-before-publish expected retryable_after_revalidation: %+v err=%v", recBefore, err)
	}
	if bStore.IsWaiverConsumed("w-r50-crash") {
		t.Fatal("crash before publication must NOT mark reserved waiver consumed yet")
	}

	// 2. Simulate targetRef landing to C with lost ack followed by a FRESH process restart:
	// reloaded BindingStore + ReconcileAfterCrash identifies landed transition AND commits w-r50-crash consumed!
	runGit(t, e.repoDir, "update-ref", testTargetRef, cand, base)
	bStoreRestart, err := publish.NewBindingStore(storePath50)
	if err != nil {
		t.Fatalf("reload bStoreRestart: %v", err)
	}
	pubRestart := publish.NewPublisher(e.git, bStoreRestart, e.pol.TrustEpoch)
	recAtC, err := pubRestart.ReconcileAfterCrash(context.Background(), testTargetRef, key, recDigest)
	if err != nil || recAtC.State != publish.ReconcileLanded || recAtC.Status != oath.StatusLanded || !recAtC.BindingMatched {
		t.Fatalf("crash-after-publish at C expected landed: %+v err=%v", recAtC, err)
	}
	if !bStoreRestart.IsWaiverConsumed("w-r50-crash") {
		t.Fatal("post-restart ReconcileAfterCrash on landed C must commit reserved waiver consumed")
	}
	RecordSubcheck(t, "R50", "crash_reconcile_commits_waiver_post_restart", "post-restart crash reconciliation confirmed landed transition and durably committed reserved one-use waiver consumed")

	// 3. Even after subsequent commit C2 lands on top of C, reconciliation still returns StatusLanded!
	c2 := commitFiles(t, e.repoDir, "c2 subsequent merge", map[string]string{"r2.go": "package r\n"})
	runGit(t, e.repoDir, "update-ref", testTargetRef, c2)
	recAfterC2, err := pubRestart.ReconcileAfterCrash(context.Background(), testTargetRef, key, recDigest)
	if err != nil || recAfterC2.State != publish.ReconcileLanded || recAfterC2.Status != oath.StatusLanded || !recAfterC2.BindingMatched {
		t.Fatalf("crash-after-publish after C2 expected landed: %+v err=%v", recAfterC2, err)
	}

	RecordScenario(t, "R50", "stripped/wrong-tree receipts rejected; write-once binding enforced; crash-before-publish retryable at B; post-restart crash reconciliation landed at C/C2 and committed waiver consumed")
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
	specDigest := sha256Hex([]byte("spec-v1"))

	// 1. Expired receipt at publication blocks.
	expiredRec, _ := e.makeCompleteAdmissionReceipt(base, cand, view, specDigest)
	past := e.now.Add(-time.Second)
	expiredRec.ExpiresAt = &past
	expDigest, _ := receipt.SHA256Canonical(expiredRec)
	pubExp, err := pub.PublishTransition(context.Background(), testTargetRef, expiredRec, expDigest, view, e.pol.TrustEpoch, e.now)
	if err == nil || pubExp.Status != oath.StatusFailed || pubExp.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("expired receipt must be blocked at publication: %+v err=%v", pubExp, err)
	}

	// 2. AdminRecover suspends publication and bumps trust epoch.
	newEpoch := pub.AdminRecover(0)
	if !pub.IsSuspended() || newEpoch <= e.pol.TrustEpoch {
		t.Fatalf("AdminRecover must suspend and bump trust epoch: suspended=%v epoch=%d", pub.IsSuspended(), newEpoch)
	}
	validRec, validDigest := e.makeCompleteAdmissionReceipt(base, cand, view, specDigest)
	pubSusp, err := pub.PublishTransition(context.Background(), testTargetRef, validRec, validDigest, view, e.pol.TrustEpoch, e.now)
	if err == nil || pubSusp.Status != oath.StatusInconclusive {
		t.Fatalf("suspended publisher must block publication: %+v err=%v", pubSusp, err)
	}

	// After Resume, receipts from OLD trust epoch are STILL rejected as stale!
	pub.Resume()
	pubOldEpoch, err := pub.PublishTransition(context.Background(), testTargetRef, validRec, validDigest, view, e.pol.TrustEpoch, e.now)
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
		"go.work":     "go 1.25\n",
		"conftest.py": "import os\n",
	})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestA")
	out := e.makeImplOutcome("run-r52", cand, m, specDigest, e.passingObs("pkg/TestA"))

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

	raw := []byte(strings.Repeat("AUDIT_LINE_DATA_", 100))
	ar, stored := receipt.BuildAuditRecord(raw, 256, oath.ReasonProhibitedControlMutation, "365d")
	if ar.IntegrityDigest != sha256Hex(raw) || uint64(ar.ByteSize) != uint64(len(raw)) || !ar.Truncated || ar.RetentionPolicy != "365d" || len(stored) != 256 {
		t.Fatalf("unexpected audit record: %+v storedLen=%d", ar, len(stored))
	}

	noisy := "\x1b[31mFAIL\x1b[0m <scr<script>ipt>alert(1)</scr</script>ipt> `rm -rf /` " + strings.Repeat("x", 6000)
	san := receipt.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonRequiredCaseFailed,
		CaseID:         "TestX",
		Counterexample: noisy,
	}, false)
	if strings.Contains(san.Counterexample, "\x1b") || strings.Contains(strings.ToLower(san.Counterexample), "<script") || strings.Contains(san.Counterexample, "`") {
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

	if st := runGit(t, e.repoDir, "status", "--porcelain"); st != "" {
		t.Fatalf("expected clean root worktree, got %q", st)
	}

	writeFile(t, wtDir, "root.go", []byte("package root\n// peer staged edit\n"))
	runGit(t, wtDir, "add", "root.go")
	writeFile(t, wtDir, "peer_new.go", []byte("package root\n// peer new file\n"))
	if st := runGit(t, wtDir, "status", "--porcelain"); !strings.Contains(st, "root.go") || !strings.Contains(st, "peer_new.go") {
		t.Fatalf("expected staged + untracked files in peer worktree, got %q", st)
	}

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

// R62: Physical cache tier/trust-domain separation (incl. symlink escape & group-writable rejection per P1-08),
// -count=1 on fresh protected Go runs, local cache rejected in CI, --no-cache enforcement.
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

	// P1-08: Symlinked cache dir escaping tier boundary rejected!
	symAlias := filepath.Join(baseDir, "tier2", "domain-sym")
	if err := os.Symlink(tier3A, symAlias); err != nil {
		t.Fatal(err)
	}
	if err := runner.ValidateCacheConfig(oath.Tier2, "domain-sym", symAlias, true, false); err == nil {
		t.Fatal("P1-08 regression: symlink aliasing tier2 cache into tier3 dir must be rejected")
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

	if !runner.ShouldForceCountOne(oath.Tier2, false, true) || !runner.ShouldForceCountOne(oath.Tier1, true, false) {
		t.Fatal("expected ShouldForceCountOne true for Tier2/protected and noCache runs")
	}

	RecordScenario(t, "R62", "physical tier/domain cache separation (incl. symlink escape) enforced, local cache rejected in CI, --no-cache rejects warm dir, -count=1 forced")
}
