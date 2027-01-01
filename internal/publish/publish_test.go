package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

type mockGit struct {
	mu          sync.Mutex
	head        map[string]string
	parents     map[string][]string
	ancestors   map[string]map[string]bool
	ancErr      error
	probe       *oath.CapabilityProbe
	probeErr    error
	updateErr   error
	updateCalls int
}

func newMockGit(ref, head string) *mockGit {
	return &mockGit{
		head:      map[string]string{ref: head},
		parents:   make(map[string][]string),
		ancestors: make(map[string]map[string]bool),
		probe: &oath.CapabilityProbe{
			GitVersion:            "2.45.0",
			GitMeetsMinimum:       true,
			TargetRef:             ref,
			BaseCommit:            head,
			SupportsMergeTree:     true,
			SupportsAtomicPush:    true,
			SoleParentEnforceable: true,
			RecommendedMode:       oath.ModeEnforced,
		},
	}
}

func (m *mockGit) RepoRoot() string { return "/tmp/mock-repo" }
func (m *mockGit) Version(context.Context) (string, error) {
	return "2.45.0", nil
}
func (m *mockGit) RevParse(_ context.Context, rev string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.head[rev]; ok {
		return h, nil
	}
	return "", errors.New("unknown ref")
}
func (m *mockGit) CommitTree(context.Context, string) (string, error) { return "tree-c", nil }
func (m *mockGit) CommitParents(_ context.Context, commitOID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.parents[commitOID]
	out := make([]string, len(p))
	copy(out, p)
	return out, nil
}
func (m *mockGit) ReadBlobAt(context.Context, string, string) ([]byte, error) { return nil, nil }
func (m *mockGit) BuildSourceManifest(context.Context, string, bool, bool) (*oath.SourceManifest, error) {
	return nil, nil
}
func (m *mockGit) DiffTree(context.Context, string, string) ([]oath.GitDiffEntry, error) {
	return nil, nil
}
func (m *mockGit) MaterializeIsolatedCheckout(context.Context, string, string) error { return nil }
func (m *mockGit) ProbeCapabilities(context.Context, string) (*oath.CapabilityProbe, error) {
	if m.probeErr != nil {
		return nil, m.probeErr
	}
	return m.probe, nil
}
func (m *mockGit) ConditionalUpdateRef(_ context.Context, refName, newOID, expectedOldOID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateCalls++
	if m.updateErr != nil {
		return m.updateErr
	}
	cur := m.head[refName]
	if cur != expectedOldOID {
		return errors.New("stale ref")
	}
	m.head[refName] = newOID
	return nil
}
func (m *mockGit) IsAncestor(_ context.Context, anc, desc string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ancErr != nil {
		return false, m.ancErr
	}
	if anc == desc {
		return true, nil
	}
	return m.ancestors[anc][desc], nil
}

func makeEligibleReceipt(ref, base, cand, viewDigest string, epoch oath.Counter, expires *time.Time) *oath.AdmissionReceipt {
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "go",
		Platform:      "linux/amd64",
		Cases: []oath.InventoryCase{
			{ID: "pkg/TestFoo", Suite: "pkg", Leaf: "TestFoo", Purpose: "unit", Profile: "go"},
		},
	}
	return &oath.AdmissionReceipt{
		SchemaVersion:        oath.SchemaVersionAdmission,
		ProjectID:            "proj-oath",
		TargetRef:            ref,
		BaseCommit:           base,
		CandidateCommit:      cand,
		CandidateTree:        "tree-c",
		SourceManifestDigest: strings.Repeat("a", 64),
		View: oath.AuthoritativeView{
			Mode:       "git_only",
			BaseCommit: base,
			ViewDigest: viewDigest,
		},
		ActivePolicyDigest:   strings.Repeat("b", 64),
		ProposedPolicyDigest: strings.Repeat("b", 64),
		ExpectedSpecDigest:   strings.Repeat("c", 64),
		ActualSpecDigest:     strings.Repeat("c", 64),
		TrustEpoch:           epoch,
		RequiredProfiles:     []string{"go"},
		RequiredVerifiers:    []string{"ci-verifier"},
		ExpectedInventory:    inv,
		ObservedCases: []oath.ObservedCase{
			{ID: "pkg/TestFoo", Package: "pkg", Test: "TestFoo", Leaf: "TestFoo", Status: oath.CasePass, TerminalCount: 1, Independent: true},
		},
		NextInventory:       inv,
		SealedGroupIDs:      []string{"grp-1"},
		SealedRunIDs:        []string{"run-1"},
		ImplEvidenceDigests: []string{strings.Repeat("a", 64)},
		ExpiresAt:           expires,
		Status:              oath.StatusEligible,
		IssuedAt:            time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC),
	}
}

func mustCanonicalDigest(t *testing.T, r *oath.AdmissionReceipt) string {
	t.Helper()
	d, err := receipt.SHA256Canonical(r)
	if err != nil {
		t.Fatalf("SHA256Canonical: %v", err)
	}
	return d
}

func TestBindingStoreWriteOnceAndEvaluations(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "bindings.json")
	store, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}
	ref := "refs/heads/main"
	key := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: ref, BaseCommit: "commitB", CandidateCommit: "commitC"}

	// Intermediate evaluation preserves history without consuming write-once binding (R43).
	eval := &oath.GateEvaluation{
		SchemaVersion:   oath.SchemaVersionGateEvaluation,
		EvalID:          "eval-1",
		ProjectID:       "proj-oath",
		TargetRef:       ref,
		BaseCommit:      "commitB",
		CandidateCommit: "commitC",
		Status:          oath.StatusReviewRequired,
		ReasonCode:      oath.ReasonControlChangeUnapproved,
	}
	if err := store.RecordEvaluation(eval); err != nil {
		t.Fatalf("RecordEvaluation: %v", err)
	}
	if _, ok := store.LookupBinding(key); ok {
		t.Fatal("intermediate evaluation must not create write-once binding")
	}
	if evs := store.EvaluationsFor(key); len(evs) != 1 {
		t.Fatalf("expected 1 recorded evaluation, got %d", len(evs))
	}

	// Eligible status rejected by RecordEvaluation.
	badEval := *eval
	badEval.Status = oath.StatusEligible
	if err := store.RecordEvaluation(&badEval); err == nil {
		t.Fatal("expected eligible GateEvaluation to be rejected")
	}

	// Non-eligible receipt rejected by BindEligible (R43, R50).
	nonEligible := makeEligibleReceipt(ref, "commitB", "commitC", "v1", 1, nil)
	nonEligible.Status = oath.StatusReviewRequired
	if _, _, err := store.BindEligible(key, nonEligible, "sha256:r-bad"); err == nil {
		t.Fatal("expected non-eligible receipt to be rejected by BindEligible")
	}

	// First eligible receipt consumes write-once slot (P0-14 requires valid complete receipt + canonical digest).
	eligible := makeEligibleReceipt(ref, "commitB", "commitC", "v1", 1, nil)
	eligibleDigest := mustCanonicalDigest(t, eligible)

	// Mismatched receiptDigest rejected (P0-14).
	if _, _, err := store.BindEligible(key, eligible, strings.Repeat("f", 64)); err == nil {
		t.Fatal("expected mismatched receiptDigest to be rejected")
	}

	// Stripped/incomplete receipt rejected (P0-14).
	stripped := makeEligibleReceipt(ref, "commitB", "commitC", "v1", 1, nil)
	stripped.SealedRunIDs = nil
	if _, _, err := store.BindEligible(key, stripped, mustCanonicalDigest(t, stripped)); err == nil {
		t.Fatal("expected stripped receipt without sealed_run_ids to be rejected")
	}

	rec, created, err := store.BindEligible(key, eligible, eligibleDigest)
	if err != nil || !created || rec.ReceiptDigest != eligibleDigest {
		t.Fatalf("first BindEligible failed: rec=%+v created=%v err=%v", rec, created, err)
	}

	// Idempotent re-bind with same digest returns existing record, created=false.
	rec2, created2, err := store.BindEligible(key, eligible, eligibleDigest)
	if err != nil || created2 || rec2.ReceiptDigest != eligibleDigest {
		t.Fatalf("idempotent BindEligible failed: rec=%+v created=%v err=%v", rec2, created2, err)
	}

	// Conflicting re-bind with different valid receipt digest MUST fail with ReasonReceiptAlreadyBound.
	otherEligible := makeEligibleReceipt(ref, "commitB", "commitC", "v1", 1, nil)
	otherEligible.SealedRunIDs = []string{"run-2"}
	otherDigest := mustCanonicalDigest(t, otherEligible)
	if _, _, err := store.BindEligible(key, otherEligible, otherDigest); err == nil {
		t.Fatal("expected conflicting BindEligible to fail")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonReceiptAlreadyBound {
			t.Fatalf("unexpected error for conflicting bind: %v", err)
		}
	}

	// Durable waiver consumption (P0-12 / P1-11).
	if err := store.MarkWaiverConsumed("w-123"); err != nil {
		t.Fatalf("MarkWaiverConsumed: %v", err)
	}
	if !store.IsWaiverConsumed("w-123") {
		t.Fatal("expected w-123 consumed")
	}

	// Cross-instance reload-merge-persist preserves updates from both handles (P1-11).
	store2, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("open store2: %v", err)
	}
	if err := store2.MarkWaiverConsumed("w-456"); err != nil {
		t.Fatalf("store2 MarkWaiverConsumed: %v", err)
	}
	if err := store.MarkWaiverConsumed("w-789"); err != nil {
		t.Fatalf("store MarkWaiverConsumed: %v", err)
	}

	// Durable reload preserves binding, evaluation history, and consumed waivers from both handles.
	reloaded, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("reload BindingStore: %v", err)
	}
	if b, ok := reloaded.LookupBinding(key); !ok || b.ReceiptDigest != eligibleDigest {
		t.Fatalf("reloaded binding mismatch: ok=%v b=%+v", ok, b)
	}
	if evs := reloaded.EvaluationsFor(key); len(evs) != 1 {
		t.Fatalf("reloaded evaluations mismatch: %d", len(evs))
	}
	cw := reloaded.ConsumedWaivers()
	if !cw["w-123"] || !cw["w-456"] || !cw["w-789"] {
		t.Fatalf("expected all consumed waivers preserved across flock merge, got %+v", cw)
	}
}

func TestQualifySetup(t *testing.T) {
	ctx := context.Background()
	ref := "refs/heads/main"
	git := newMockGit(ref, "commitB")
	store, _ := NewBindingStore("")
	pub := NewPublisher(git, store, 1)

	// Happy path -> B2 enforced.
	res, err := pub.QualifySetup(ctx, ref, nil, true)
	if err != nil || !res.Qualified || res.RecommendedMode != oath.ModeEnforced {
		t.Fatalf("expected qualified B2, got res=%+v err=%v", res, err)
	}

	// Unverified writer -> B1 observe.
	res, err = pub.QualifySetup(ctx, ref, nil, false)
	if err != nil || res.Qualified || res.RecommendedMode != oath.ModeObserve || res.ReasonCode != oath.ReasonWriterNotQualified {
		t.Fatalf("expected B1 for unverified writer, got res=%+v err=%v", res, err)
	}

	// Competing write path -> B1 observe.
	res, err = pub.QualifySetup(ctx, ref, []string{"direct-human-push"}, true)
	if err != nil || res.Qualified || res.RecommendedMode != oath.ModeObserve || res.ReasonCode != oath.ReasonCompetingWritePath {
		t.Fatalf("expected B1 for competing write path, got res=%+v err=%v", res, err)
	}

	// Non-sole-parent enforceable -> B1 observe.
	git.probe.SoleParentEnforceable = false
	res, err = pub.QualifySetup(ctx, ref, nil, true)
	if err != nil || res.Qualified || res.RecommendedMode != oath.ModeObserve {
		t.Fatalf("expected B1 when sole parent unenforceable, got res=%+v err=%v", res, err)
	}
}

func TestPublishTransitionAndRecovery(t *testing.T) {
	ctx := context.Background()
	ref := "refs/heads/main"
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	git := newMockGit(ref, "commitB")
	git.parents["commitC"] = []string{"commitB"}
	git.parents["commitMerge"] = []string{"commitB", "commitX"}
	store, _ := NewBindingStore("")
	pub := NewPublisher(git, store, 1)

	liveView := oath.AuthoritativeView{Mode: "git_only", BaseCommit: "commitB", ViewDigest: "view-1"}
	future := now.Add(time.Hour)
	past := now.Add(-time.Minute)

	// Expired receipt rejected (R51).
	expRec := makeEligibleReceipt(ref, "commitB", "commitC", "view-1", 1, &past)
	expDigest := mustCanonicalDigest(t, expRec)
	if res, err := pub.PublishTransition(ctx, ref, expRec, expDigest, liveView, 1, now); err == nil || res.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("expected expired receipt rejection, got res=%+v err=%v", res, err)
	}

	// P1-12: zero now must NOT skip expiry check!
	zeroPast := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	zeroExpRec := makeEligibleReceipt(ref, "commitB", "commitC", "view-1", 1, &zeroPast)
	if res, err := pub.PublishTransition(ctx, ref, zeroExpRec, mustCanonicalDigest(t, zeroExpRec), liveView, 1, time.Time{}); err == nil || res.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("zero now must still enforce receipt expiry, got res=%+v err=%v", res, err)
	}

	// Live view mismatch rejected (R42).
	validRec := makeEligibleReceipt(ref, "commitB", "commitC", "view-1", 1, &future)
	validRec.WaiverRefs = []string{"w-once-1"}
	validDigest := mustCanonicalDigest(t, validRec)
	badView := liveView
	badView.ViewDigest = "view-2"
	if res, err := pub.PublishTransition(ctx, ref, validRec, validDigest, badView, 1, now); err == nil || res.Status != oath.StatusStale {
		t.Fatalf("expected stale on view mismatch, got res=%+v err=%v", res, err)
	}

	// P0-14: CommitTree(C) != receipt.CandidateTree rejected.
	badTreeRec := makeEligibleReceipt(ref, "commitB", "commitC", "view-1", 1, &future)
	badTreeRec.CandidateTree = "tree-wrong"
	if res, err := pub.PublishTransition(ctx, ref, badTreeRec, mustCanonicalDigest(t, badTreeRec), liveView, 1, now); err == nil || res.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected policy violation on tree mismatch, got res=%+v err=%v", res, err)
	}

	// Non-sole-parent commit rejected (R49).
	mergeRec := makeEligibleReceipt(ref, "commitB", "commitMerge", "view-1", 1, &future)
	if res, err := pub.PublishTransition(ctx, ref, mergeRec, mustCanonicalDigest(t, mergeRec), liveView, 1, now); err == nil || res.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected policy violation for merge commit, got res=%+v err=%v", res, err)
	}

	// Successful B -> C transition.
	res, err := pub.PublishTransition(ctx, ref, validRec, validDigest, liveView, 1, now)
	if err != nil || !res.Landed || res.Status != oath.StatusLanded || !res.BindingCreated {
		t.Fatalf("expected landed transition, got res=%+v err=%v", res, err)
	}
	// Waiver consumed strictly upon successful publication (P0-12).
	if !store.IsWaiverConsumed("w-once-1") {
		t.Fatal("expected w-once-1 marked consumed after successful PublishTransition")
	}

	// Publishing again when head already moved to commitC returns stale/head_advanced (R48).
	if res2, err := pub.PublishTransition(ctx, ref, validRec, validDigest, liveView, 1, now); err == nil || res2.ReasonCode != oath.ReasonHeadAdvanced {
		t.Fatalf("expected head_advanced after landing, got res=%+v err=%v", res2, err)
	}

	// ReconcileAfterCrash: exact C at head -> ReconcileLanded (R50).
	key := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: ref, BaseCommit: "commitB", CandidateCommit: "commitC"}
	recOut, err := pub.ReconcileAfterCrash(ctx, ref, key, validDigest)
	if err != nil || recOut.State != ReconcileLanded || recOut.Status != oath.StatusLanded || !recOut.BindingMatched {
		t.Fatalf("expected ReconcileLanded at head C, got %+v err=%v", recOut, err)
	}

	// ReconcileAfterCrash: subsequent merge ahead of C -> STILL ReconcileLanded (R50)!
	git.head[ref] = "commitLaterMerge"
	git.ancestors["commitC"] = map[string]bool{"commitLaterMerge": true}
	recOut, err = pub.ReconcileAfterCrash(ctx, ref, key, validDigest)
	if err != nil || recOut.State != ReconcileLanded || recOut.Status != oath.StatusLanded {
		t.Fatalf("expected ReconcileLanded when C is ancestor of head, got %+v err=%v", recOut, err)
	}

	// ReconcileAfterCrash: still at B with valid binding -> retryable_after_revalidation.
	git.head[ref] = "commitB"
	recOut, err = pub.ReconcileAfterCrash(ctx, ref, key, validDigest)
	if err != nil || recOut.State != ReconcileRetryableAfterReval {
		t.Fatalf("expected retryable_after_revalidation at B, got %+v err=%v", recOut, err)
	}

	// ReconcileAfterCrash: diverged head -> halt_for_reconciliation.
	git.head[ref] = "commitDiverged"
	recOut, err = pub.ReconcileAfterCrash(ctx, ref, key, validDigest)
	if err != nil || recOut.State != ReconcileHaltInconsistent {
		t.Fatalf("expected halt_for_reconciliation on diverged head, got %+v err=%v", recOut, err)
	}

	// AdminRecover suspends publication, bumps trust epoch, invalidates open grants (R51).
	newEpoch := pub.AdminRecover(2)
	if !pub.IsSuspended() || newEpoch != 2 {
		t.Fatalf("expected suspended epoch 2, got suspended=%v epoch=%d", pub.IsSuspended(), newEpoch)
	}
	git.head[ref] = "commitB"
	if res, err := pub.PublishTransition(ctx, ref, validRec, validDigest, liveView, 2, now); err == nil || res.Status != oath.StatusInconclusive {
		t.Fatalf("expected suspended rejection, got res=%+v err=%v", res, err)
	}
	pub.Resume()
	if res, err := pub.PublishTransition(ctx, ref, validRec, validDigest, liveView, 2, now); err == nil || res.Status != oath.StatusStale {
		t.Fatalf("expected old-epoch receipt invalidated after Resume, got res=%+v err=%v", res, err)
	}
}

func TestTwoPhaseWaiverLifecycleAndProcessRestart(t *testing.T) {
	ctx := context.Background()
	ref := "refs/heads/main"
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	storePath := filepath.Join(t.TempDir(), "bindings-2phase.json")

	// 1. Proven non-landed failure releases in-flight waiver reservation so another valid transition can use it.
	gitFail := newMockGit(ref, "commitB")
	gitFail.parents["commitC1"] = []string{"commitB"}
	gitFail.parents["commitC2"] = []string{"commitB"}
	gitFail.updateErr = errors.New("simulated pre-landing CAS failure")

	store1, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}
	pub1 := NewPublisher(gitFail, store1, 1)
	viewB := oath.AuthoritativeView{Mode: "git_only", BaseCommit: "commitB", ViewDigest: "view-b"}
	rec1 := makeEligibleReceipt(ref, "commitB", "commitC1", "view-b", 1, &future)
	rec1.WaiverRefs = []string{"w-2phase"}
	dig1 := mustCanonicalDigest(t, rec1)

	if _, err := pub1.PublishTransition(ctx, ref, rec1, dig1, viewB, 1, now); err == nil {
		t.Fatal("expected simulated updateErr to fail PublishTransition")
	}
	if store1.IsWaiverConsumed("w-2phase") {
		t.Fatal("proven non-landed transition must NOT consume one-use waiver")
	}
	if _, reserved := store1.IsWaiverReserved("w-2phase"); reserved {
		t.Fatal("proven non-landed transition must release waiver reservation")
	}

	// 2. Crash between Phase-1 reservation and ref update: another transition is blocked while reserved;
	// once ref actually lands (response lost) and a NEW process reloads the store and reconciles,
	// ReconcileAfterCrash commits the waiver consumed and blocks all future replay!
	storePath2 := filepath.Join(t.TempDir(), "bindings-crash.json")
	storeCrash, err := NewBindingStore(storePath2)
	if err != nil {
		t.Fatalf("NewBindingStore crash: %v", err)
	}
	key1 := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: ref, BaseCommit: "commitB", CandidateCommit: "commitC1"}
	key2 := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: ref, BaseCommit: "commitB", CandidateCommit: "commitC2"}
	if _, created, err := storeCrash.ReserveBindingAndWaivers(key1, rec1, dig1, rec1.WaiverRefs); err != nil || !created {
		t.Fatalf("ReserveBindingAndWaivers failed: created=%v err=%v", created, err)
	}
	if storeCrash.IsWaiverConsumed("w-2phase") {
		t.Fatal("Phase-1 reservation must NOT mark waiver consumed prematurely")
	}
	if _, reserved := storeCrash.IsWaiverReserved("w-2phase"); !reserved {
		t.Fatal("Phase-1 must record exclusive waiver reservation")
	}

	// Concurrent/competing transition C2 attempting to reuse reserved waiver fails closed!
	rec2 := makeEligibleReceipt(ref, "commitB", "commitC2", "view-b", 1, &future)
	rec2.WaiverRefs = []string{"w-2phase"}
	dig2 := mustCanonicalDigest(t, rec2)
	if _, _, err := storeCrash.ReserveBindingAndWaivers(key2, rec2, dig2, rec2.WaiverRefs); err == nil {
		t.Fatal("competing transition must be blocked while waiver is exclusively reserved")
	}

	// Simulate ref actually landing to commitC1 (lost response) + fresh process restart!
	gitCrash := newMockGit(ref, "commitC1")
	gitCrash.parents["commitC1"] = []string{"commitB"}
	storeRestarted, err := NewBindingStore(storePath2)
	if err != nil {
		t.Fatalf("reload storeRestarted: %v", err)
	}
	pubRestarted := NewPublisher(gitCrash, storeRestarted, 1)
	recOut, err := pubRestarted.ReconcileAfterCrash(ctx, ref, key1, dig1)
	if err != nil || recOut.State != ReconcileLanded || !recOut.BindingMatched {
		t.Fatalf("expected ReconcileLanded after restart: %+v err=%v", recOut, err)
	}
	if !storeRestarted.IsWaiverConsumed("w-2phase") {
		t.Fatal("ReconcileAfterCrash on landed transition must durably commit waiver consumed")
	}
	if _, reserved := storeRestarted.IsWaiverReserved("w-2phase"); reserved {
		t.Fatal("committed waiver should no longer remain in reserved map")
	}

	// Second restart confirms replay on C1->C3 is permanently blocked!
	storePost, err := NewBindingStore(storePath2)
	if err != nil {
		t.Fatalf("reload storePost: %v", err)
	}
	rec3 := makeEligibleReceipt(ref, "commitC1", "commitC3", "view-c1", 1, &future)
	rec3.WaiverRefs = []string{"w-2phase"}
	dig3 := mustCanonicalDigest(t, rec3)
	key3 := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: ref, BaseCommit: "commitC1", CandidateCommit: "commitC3"}
	if _, _, err := storePost.ReserveBindingAndWaivers(key3, rec3, dig3, rec3.WaiverRefs); err == nil {
		t.Fatal("replayed waiver must remain permanently blocked after restart")
	}

	// Neon Audit P0-3 Regression: Idempotent retry on EXISTING bound (key, receiptDigest) MUST FAIL CLOSED
	// when its one-use waiver is already in consumed_waivers (never double-spend!).
	storePathP03 := filepath.Join(t.TempDir(), "bindings-p03.json")
	storeP03, err := NewBindingStore(storePathP03)
	if err != nil {
		t.Fatalf("NewBindingStore P0-3: %v", err)
	}
	if _, created, err := storeP03.ReserveBindingAndWaivers(key1, rec1, dig1, rec1.WaiverRefs); err != nil || !created {
		t.Fatalf("initial reserve P0-3 failed: created=%v err=%v", created, err)
	}
	if err := storeP03.ReleaseWaiverReservations(key1, dig1, rec1.WaiverRefs); err != nil {
		t.Fatalf("release P0-3: %v", err)
	}
	if err := storeP03.MarkWaiverConsumed("w-2phase"); err != nil {
		t.Fatalf("MarkWaiverConsumed P0-3: %v", err)
	}
	if _, _, err := storeP03.ReserveBindingAndWaivers(key1, rec1, dig1, rec1.WaiverRefs); err == nil {
		t.Fatal("P0-3 REGRESSION: retrying ReserveBindingAndWaivers on already-consumed waiver MUST fail closed!")
	}

	// Neon Audit P1-3 Regression: Ambiguous IsAncestor error on failed ConditionalUpdateRef MUST NOT
	// release the in-flight waiver reservation!
	gitAmb := newMockGit(ref, "commitB")
	gitAmb.parents["commitC1"] = []string{"commitB"}
	gitAmb.updateErr = errors.New("lost response after write")
	gitAmb.ancErr = errors.New("transient git rev-list error")
	storeAmb, err := NewBindingStore(filepath.Join(t.TempDir(), "bindings-amb.json"))
	if err != nil {
		t.Fatalf("NewBindingStore amb: %v", err)
	}
	// Simulate ref moving ahead to commitC2 before RevParse check while IsAncestor fails.
	gitAmb.head[ref] = "commitB"
	recAmb := makeEligibleReceipt(ref, "commitB", "commitC1", "view-b", 1, &future)
	recAmb.WaiverRefs = []string{"w-amb"}
	digAmb := mustCanonicalDigest(t, recAmb)
	gitAmb2 := &ambiguousHeadMockGit{mockGit: gitAmb, postHead: "commitC2"}
	pubAmb2 := NewPublisher(gitAmb2, storeAmb, 1)
	if _, err := pubAmb2.PublishTransition(ctx, ref, recAmb, digAmb, viewB, 1, now); err == nil {
		t.Fatal("expected PublishTransition to fail on ambiguous IsAncestor")
	}
	if _, stillReserved := storeAmb.IsWaiverReserved("w-amb"); !stillReserved {
		t.Fatal("P1-3 REGRESSION: ambiguous IsAncestor error prematurely released waiver reservation!")
	}

	// Neon Audit P2-3 Regression: Multi-process read methods observe cross-handle updates immediately.
	sharedPath := filepath.Join(t.TempDir(), "bindings-shared.json")
	hA, err := NewBindingStore(sharedPath)
	if err != nil {
		t.Fatalf("hA: %v", err)
	}
	hB, err := NewBindingStore(sharedPath)
	if err != nil {
		t.Fatalf("hB: %v", err)
	}
	if err := hA.MarkWaiverConsumed("w-cross-proc"); err != nil {
		t.Fatalf("hA MarkWaiverConsumed: %v", err)
	}
	if !hB.IsWaiverConsumed("w-cross-proc") {
		t.Fatal("P2-3 REGRESSION: second BindingStore handle failed to observe cross-process MarkWaiverConsumed")
	}
}

type ambiguousHeadMockGit struct {
	*mockGit
	postHead string
}

func (a *ambiguousHeadMockGit) ConditionalUpdateRef(_ context.Context, refName, _, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.head[refName] = a.postHead
	return errors.New("simulated lost network ack")
}

func TestDurableEvaluationHistoryAndReadOnlySnapshot_R43_R52(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "bindings.json")
	store, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}

	t1 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(2 * time.Minute)
	validDigest := strings.Repeat("ab", 32)

	// Reject eligible/landed or missing identity.
	if err := store.RecordEvaluation(&oath.GateEvaluation{
		ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "b1", CandidateCommit: "c1",
		Status: oath.StatusEligible, ReasonCode: oath.ReasonOK,
	}); err == nil {
		t.Fatal("expected RecordEvaluation to reject StatusEligible")
	}
	if err := store.RecordEvaluation(&oath.GateEvaluation{
		ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "b1",
		Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed,
	}); err == nil {
		t.Fatal("expected RecordEvaluation to reject missing CandidateCommit")
	}

	// Record review_required on (b1, c1), then policy_violation with secret details on (b1, c2).
	if err := store.RecordEvaluation(&oath.GateEvaluation{
		ProjectID:       "proj-oath",
		TargetRef:       "refs/heads/main",
		BaseCommit:      "b1",
		CandidateCommit: "c1",
		Status:          oath.StatusReviewRequired,
		ReasonCode:      oath.ReasonAssignmentPending,
		OpenDecisions: []oath.OpenDecision{{
			ID:         "spec-1",
			Kind:       "meaning",
			Summary:    "Spec review pending",
			Scope:      "docs/SPEC.md",
			ReasonCode: oath.ReasonAssignmentPending,
		}},
		EvaluatedAt: t1,
	}); err != nil {
		t.Fatalf("RecordEvaluation review_required: %v", err)
	}
	if err := store.RecordEvaluation(&oath.GateEvaluation{
		ProjectID:         "proj-oath",
		TargetRef:         "refs/heads/main",
		BaseCommit:        "b1",
		CandidateCommit:   "c2",
		Status:            oath.StatusPolicyViolation,
		ReasonCode:        oath.ReasonProhibitedControlMutation,
		AuditRecordDigest: validDigest,
		Findings: []oath.DiagnosticFinding{{
			ReasonCode:     oath.ReasonProhibitedControlMutation,
			CaseID:         "LEAKED_CASE_SECRET",
			Path:           ".oath/LEAKED_PATH_SECRET",
			Counterexample: "LEAKED_TOKEN_SECRET",
		}},
		OpenObligations: []oath.OpenObligation{{
			ID:         "LEAKED_OB_SECRET",
			Kind:       "control",
			ReasonCode: oath.ReasonPolicyViolation,
			Detail:     "LEAKED_DETAIL_SECRET",
		}},
		EvaluatedAt: t2,
	}); err != nil {
		t.Fatalf("RecordEvaluation policy_violation: %v", err)
	}

	// R52: Raw binding-store.json AND append-only .evals.jsonl on disk must NEVER contain any policy_violation secrets!
	rawStore, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read storePath: %v", err)
	}
	rawJournal, err := os.ReadFile(EvaluationJournalPath(storePath))
	if err != nil {
		t.Fatalf("read eval journal: %v", err)
	}
	combinedDisk := string(rawStore) + "\n" + string(rawJournal)
	for _, secret := range []string{"LEAKED_CASE_SECRET", "LEAKED_PATH_SECRET", "LEAKED_TOKEN_SECRET", "LEAKED_OB_SECRET", "LEAKED_DETAIL_SECRET"} {
		if strings.Contains(combinedDisk, secret) {
			t.Fatalf("R52 REGRESSION: binding store/journal leaked %q!", secret)
		}
	}

	// R43: Blocked evaluation on (b1, c1) MUST NOT consume the write-once eligible binding slot!
	future := time.Now().UTC().Add(time.Hour)
	recC1 := makeEligibleReceipt("refs/heads/main", "b1", "c1", "view-b1", 1, &future)
	digC1 := mustCanonicalDigest(t, recC1)
	keyC1 := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "b1", CandidateCommit: "c1"}
	if _, created, err := store.BindEligible(keyC1, recC1, digC1); err != nil || !created {
		t.Fatalf("R43 REGRESSION: blocked evaluation consumed eligible binding slot! created=%v err=%v", created, err)
	}

	// Remove .lock and chmod directory 0500 to prove LoadBindingStoreSnapshot is 100% read-only!
	_ = os.Remove(storePath + ".lock")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod 0500: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()

	evals, bindings, err := LoadBindingStoreSnapshot(storePath)
	if err != nil {
		t.Fatalf("LoadBindingStoreSnapshot on read-only dir failed: %v", err)
	}
	if _, statErr := os.Lstat(storePath + ".lock"); !os.IsNotExist(statErr) {
		t.Fatal("LoadBindingStoreSnapshot unexpectedly created a .lock file")
	}
	if len(evals) != 2 || len(bindings) != 1 {
		t.Fatalf("expected 2 evals and 1 binding, got %d evals, %d bindings", len(evals), len(bindings))
	}
	if evals[0].CandidateCommit != "c1" || evals[0].Status != oath.StatusReviewRequired {
		t.Fatalf("unexpected first chronological eval: %+v", evals[0])
	}
	if evals[1].CandidateCommit != "c2" || evals[1].AuditRecordDigest != validDigest {
		t.Fatalf("unexpected second chronological eval: %+v", evals[1])
	}

	// Symlink binding store must be rejected fail-closed.
	symDir := t.TempDir()
	symStore := filepath.Join(symDir, "sym-bindings.json")
	if err := os.Symlink(storePath, symStore); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingStoreSnapshot(symStore); err == nil {
		t.Fatal("expected LoadBindingStoreSnapshot to reject symlink binding store")
	}

	// P2-P0-1: Symlinked ancestor directory rejected by BOTH LoadBindingStoreSnapshot and NewBindingStore.
	symParent := filepath.Join(symDir, "sym-parent")
	if err := os.Symlink(dir, symParent); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingStoreSnapshot(filepath.Join(symParent, "bindings.json")); err == nil {
		t.Fatal("P2-P0-1 REGRESSION: LoadBindingStoreSnapshot allowed symlinked ancestor")
	}
	if _, err := NewBindingStore(filepath.Join(symParent, "new-bindings.json")); err == nil {
		t.Fatal("P2-P0-1 REGRESSION: NewBindingStore allowed symlinked ancestor")
	}

	// P2-P1-4: Symlinked .lock file in RecordEvaluation MUST return StatusPolicyViolation (never InfraFault!).
	lockDir := t.TempDir()
	lockStorePath := filepath.Join(lockDir, "bs.json")
	lockStore, err := NewBindingStore(lockStorePath)
	if err != nil {
		t.Fatal(err)
	}
	victimLock := filepath.Join(lockDir, "victim-lock")
	if err := os.Symlink(victimLock, lockStorePath+".lock"); err != nil {
		t.Fatal(err)
	}
	recErr := lockStore.RecordEvaluation(&oath.GateEvaluation{
		ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "b1", CandidateCommit: "c9",
		Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: t2,
	})
	var ge *oath.GateError
	if !errors.As(recErr, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonEscapingSymlinkOrCollision {
		t.Fatalf("P2-P1-4 REGRESSION: symlinked .lock expected StatusPolicyViolation/escaping_symlink_or_collision, got %v", recErr)
	}

	// P2-P2-2: Hand-tampered StatusEligible inside persisted evaluations must be rejected fail-closed.
	tamperedPath := filepath.Join(t.TempDir(), "tampered-bindings.json")
	tamperedJSON := `{"schema_version":"oath.binding-store/v1","bindings":{},"evaluations":{"k":[{"schema_version":"oath.gate-evaluation/v1","eval_id":"e1","project_id":"p","target_ref":"refs/heads/main","base_commit":"b","candidate_commit":"c","status":"eligible","reason_code":"ok"}]}}`
	if err := os.WriteFile(tamperedPath, []byte(tamperedJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingStoreSnapshot(tamperedPath); err == nil {
		t.Fatal("P2-P2-2 REGRESSION: LoadBindingStoreSnapshot accepted tampered StatusEligible inside evaluations")
	}
	if _, err := NewBindingStore(tamperedPath); err == nil {
		t.Fatal("P2-P2-2 REGRESSION: NewBindingStore accepted tampered StatusEligible inside evaluations")
	}

	// Symlinked .evals.jsonl journal AND tampered StatusEligible in .evals.jsonl rejected fail-closed!
	jDir := t.TempDir()
	jStore := filepath.Join(jDir, "bs.json")
	if err := os.WriteFile(jStore, []byte(`{"schema_version":"oath.binding-store/v1","bindings":{},"evaluations":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(storePath, EvaluationJournalPath(jStore)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingStoreSnapshot(jStore); err == nil {
		t.Fatal("expected LoadBindingStoreSnapshot to reject symlink evaluation journal")
	}
	_ = os.Remove(EvaluationJournalPath(jStore))
	if err := os.WriteFile(EvaluationJournalPath(jStore), []byte(`{"schema_version":"oath.gate-evaluation/v1","eval_id":"e1","project_id":"p","target_ref":"refs/heads/main","base_commit":"b","candidate_commit":"c","status":"eligible","reason_code":"ok"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingStoreSnapshot(jStore); err == nil {
		t.Fatal("expected LoadBindingStoreSnapshot to reject tampered StatusEligible in evaluation journal")
	}

	// P3-P2-2: Unsupported schema_version in binding-store.json MUST return StatusPolicyViolation from BOTH NewBindingStore and LoadBindingStoreSnapshot!
	badVerPath := filepath.Join(t.TempDir(), "bad-ver.json")
	if err := os.WriteFile(badVerPath, []byte(`{"schema_version":"oath.binding-store/v999","bindings":{},"evaluations":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var verGE *oath.GateError
	if _, err := NewBindingStore(badVerPath); !errors.As(err, &verGE) || verGE.Status != oath.StatusPolicyViolation {
		t.Fatalf("P3-P2-2 REGRESSION: NewBindingStore on unsupported schema_version expected StatusPolicyViolation, got %v", err)
	}
	verGE = nil
	if _, _, err := LoadBindingStoreSnapshot(badVerPath); !errors.As(err, &verGE) || verGE.Status != oath.StatusPolicyViolation {
		t.Fatalf("P3-P2-2 REGRESSION: LoadBindingStoreSnapshot on unsupported schema_version expected StatusPolicyViolation, got %v", err)
	}
}

func TestBindingStore_O1AppendJournal200Evaluations(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "bindings.json")
	store, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}

	baseT := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 200; i++ {
		if err := store.RecordEvaluation(&oath.GateEvaluation{
			ProjectID:       "proj-oath",
			TargetRef:       "refs/heads/main",
			BaseCommit:      "base-0",
			CandidateCommit: fmt.Sprintf("cand-%03d", i),
			Status:          oath.StatusFailed,
			ReasonCode:      oath.ReasonRequiredCaseFailed,
			Findings:        []oath.DiagnosticFinding{{ReasonCode: oath.ReasonRequiredCaseFailed, CaseID: fmt.Sprintf("pkg/Test%03d", i)}},
			EvaluatedAt:     baseT.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("RecordEvaluation #%d: %v", i, err)
		}
	}

	// Main binding-store.json stays tiny (< 1 KiB); journal grows strictly O(N).
	mainInfo, err := os.Stat(storePath)
	if err != nil {
		t.Fatalf("stat binding-store.json: %v", err)
	}
	if mainInfo.Size() > 1024 {
		t.Fatalf("expected tiny binding-store.json (<=1 KiB), got %d bytes (evaluations duplicated into main JSON?)", mainInfo.Size())
	}
	journalInfo, err := os.Stat(EvaluationJournalPath(storePath))
	if err != nil {
		t.Fatalf("stat evals journal: %v", err)
	}
	if journalInfo.Size() == 0 || journalInfo.Size() > 256*1024 {
		t.Fatalf("unexpected journal size for 200 evaluations: %d bytes", journalInfo.Size())
	}

	// Verify BindEligible rewrites binding-store.json cleanly WITHOUT duplicating the 200 journaled evals!
	future := time.Now().UTC().Add(time.Hour)
	rec := makeEligibleReceipt("refs/heads/main", "base-0", "cand-000", "view-0", 1, &future)
	dig := mustCanonicalDigest(t, rec)
	key := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "cand-000"}
	if _, created, err := store.BindEligible(key, rec, dig); err != nil || !created {
		t.Fatalf("BindEligible after 200 evaluations failed: created=%v err=%v", created, err)
	}

	// Strictly read-only LoadBindingStoreSnapshot on 0500 dir reads all 200 evaluations + 1 binding with zero duplicates!
	_ = os.Remove(storePath + ".lock")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()

	evals, bindings, err := LoadBindingStoreSnapshot(storePath)
	if err != nil {
		t.Fatalf("LoadBindingStoreSnapshot: %v", err)
	}
	if len(evals) != 200 || len(bindings) != 1 {
		t.Fatalf("expected 200 evaluations and 1 binding (zero duplicates), got evals=%d bindings=%d", len(evals), len(bindings))
	}
	if evals[0].CandidateCommit != "cand-000" || evals[199].CandidateCommit != "cand-199" {
		t.Fatalf("chronological ordering broken: first=%s last=%s", evals[0].CandidateCommit, evals[199].CandidateCommit)
	}
}

func TestBindingStore_NoRedundantJournalReadsOnGateAndPublishPaths(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "bindings.json")
	store, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}
	if err := store.MarkWaiverConsumed("w-used-1"); err != nil {
		t.Fatalf("MarkWaiverConsumed: %v", err)
	}
	baseT := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 50; i++ {
		if err := store.RecordEvaluation(&oath.GateEvaluation{
			ProjectID:       "proj-oath",
			TargetRef:       "refs/heads/main",
			BaseCommit:      "base-0",
			CandidateCommit: fmt.Sprintf("cand-%02d", i),
			Status:          oath.StatusFailed,
			ReasonCode:      oath.ReasonRequiredCaseFailed,
			EvaluatedAt:     baseT.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("RecordEvaluation #%d: %v", i, err)
		}
	}

	resetReadCounters := func() {
		bindingReadHooksMu.Lock()
		bindingReadHooksEnabled = true
		bindingMainReadsForTest = 0
		bindingJournalReadsForTest = 0
		bindingReadHooksMu.Unlock()
	}
	getReadCounters := func() (int64, int64) {
		bindingReadHooksMu.Lock()
		defer bindingReadHooksMu.Unlock()
		return bindingMainReadsForTest, bindingJournalReadsForTest
	}
	defer func() {
		bindingReadHooksMu.Lock()
		bindingReadHooksEnabled = false
		bindingReadHooksMu.Unlock()
	}()

	// 1. Gate open path: NewBindingStore + LoadedConsumedWaivers reads binding-store.json ONCE and .evals.jsonl ZERO times!
	resetReadCounters()
	gateStore, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("reopen BindingStore: %v", err)
	}
	consumed := gateStore.LoadedConsumedWaivers()
	if !consumed["w-used-1"] {
		t.Fatalf("expected LoadedConsumedWaivers to contain w-used-1, got %+v", consumed)
	}
	mainReads, journalReads := getReadCounters()
	if mainReads != 1 || journalReads != 0 {
		t.Fatalf("gate open path expected mainReads=1 journalReads=0, got mainReads=%d journalReads=%d", mainReads, journalReads)
	}

	// 2. Refresh/publish/waiver/record paths MUST perform ZERO .evals.jsonl scans!
	resetReadCounters()
	if !gateStore.ConsumedWaivers()["w-used-1"] {
		t.Fatal("expected ConsumedWaivers to contain w-used-1")
	}
	if !gateStore.IsWaiverConsumed("w-used-1") {
		t.Fatal("expected IsWaiverConsumed(w-used-1)==true")
	}
	if err := gateStore.RecordEvaluation(&oath.GateEvaluation{
		ProjectID:       "proj-opt",
		TargetRef:       "refs/heads/main",
		BaseCommit:      "base-0",
		CandidateCommit: "cand-50",
		Status:          oath.StatusFailed,
		ReasonCode:      oath.ReasonRequiredCaseFailed,
		EvaluatedAt:     baseT.Add(50 * time.Second),
	}); err != nil {
		t.Fatalf("RecordEvaluation #50: %v", err)
	}
	future := time.Now().UTC().Add(time.Hour)
	rec := makeEligibleReceipt("refs/heads/main", "base-0", "cand-00", "view-opt", 1, &future)
	dig := mustCanonicalDigest(t, rec)
	key := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "cand-00"}
	if _, created, err := gateStore.BindEligible(key, rec, dig); err != nil || !created {
		t.Fatalf("BindEligible: created=%v err=%v", created, err)
	}
	_, journalReads = getReadCounters()
	if journalReads != 0 {
		t.Fatalf("waiver/record/bind hot paths expected journalReads=0, got %d", journalReads)
	}

	// 3. History inspection (AllEvaluations & LoadBindingStoreSnapshot) reads .evals.jsonl ONCE and returns all 51 records!
	resetReadCounters()
	allEvals := gateStore.AllEvaluations()
	if len(allEvals) != 51 {
		t.Fatalf("expected 51 evaluations from AllEvaluations, got %d", len(allEvals))
	}
	_, journalReads = getReadCounters()
	if journalReads != 1 {
		t.Fatalf("AllEvaluations expected journalReads=1, got %d", journalReads)
	}

	resetReadCounters()
	snapEvals, snapBindings, err := LoadBindingStoreSnapshot(storePath)
	if err != nil || len(snapEvals) != 51 || len(snapBindings) != 1 {
		t.Fatalf("LoadBindingStoreSnapshot: evals=%d bindings=%d err=%v", len(snapEvals), len(snapBindings), err)
	}
	_, journalReads = getReadCounters()
	if journalReads != 1 {
		t.Fatalf("LoadBindingStoreSnapshot expected journalReads=1, got %d", journalReads)
	}

	// 4. Symlinked .evals.jsonl MUST STILL fail closed immediately on NewBindingStore (O(1) Lstat, 0 journal reads)!
	symDir := t.TempDir()
	symStore := filepath.Join(symDir, "bs.json")
	if err := os.WriteFile(symStore, []byte(`{"schema_version":"oath.binding-store/v1","bindings":{},"evaluations":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(EvaluationJournalPath(storePath), EvaluationJournalPath(symStore)); err != nil {
		t.Fatal(err)
	}
	resetReadCounters()
	_, symErr := NewBindingStore(symStore)
	var ge *oath.GateError
	if !errors.As(symErr, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonEscapingSymlinkOrCollision {
		t.Fatalf("NewBindingStore must reject symlink .evals.jsonl fail-closed, got %v", symErr)
	}
	_, journalReads = getReadCounters()
	if journalReads != 0 {
		t.Fatalf("symlink journal rejection should not scan journal bytes, got journalReads=%d", journalReads)
	}
}

func TestBindingStore_InterruptedTailAndProjected64MiBSizeLimit(t *testing.T) {
	baseT := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// 1. Interrupted append leaving the 2nd record half-written:
	//    - Reopen + RecordEvaluation(3rd) MUST reject explicitly with StatusPolicyViolation/ReasonInvalidSignatureOrSchema
	//      WITHOUT rescanning the full journal (journalReads == 0) AND WITHOUT modifying the journal bytes (preserving valid prefix!).
	//    - LoadBindingStoreSnapshot MUST report explicit incomplete-tail error.
	//    - AllEvaluations MUST NOT return a misleading partial in-memory 3rd entry!
	t.Run("InterruptedHalfWrittenTailRejectedAndValidPrefixPreserved", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "bindings.json")
		store, err := NewBindingStore(storePath)
		if err != nil {
			t.Fatalf("NewBindingStore: %v", err)
		}
		ev1 := &oath.GateEvaluation{
			ProjectID:       "proj-oath",
			TargetRef:       "refs/heads/main",
			BaseCommit:      "base-0",
			CandidateCommit: "cand-1",
			Status:          oath.StatusFailed,
			ReasonCode:      oath.ReasonRequiredCaseFailed,
			EvaluatedAt:     baseT,
		}
		if err := store.RecordEvaluation(ev1); err != nil {
			t.Fatalf("RecordEvaluation #1: %v", err)
		}
		// Simulate an interrupted 2nd append leaving a half-written JSON line without trailing newline.
		jPath := EvaluationJournalPath(storePath)
		validPrefix, err := os.ReadFile(jPath)
		if err != nil {
			t.Fatal(err)
		}
		halfLine := []byte(`{"schema_version":"oath.gate-evaluation/v1","eval_id":"eval-half","project_id":"proj-oath"`)
		corruptBytes := append(append([]byte(nil), validPrefix...), halfLine...)
		if err := os.WriteFile(jPath, corruptBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		// Reopen store (constant-cost main load) and attempt to record a 3rd evaluation.
		bindingReadHooksMu.Lock()
		bindingReadHooksEnabled = true
		bindingJournalReadsForTest = 0
		bindingReadHooksMu.Unlock()
		defer func() {
			bindingReadHooksMu.Lock()
			bindingReadHooksEnabled = false
			bindingReadHooksMu.Unlock()
		}()

		reopened, err := NewBindingStore(storePath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		ev3 := &oath.GateEvaluation{
			ProjectID:       "proj-oath",
			TargetRef:       "refs/heads/main",
			BaseCommit:      "base-0",
			CandidateCommit: "cand-3",
			Status:          oath.StatusFailed,
			ReasonCode:      oath.ReasonRequiredCaseFailed,
			EvaluatedAt:     baseT.Add(2 * time.Second),
		}
		recErr := reopened.RecordEvaluation(ev3)
		var ge *oath.GateError
		if !errors.As(recErr, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonInvalidSignatureOrSchema {
			t.Fatalf("expected StatusPolicyViolation/invalid_signature_or_schema on incomplete tail append, got %v", recErr)
		}
		if !strings.Contains(recErr.Error(), "incomplete trailing record") {
			t.Fatalf("expected explicit incomplete trailing record diagnostic, got %v", recErr)
		}

		// Bounded tail check MUST NOT have performed a full journal scan.
		bindingReadHooksMu.Lock()
		jReads := bindingJournalReadsForTest
		bindingReadHooksMu.Unlock()
		if jReads != 0 {
			t.Fatalf("expected 0 full journal scans during bounded tail check, got %d", jReads)
		}

		// Journal bytes on disk MUST remain byte-for-byte unchanged (valid prefix preserved, ev3 NOT appended!).
		afterBytes, err := os.ReadFile(jPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterBytes, corruptBytes) {
			t.Fatalf("rejected append mutated journal on disk (before=%d bytes, after=%d bytes)", len(corruptBytes), len(afterBytes))
		}
		if !bytes.HasPrefix(afterBytes, validPrefix) {
			t.Fatal("valid prefix was not preserved")
		}

		// AllEvaluations MUST NOT return a misleading in-memory ev3!
		if got := reopened.AllEvaluations(); len(got) != 0 {
			t.Fatalf("expected AllEvaluations to return empty on corrupt journal (never misleading in-memory ev3), got %d entries", len(got))
		}
		// LoadBindingStoreSnapshot MUST also reject explicitly with incomplete-tail diagnostic.
		if _, _, snapErr := LoadBindingStoreSnapshot(storePath); snapErr == nil || !strings.Contains(snapErr.Error(), "incomplete trailing record") {
			t.Fatalf("expected LoadBindingStoreSnapshot incomplete trailing record error, got %v", snapErr)
		}
	})

	// 2. Corrupt JSON final line WITH trailing newline MUST also be caught by bounded tail check!
	t.Run("CorruptFinalLineWithNewlineRejected", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "bindings.json")
		store, err := NewBindingStore(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RecordEvaluation(&oath.GateEvaluation{
			ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "b0", CandidateCommit: "c1",
			Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT,
		}); err != nil {
			t.Fatal(err)
		}
		jPath := EvaluationJournalPath(storePath)
		orig, err := os.ReadFile(jPath)
		if err != nil {
			t.Fatal(err)
		}
		bad := append(append([]byte(nil), orig...), []byte(`{"status":"eligible"}`+"\n")...)
		if err := os.WriteFile(jPath, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		recErr := store.RecordEvaluation(&oath.GateEvaluation{
			ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "b0", CandidateCommit: "c2",
			Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT.Add(time.Second),
		})
		var ge *oath.GateError
		if !errors.As(recErr, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonInvalidSignatureOrSchema {
			t.Fatalf("expected StatusPolicyViolation on corrupt final line, got %v", recErr)
		}
		after, _ := os.ReadFile(jPath)
		if !bytes.Equal(after, bad) {
			t.Fatal("rejected append modified journal")
		}
	})

	// 3. Projected 64 MiB limit check under store lock BEFORE writing:
	//    Build a real valid ~64 MiB journal right below 67,108,864 bytes, attempt an append that would
	//    cross 64 MiB -> MUST fail closed BEFORE writing, leaving the store openable and prior history 100% readable!
	t.Run("Projected64MiBLimitPreventsCrossingAndKeepsHistoryReadable", func(t *testing.T) {
		dir := t.TempDir()
		storePath := filepath.Join(dir, "bindings.json")
		store, err := NewBindingStore(storePath)
		if err != nil {
			t.Fatal(err)
		}
		// Initialize main binding-store.json.
		if err := store.RecordEvaluation(&oath.GateEvaluation{
			ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "b0", CandidateCommit: "seed",
			Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT,
		}); err != nil {
			t.Fatal(err)
		}

		// Build a valid ~160 KiB GateEvaluation line with few JSON tokens (within the 256 KiB
		// tail check window, ~415 lines to reach exact 64 MiB = 67,108,864 bytes in ~1-2s under -race).
		padHex := strings.Repeat("a", 4000)
		digests := make([]string, 40)
		for i := range digests {
			digests[i] = fmt.Sprintf("%04x%s", i, padHex)
		}
		bigEval := receipt.SanitizeGateEvaluation(oath.GateEvaluation{
			SchemaVersion:          oath.SchemaVersionGateEvaluation,
			EvalID:                 "eval-64mib-pad",
			ProjectID:              "proj-oath",
			TargetRef:              "refs/heads/main",
			BaseCommit:             "base-64m",
			CandidateCommit:        "cand-64m",
			Status:                 oath.StatusFailed,
			ReasonCode:             oath.ReasonRequiredCaseFailed,
			ExistingOutcomeDigests: digests,
			EvaluatedAt:            baseT,
		})
		bigLine, err := json.Marshal(bigEval)
		if err != nil {
			t.Fatal(err)
		}
		bigLine = append(bigLine, '\n')

		// Small ~300-byte line to pack tightly within < 400 bytes of exact 64 MiB (67,108,864).
		smallEval := receipt.SanitizeGateEvaluation(oath.GateEvaluation{
			SchemaVersion:   oath.SchemaVersionGateEvaluation,
			EvalID:          "eval-64mib-small",
			ProjectID:       "proj-oath",
			TargetRef:       "refs/heads/main",
			BaseCommit:      "base-64m",
			CandidateCommit: "cand-small",
			Status:          oath.StatusFailed,
			ReasonCode:      oath.ReasonRequiredCaseFailed,
			EvaluatedAt:     baseT.Add(time.Second),
		})
		smallLine, err := json.Marshal(smallEval)
		if err != nil {
			t.Fatal(err)
		}
		smallLine = append(smallLine, '\n')

		// Next append (~500 bytes) must push projected size over 64 MiB!
		overflowEval := &oath.GateEvaluation{
			ProjectID:       "proj-oath",
			TargetRef:       "refs/heads/main",
			BaseCommit:      "base-64m",
			CandidateCommit: "cand-overflow",
			Status:          oath.StatusFailed,
			ReasonCode:      oath.ReasonRequiredCaseFailed,
			Findings: []oath.DiagnosticFinding{{
				ReasonCode:     oath.ReasonRequiredCaseFailed,
				CaseID:         "pkg/TestOverflow",
				Counterexample: strings.Repeat("y", 250),
			}},
			EvaluatedAt: baseT.Add(2 * time.Second),
		}

		// Pack valid records up to within len(smallLine) of 64 MiB.
		jPath := EvaluationJournalPath(storePath)
		jf, err := os.OpenFile(jPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		var written int64
		bigCount := int((maxBindingStoreFileBytes - int64(len(smallLine))) / int64(len(bigLine)))
		for i := 0; i < bigCount; i++ {
			n, wErr := jf.Write(bigLine)
			if wErr != nil {
				_ = jf.Close()
				t.Fatal(wErr)
			}
			written += int64(n)
		}
		smallCount := 0
		for written+int64(len(smallLine)) <= maxBindingStoreFileBytes {
			n, wErr := jf.Write(smallLine)
			if wErr != nil {
				_ = jf.Close()
				t.Fatal(wErr)
			}
			written += int64(n)
			smallCount++
		}
		if err := jf.Close(); err != nil {
			t.Fatal(err)
		}
		wantTotalRecords := bigCount + smallCount
		if written > maxBindingStoreFileBytes || maxBindingStoreFileBytes-written >= int64(len(smallLine)) {
			t.Fatalf("test setup error: written=%d limit=%d smallLine=%d", written, maxBindingStoreFileBytes, len(smallLine))
		}

		// Attempt append that would cross 64 MiB -> MUST fail closed BEFORE writing!
		ovErr := store.RecordEvaluation(overflowEval)
		var ge *oath.GateError
		if !errors.As(ovErr, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonPolicyViolation {
			t.Fatalf("expected StatusPolicyViolation/policy_violation on projected 64 MiB overflow, got %v", ovErr)
		}
		// File size MUST remain untouched at written (<= 64 MiB).
		fi, err := os.Stat(jPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() != written {
			t.Fatalf("overflowing append modified file size: got %d, want %d", fi.Size(), written)
		}
		// Store MUST still reopen cleanly AND prior history MUST remain 100% readable!
		reopened, err := NewBindingStore(storePath)
		if err != nil {
			t.Fatalf("reopening store after rejected 64 MiB append failed: %v", err)
		}
		_ = reopened
		evals, _, err := LoadBindingStoreSnapshot(storePath)
		if err != nil {
			t.Fatalf("LoadBindingStoreSnapshot after rejected 64 MiB append failed: %v", err)
		}
		if len(evals) != wantTotalRecords {
			t.Fatalf("expected all %d prior records readable after rejected overflow, got %d", wantTotalRecords, len(evals))
		}
	})

	// 4. Boundary lengths (262,143 / 262,144 / 262,145 bytes incl. LF) AND large 3,000-finding
	//    (~327 KiB) pre-upgrade record preceded by a small record, followed by reopen + small append,
	//    PLUS verifying small appends read <= 4 KiB in the tail check!
	t.Run("LargeValidTailBoundariesAndSmall4KiBTailRead", func(t *testing.T) {
		buildExactLengthEval := func(t *testing.T, targetLen int, cand string, ts time.Time) *oath.GateEvaluation {
			t.Helper()
			// Pack findings close to targetLen, leaving ~250 bytes of slack in finding[0].Counterexample
			// (which stays well under SanitizePeerFinding's 512-byte counterexample cap) to hit exact byte length!
			ev := &oath.GateEvaluation{
				SchemaVersion:   oath.SchemaVersionGateEvaluation,
				EvalID:          "eval-exact-" + cand,
				ProjectID:       "proj-oath",
				TargetRef:       "refs/heads/main",
				BaseCommit:      "base-0",
				CandidateCommit: cand,
				Status:          oath.StatusFailed,
				ReasonCode:      oath.ReasonRequiredCaseFailed,
				Findings: []oath.DiagnosticFinding{{
					ReasonCode:     oath.ReasonRequiredCaseFailed,
					CaseID:         "pkg/TestPad0",
					Counterexample: strings.Repeat("p", 200),
				}},
				EvaluatedAt: ts,
			}
			marshalLen := func(e *oath.GateEvaluation) int {
				san := receipt.SanitizeGateEvaluation(*e)
				b, err := json.Marshal(san)
				if err != nil {
					t.Fatal(err)
				}
				return len(b) + 1 // including trailing '\n'
			}
			baseLen := marshalLen(ev)
			ev.Findings = append(ev.Findings, oath.DiagnosticFinding{
				ReasonCode:     oath.ReasonRequiredCaseFailed,
				CaseID:         fmt.Sprintf("pkg/TestCase%05d", 1),
				Counterexample: strings.Repeat("x", 150),
			})
			oneMoreLen := marshalLen(ev)
			perFinding := oneMoreLen - baseLen
			idx := 2
			if perFinding > 0 && targetLen-oneMoreLen > 240 {
				batch := (targetLen - oneMoreLen - 240) / perFinding
				for i := 0; i < batch; i++ {
					ev.Findings = append(ev.Findings, oath.DiagnosticFinding{
						ReasonCode:     oath.ReasonRequiredCaseFailed,
						CaseID:         fmt.Sprintf("pkg/TestCase%05d", idx),
						Counterexample: strings.Repeat("x", 150),
					})
					idx++
				}
			}
			for marshalLen(ev)+240 < targetLen {
				ev.Findings = append(ev.Findings, oath.DiagnosticFinding{
					ReasonCode:     oath.ReasonRequiredCaseFailed,
					CaseID:         fmt.Sprintf("pkg/TestCase%05d", idx),
					Counterexample: strings.Repeat("x", 150),
				})
				idx++
			}
			delta := targetLen - marshalLen(ev)
			newPadLen := 200 + delta
			if newPadLen < 1 || newPadLen > 480 {
				t.Fatalf("unable to hit exact length %d (delta=%d, newPadLen=%d)", targetLen, delta, newPadLen)
			}
			ev.Findings[0].Counterexample = strings.Repeat("p", newPadLen)
			if got := marshalLen(ev); got != targetLen {
				t.Fatalf("exact length mismatch: got %d, want %d", got, targetLen)
			}
			return ev
		}

		// Test exact 262,143 / 262,144 / 262,145 byte records preceded by a small record, then reopen + small append!
		for _, boundaryLen := range []int{262143, 262144, 262145} {
			dir := t.TempDir()
			storePath := filepath.Join(dir, "bindings.json")
			store, err := NewBindingStore(storePath)
			if err != nil {
				t.Fatalf("boundary %d NewBindingStore: %v", boundaryLen, err)
			}
			if err := store.RecordEvaluation(&oath.GateEvaluation{
				ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "small-first",
				Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT,
			}); err != nil {
				t.Fatalf("boundary %d record #1: %v", boundaryLen, err)
			}
			jPath := EvaluationJournalPath(storePath)
			fi1, err := os.Stat(jPath)
			if err != nil {
				t.Fatal(err)
			}
			exactEv := buildExactLengthEval(t, boundaryLen, fmt.Sprintf("cand-%d", boundaryLen), baseT.Add(time.Second))
			if err := store.RecordEvaluation(exactEv); err != nil {
				t.Fatalf("boundary %d record #2: %v", boundaryLen, err)
			}
			fi2, err := os.Stat(jPath)
			if err != nil {
				t.Fatal(err)
			}
			if gotRecordBytes := int(fi2.Size() - fi1.Size()); gotRecordBytes != boundaryLen {
				t.Fatalf("boundary %d written record bytes=%d, want %d", boundaryLen, gotRecordBytes, boundaryLen)
			}

			reopened, err := NewBindingStore(storePath)
			if err != nil {
				t.Fatalf("boundary %d reopen: %v", boundaryLen, err)
			}
			if err := reopened.RecordEvaluation(&oath.GateEvaluation{
				ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "small-after",
				Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT.Add(2 * time.Second),
			}); err != nil {
				t.Fatalf("boundary %d REGRESSION: small append after %d-byte record failed: %v", boundaryLen, boundaryLen, err)
			}
			evals, _, err := LoadBindingStoreSnapshot(storePath)
			if err != nil || len(evals) != 3 {
				t.Fatalf("boundary %d snapshot expected 3 records, got len=%d err=%v", boundaryLen, len(evals), err)
			}
		}

		// Test large 3,000-finding (~327 KiB) record preceded by a small record, then reopen + small append,
		// PLUS verify a subsequent small append reads <= 4 KiB in the tail check (not 256 KiB)!
		dir := t.TempDir()
		storePath := filepath.Join(dir, "bindings.json")
		store, err := NewBindingStore(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RecordEvaluation(&oath.GateEvaluation{
			ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "small-pre",
			Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT,
		}); err != nil {
			t.Fatal(err)
		}
		findings3000 := make([]oath.DiagnosticFinding, 3000)
		for i := range findings3000 {
			findings3000[i] = oath.DiagnosticFinding{
				ReasonCode:     oath.ReasonRequiredCaseFailed,
				CaseID:         fmt.Sprintf("pkg/suite/TestFinding%04d", i),
				Counterexample: "mismatch_value_12345",
			}
		}
		if err := store.RecordEvaluation(&oath.GateEvaluation{
			ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "large-3000",
			Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, Findings: findings3000,
			EvaluatedAt: baseT.Add(time.Second),
		}); err != nil {
			t.Fatalf("record 3000-finding evaluation: %v", err)
		}
		jPath := EvaluationJournalPath(storePath)
		fiLarge, err := os.Stat(jPath)
		if err != nil || fiLarge.Size() < 300*1024 {
			t.Fatalf("expected >300 KiB journal after 3000-finding record, got %v err=%v", fiLarge, err)
		}

		reopened, err := NewBindingStore(storePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := reopened.RecordEvaluation(&oath.GateEvaluation{
			ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "small-post-1",
			Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT.Add(2 * time.Second),
		}); err != nil {
			t.Fatalf("REGRESSION: small append after 3000-finding (>300 KiB) record failed: %v", err)
		}

		// Now the final record is small (~300 bytes) -> next small append MUST read <= 4 KiB (NOT 256 KiB and 0 full scans)!
		bindingReadHooksMu.Lock()
		bindingReadHooksEnabled = true
		bindingJournalReadsForTest = 0
		bindingTailReadBytesForTest = 0
		bindingReadHooksMu.Unlock()
		defer func() {
			bindingReadHooksMu.Lock()
			bindingReadHooksEnabled = false
			bindingReadHooksMu.Unlock()
		}()

		if err := reopened.RecordEvaluation(&oath.GateEvaluation{
			ProjectID: "proj-oath", TargetRef: "refs/heads/main", BaseCommit: "base-0", CandidateCommit: "small-post-2",
			Status: oath.StatusFailed, ReasonCode: oath.ReasonRequiredCaseFailed, EvaluatedAt: baseT.Add(3 * time.Second),
		}); err != nil {
			t.Fatalf("small append #2 after large record failed: %v", err)
		}
		bindingReadHooksMu.Lock()
		jReads := bindingJournalReadsForTest
		tailBytes := bindingTailReadBytesForTest
		bindingReadHooksMu.Unlock()
		if jReads != 0 || tailBytes > int64(initialEvaluationJournalTailChunkBytes) {
			t.Fatalf("small append tail check expected jReads=0 and tailBytes<=%d, got jReads=%d tailBytes=%d", initialEvaluationJournalTailChunkBytes, jReads, tailBytes)
		}

		evals, _, err := LoadBindingStoreSnapshot(storePath)
		if err != nil || len(evals) != 4 || len(evals[1].Findings) != 3000 {
			t.Fatalf("expected 4 records with 3000 findings on record #2, got len=%d err=%v", len(evals), err)
		}
	})
}
