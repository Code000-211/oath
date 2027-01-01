package publish

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

type mockGit struct {
	mu          sync.Mutex
	head        map[string]string
	parents     map[string][]string
	ancestors   map[string]map[string]bool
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
func (m *mockGit) CommitTree(context.Context, string) (string, error) { return "tree1", nil }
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
	if anc == desc {
		return true, nil
	}
	return m.ancestors[anc][desc], nil
}

func makeEligibleReceipt(ref, base, cand, viewDigest string, epoch oath.Counter, expires *time.Time) *oath.AdmissionReceipt {
	return &oath.AdmissionReceipt{
		SchemaVersion:   oath.SchemaVersionAdmission,
		ProjectID:       "proj-oath",
		TargetRef:       ref,
		BaseCommit:      base,
		CandidateCommit: cand,
		CandidateTree:   "tree-c",
		View: oath.AuthoritativeView{
			Mode:       "git_only",
			BaseCommit: base,
			ViewDigest: viewDigest,
		},
		TrustEpoch: epoch,
		ExpiresAt:  expires,
		Status:     oath.StatusEligible,
		IssuedAt:   time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC),
	}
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

	// First eligible receipt consumes write-once slot.
	eligible := makeEligibleReceipt(ref, "commitB", "commitC", "v1", 1, nil)
	rec, created, err := store.BindEligible(key, eligible, "sha256:r1")
	if err != nil || !created || rec.ReceiptDigest != "sha256:r1" {
		t.Fatalf("first BindEligible failed: rec=%+v created=%v err=%v", rec, created, err)
	}

	// Idempotent re-bind with same digest returns existing record, created=false.
	rec2, created2, err := store.BindEligible(key, eligible, "sha256:r1")
	if err != nil || created2 || rec2.ReceiptDigest != "sha256:r1" {
		t.Fatalf("idempotent BindEligible failed: rec=%+v created=%v err=%v", rec2, created2, err)
	}

	// Conflicting re-bind with different digest MUST fail with ReasonReceiptAlreadyBound.
	if _, _, err := store.BindEligible(key, eligible, "sha256:r2"); err == nil {
		t.Fatal("expected conflicting BindEligible to fail")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonReceiptAlreadyBound {
			t.Fatalf("unexpected error for conflicting bind: %v", err)
		}
	}

	// Durable reload preserves both binding and intermediate evaluation history.
	reloaded, err := NewBindingStore(storePath)
	if err != nil {
		t.Fatalf("reload BindingStore: %v", err)
	}
	if b, ok := reloaded.LookupBinding(key); !ok || b.ReceiptDigest != "sha256:r1" {
		t.Fatalf("reloaded binding mismatch: ok=%v b=%+v", ok, b)
	}
	if evs := reloaded.EvaluationsFor(key); len(evs) != 1 {
		t.Fatalf("reloaded evaluations mismatch: %d", len(evs))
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
	if res, err := pub.PublishTransition(ctx, ref, expRec, "sha256:exp", liveView, 1, now); err == nil || res.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("expected expired receipt rejection, got res=%+v err=%v", res, err)
	}

	// Live view mismatch rejected (R42).
	validRec := makeEligibleReceipt(ref, "commitB", "commitC", "view-1", 1, &future)
	badView := liveView
	badView.ViewDigest = "view-2"
	if res, err := pub.PublishTransition(ctx, ref, validRec, "sha256:r1", badView, 1, now); err == nil || res.Status != oath.StatusStale {
		t.Fatalf("expected stale on view mismatch, got res=%+v err=%v", res, err)
	}

	// Non-sole-parent commit rejected (R49).
	mergeRec := makeEligibleReceipt(ref, "commitB", "commitMerge", "view-1", 1, &future)
	if res, err := pub.PublishTransition(ctx, ref, mergeRec, "sha256:m1", liveView, 1, now); err == nil || res.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected policy violation for merge commit, got res=%+v err=%v", res, err)
	}

	// Successful B -> C transition.
	res, err := pub.PublishTransition(ctx, ref, validRec, "sha256:r1", liveView, 1, now)
	if err != nil || !res.Landed || res.Status != oath.StatusLanded || !res.BindingCreated {
		t.Fatalf("expected landed transition, got res=%+v err=%v", res, err)
	}

	// Publishing again when head already moved to commitC returns stale/head_advanced (R48).
	if res2, err := pub.PublishTransition(ctx, ref, validRec, "sha256:r1", liveView, 1, now); err == nil || res2.ReasonCode != oath.ReasonHeadAdvanced {
		t.Fatalf("expected head_advanced after landing, got res=%+v err=%v", res2, err)
	}

	// ReconcileAfterCrash: exact C at head -> ReconcileLanded (R50).
	key := oath.ReceiptBindingKey{ProjectID: "proj-oath", TargetRef: ref, BaseCommit: "commitB", CandidateCommit: "commitC"}
	recOut, err := pub.ReconcileAfterCrash(ctx, ref, key, "sha256:r1")
	if err != nil || recOut.State != ReconcileLanded || recOut.Status != oath.StatusLanded || !recOut.BindingMatched {
		t.Fatalf("expected ReconcileLanded at head C, got %+v err=%v", recOut, err)
	}

	// ReconcileAfterCrash: subsequent merge ahead of C -> STILL ReconcileLanded (R50)!
	git.head[ref] = "commitLaterMerge"
	git.ancestors["commitC"] = map[string]bool{"commitLaterMerge": true}
	recOut, err = pub.ReconcileAfterCrash(ctx, ref, key, "sha256:r1")
	if err != nil || recOut.State != ReconcileLanded || recOut.Status != oath.StatusLanded {
		t.Fatalf("expected ReconcileLanded when C is ancestor of head, got %+v err=%v", recOut, err)
	}

	// ReconcileAfterCrash: still at B with valid binding -> retryable_after_revalidation.
	git.head[ref] = "commitB"
	recOut, err = pub.ReconcileAfterCrash(ctx, ref, key, "sha256:r1")
	if err != nil || recOut.State != ReconcileRetryableAfterReval {
		t.Fatalf("expected retryable_after_revalidation at B, got %+v err=%v", recOut, err)
	}

	// ReconcileAfterCrash: diverged head -> halt_for_reconciliation.
	git.head[ref] = "commitDiverged"
	recOut, err = pub.ReconcileAfterCrash(ctx, ref, key, "sha256:r1")
	if err != nil || recOut.State != ReconcileHaltInconsistent {
		t.Fatalf("expected halt_for_reconciliation on diverged head, got %+v err=%v", recOut, err)
	}

	// AdminRecover suspends publication, bumps trust epoch, invalidates open grants (R51).
	newEpoch := pub.AdminRecover(2)
	if !pub.IsSuspended() || newEpoch != 2 {
		t.Fatalf("expected suspended epoch 2, got suspended=%v epoch=%d", pub.IsSuspended(), newEpoch)
	}
	git.head[ref] = "commitB"
	if res, err := pub.PublishTransition(ctx, ref, validRec, "sha256:r1", liveView, 2, now); err == nil || res.Status != oath.StatusInconclusive {
		t.Fatalf("expected suspended rejection, got res=%+v err=%v", res, err)
	}
	pub.Resume()
	if res, err := pub.PublishTransition(ctx, ref, validRec, "sha256:r1", liveView, 2, now); err == nil || res.Status != oath.StatusStale {
		t.Fatalf("expected old-epoch receipt invalidated after Resume, got res=%+v err=%v", res, err)
	}
}
