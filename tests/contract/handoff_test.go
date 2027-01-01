package contract_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/pkg/oath"
)

// R37: Protected review expects a new spec, candidate still presents parent -> blocked even with green old suite.
func TestR37_CandidatePresentingParentWhenNewSpecExpectedBlocked(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	expectedNewSpec := sha256Hex([]byte("spec-v2"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"a.go": "package a\n"})
	cand := commitFiles(t, e.repoDir, "cand with old spec", map[string]string{"a.go": "package a\n// green old suite\n"})

	key := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-37"}
	if _, err := e.reviewStore.RecordEvent(oath.AssignmentRecord{
		Key:                 key,
		Scope:               ".oath/spec-chain/s.md",
		Revision:            1,
		State:               oath.AssignmentApproved,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-r37-1",
		ParentSpecDigest:    parentSpec,
		EffectiveSpecDigest: expectedNewSpec,
		AuthorizationProof:  "sshsig:alice-r37",
		RecordedAt:          e.now,
	}); err != nil {
		t.Fatalf("RecordEvent: %v", err)
	}

	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestOldGreen")
	out := e.makeImplOutcome("run-r37", cand, m, parentSpec, e.passingObs("pkg/TestOldGreen"))
	in := e.baseGateInput(base, cand, parentSpec, m, d, inv, out)
	in.AssignmentSnapshot = e.reviewStore.Snapshot("snap-r37", []oath.AssignmentKey{key})

	res := e.evaluator.Evaluate(in)
	assertGateStatus(t, res, oath.StatusFailed, oath.ReasonSpecMismatch)

	RecordScenario(t, "R37", "candidate presenting parent spec blocked with spec_mismatch even with green old suite")
}

// R38: Authoritative absence follows ordinary path with zero extra form; direct unapproved edit blocked;
// lookup loss -> blocked, never inferred ordinary.
func TestR38_AuthoritativeAbsenceUnapprovedEditAndLookupLoss(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	editedSpec := sha256Hex([]byte("spec-edited-unapproved"))

	// 1. Authoritative absence + unchanged spec -> eligible ordinary path.
	absSnap := oath.AssignmentSnapshot{SnapshotID: "abs-1", AuthoritativeLookup: true, AuthoritativeAbsent: true}
	rAbs, err := e.resolver.ResolveHandoff(e.pol, absSnap, parentSpec, parentSpec, "", e.now)
	if err != nil || rAbs.Status != oath.StatusEligible || rAbs.NeedsSpecChange {
		t.Fatalf("authoritative absence should follow ordinary path: %+v err=%v", rAbs, err)
	}

	// 2. Direct unapproved spec edit -> review_required.
	rEdit, err := e.resolver.ResolveHandoff(e.pol, absSnap, parentSpec, editedSpec, "", e.now)
	if err != nil || rEdit.Status != oath.StatusReviewRequired || rEdit.ReasonCode != oath.ReasonSpecUnapprovedEdit {
		t.Fatalf("unapproved edit must require review: %+v err=%v", rEdit, err)
	}

	// 3. Lookup loss (AuthoritativeLookup=false) -> inconclusive, NEVER inferred ordinary.
	lostSnap := oath.AssignmentSnapshot{SnapshotID: "lost-1", AuthoritativeLookup: false, AuthoritativeAbsent: false}
	rLost, err := e.resolver.ResolveHandoff(e.pol, lostSnap, parentSpec, parentSpec, "", e.now)
	if err != nil || rLost.Status != oath.StatusInconclusive || rLost.ReasonCode != oath.ReasonAssignmentMissing {
		t.Fatalf("lookup loss must block inconclusive, got %+v err=%v", rLost, err)
	}

	RecordScenario(t, "R38", "authoritative absence follows ordinary path, unapproved edit blocked, lookup loss blocked inconclusive")
}

// R39: Two-step pending before approved, atomic approved, idempotent event_id replay,
// conflicting event_id rejected, delayed older event cannot overwrite newer revision.
func TestR39_TwoStepAtomicIdempotentReplayAndRevisionOrdering(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	propSpec := sha256Hex([]byte("spec-v2"))
	storePath := filepath.Join(t.TempDir(), "r39.json")
	st, err := review.NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Two-step flow: rev 1 pending -> rev 2 approved.
	keyTwo := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-39-two"}
	r1, err := st.RecordEvent(oath.AssignmentRecord{
		Key:              keyTwo,
		Scope:            "spec",
		Revision:         1,
		State:            oath.AssignmentPending,
		Actor:            "alice",
		ActorRole:        "maintainer",
		EventID:          "ev-39-pend",
		ParentSpecDigest: parentSpec,
		ProposalDigest:   propSpec,
		RecordedAt:       e.now,
	})
	if err != nil || r1.State != oath.AssignmentPending {
		t.Fatalf("two-step pending failed: %+v err=%v", r1, err)
	}
	res := review.NewResolver(st)
	pendRes, _ := res.ResolveHandoff(e.pol, st.Snapshot("s1", []oath.AssignmentKey{keyTwo}), parentSpec, propSpec, "", e.now)
	if pendRes.Status != oath.StatusReviewRequired || pendRes.ReasonCode != oath.ReasonAssignmentPending {
		t.Fatalf("pending assignment must block with review_required: %+v", pendRes)
	}

	rev1 := oath.Counter(1)
	recApprove := oath.AssignmentRecord{
		Key:                 keyTwo,
		Scope:               "spec",
		Revision:            2,
		PredecessorRevision: &rev1,
		State:               oath.AssignmentApproved,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-39-appr",
		ParentSpecDigest:    parentSpec,
		EffectiveSpecDigest: propSpec,
		AuthorizationProof:  "sshsig:alice-39",
		RecordedAt:          e.now.Add(time.Minute),
	}
	if _, err := st.RecordEvent(recApprove); err != nil {
		t.Fatalf("two-step approve failed: %v", err)
	}

	// Idempotent event_id replay succeeds.
	replayed, err := st.RecordEvent(recApprove)
	if err != nil || replayed.Revision != 2 {
		t.Fatalf("idempotent event_id replay failed: %+v err=%v", replayed, err)
	}

	// Conflicting reuse of same event_id rejected.
	conflict := recApprove
	conflict.EffectiveSpecDigest = sha256Hex([]byte("spec-tampered"))
	var ge *oath.GateError
	if _, err := st.RecordEvent(conflict); !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
		t.Fatalf("conflicting event_id reuse must be policy_violation, got %v", err)
	}

	// Delayed older event (rev 1) cannot overwrite rev 2.
	older := recApprove
	older.EventID = "ev-39-delayed"
	older.Revision = 1
	older.PredecessorRevision = nil
	if _, err := st.RecordEvent(older); !errors.As(err, &ge) || ge.Status != oath.StatusStale {
		t.Fatalf("delayed older revision must be stale, got %v", err)
	}

	// Atomic flow: direct approved as revision 1.
	keyAtom := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-39-atom"}
	atomRec, err := st.RecordEvent(oath.AssignmentRecord{
		Key:                 keyAtom,
		Scope:               "spec",
		Revision:            1,
		State:               oath.AssignmentApproved,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-39-atom",
		ParentSpecDigest:    parentSpec,
		EffectiveSpecDigest: propSpec,
		AuthorizationProof:  "sshsig:alice-atom",
		RecordedAt:          e.now,
	})
	if err != nil || atomRec.State != oath.AssignmentApproved {
		t.Fatalf("atomic approved failed: %+v err=%v", atomRec, err)
	}

	RecordScenario(t, "R39", "two-step pending->approved, atomic approved, idempotent replay, conflicting event_id rejected, delayed rev blocked")
}

// R40: Multi-assignment combination explicitly REJECTED in Core; tracked vs detached spec conflict halts!
func TestR40_MultiAssignmentRejectedAndTrackedDetachedConflictHalts(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	specA := sha256Hex([]byte("spec-a"))
	specB := sha256Hex([]byte("spec-b"))

	// 1. Multi-assignment snapshot rejected in Core.
	multiSnap := oath.AssignmentSnapshot{
		SnapshotID:          "multi-1",
		AuthoritativeLookup: true,
		Assignments: []oath.AssignmentRecord{
			{Key: oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-1"}, State: oath.AssignmentApproved},
			{Key: oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-2"}, State: oath.AssignmentApproved},
		},
	}
	rMulti, err := e.resolver.ResolveHandoff(e.pol, multiSnap, parentSpec, specA, "", e.now)
	if err != nil || rMulti.Status != oath.StatusInconclusive || rMulti.ReasonCode != oath.ReasonMultiAssignmentUnsupported {
		t.Fatalf("multi-assignment must be rejected in Core: %+v err=%v", rMulti, err)
	}

	// 2. Tracked vs detached spec conflict halts with policy_violation.
	absSnap := oath.AssignmentSnapshot{SnapshotID: "abs-40", AuthoritativeLookup: true, AuthoritativeAbsent: true}
	rClash, err := e.resolver.ResolveHandoff(e.pol, absSnap, parentSpec, specA, specB, e.now)
	if err != nil || rClash.Status != oath.StatusPolicyViolation || rClash.ReasonCode != oath.ReasonSpecTrackedDetachedClash {
		t.Fatalf("tracked/detached conflict must halt: %+v err=%v", rClash, err)
	}

	RecordScenario(t, "R40", "multi-assignment explicitly rejected in Core; tracked vs detached spec conflict halted with policy_violation")
}

// R41: Withdrawal/supersession/first registration between eval & publish fences old result;
// returned_to_parent cannot resurrect old approval.
func TestR41_FencingLifecycleTransitionsAndNoResurrection(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	newSpec := sha256Hex([]byte("spec-v2"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"f.go": "package f\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"f.go": "package f\n// v2\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestF")
	out := e.makeImplOutcome("run-r41", cand, m, newSpec, e.passingObs("pkg/TestF"))

	key := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-41"}
	if _, err := e.reviewStore.RecordEvent(oath.AssignmentRecord{
		Key:                 key,
		Scope:               "spec",
		Revision:            1,
		State:               oath.AssignmentApproved,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-r41-appr",
		ParentSpecDigest:    parentSpec,
		EffectiveSpecDigest: newSpec,
		AuthorizationProof:  "sshsig:alice-41",
		RecordedAt:          e.now,
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}

	// Withdrawal fences old approval.
	rev1 := oath.Counter(1)
	if _, err := e.reviewStore.RecordEvent(oath.AssignmentRecord{
		Key:                 key,
		Scope:               "spec",
		Revision:            2,
		PredecessorRevision: &rev1,
		State:               oath.AssignmentWithdrawn,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-r41-wd",
		ParentSpecDigest:    parentSpec,
		AuthorizationProof:  "sshsig:alice-wd",
		RecordedAt:          e.now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	inWd := e.baseGateInput(base, cand, newSpec, m, d, inv, out)
	inWd.AssignmentSnapshot = e.reviewStore.Snapshot("s-wd", []oath.AssignmentKey{key})
	resWd := e.evaluator.Evaluate(inWd)
	assertGateStatus(t, resWd, oath.StatusFailed, oath.ReasonAssignmentInvalid)

	// Supersession fences old approval.
	rev2 := oath.Counter(2)
	if _, err := e.reviewStore.RecordEvent(oath.AssignmentRecord{
		Key:                 key,
		Scope:               "spec",
		Revision:            3,
		PredecessorRevision: &rev2,
		State:               oath.AssignmentSuperseded,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-r41-sup",
		ParentSpecDigest:    parentSpec,
		AuthorizationProof:  "sshsig:alice-sup",
		RecordedAt:          e.now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("supersede: %v", err)
	}
	rSup, _ := e.resolver.ResolveHandoff(e.pol, e.reviewStore.Snapshot("s-sup", []oath.AssignmentKey{key}), parentSpec, newSpec, "", e.now)
	if rSup.Status != oath.StatusFailed {
		t.Fatalf("superseded must fail: %+v", rSup)
	}

	// Returned to parent cannot resurrect old approval for newSpec.
	rev3 := oath.Counter(3)
	if _, err := e.reviewStore.RecordEvent(oath.AssignmentRecord{
		Key:                 key,
		Scope:               "spec",
		Revision:            4,
		PredecessorRevision: &rev3,
		State:               oath.AssignmentReturnedToParent,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-r41-ret",
		ParentSpecDigest:    parentSpec,
		AuthorizationProof:  "sshsig:alice-ret",
		RecordedAt:          e.now.Add(3 * time.Minute),
	}); err != nil {
		t.Fatalf("return_to_parent: %v", err)
	}
	rRet, _ := e.resolver.ResolveHandoff(e.pol, e.reviewStore.Snapshot("s-ret", []oath.AssignmentKey{key}), parentSpec, newSpec, "", e.now)
	if rRet.Status == oath.StatusEligible || rRet.SpecApproved {
		t.Fatalf("returned_to_parent must never resurrect earlier approval: %+v", rRet)
	}

	// First registration arriving between eval and publish fences old view via LiveViewDigest mismatch.
	inFirstReg := e.baseGateInput(base, cand, parentSpec, m, d, inv, e.makeImplOutcome("run-r41-view", cand, m, parentSpec, e.passingObs("pkg/TestF")))
	inFirstReg.LiveViewDigest = sha256Hex([]byte("new-view-after-first-registration"))
	resFirstReg := e.evaluator.Evaluate(inFirstReg)
	assertGateStatus(t, resFirstReg, oath.StatusStale, oath.ReasonAssignmentAdvanced)

	RecordScenario(t, "R41", "withdrawal, supersession, and first registration fence old results; returned_to_parent never resurrects old approval")
}

// R42: Relevant assignment change BEFORE binding recomputes AND AFTER binding fences/reconciles;
// lost ack alone requires no new commit.
func TestR42_AssignmentChangeBeforeAndAfterBinding(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"g.go": "package g\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"g.go": "package g\n// v2\n"})
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestG")
	out := e.makeImplOutcome("run-r42", cand, m, specDigest, e.passingObs("pkg/TestG"))

	// 1. Before binding: view advances -> stale (triggers recompute, no receipt bound).
	inBefore := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	inBefore.LiveViewDigest = sha256Hex([]byte("updated-assignment-view"))
	resBefore := e.evaluator.Evaluate(inBefore)
	assertGateStatus(t, resBefore, oath.StatusStale, oath.ReasonAssignmentAdvanced)

	// 2. Recompute against consistent new view -> eligible, bind write-once.
	newView := e.makeView(base, "reg-rev-2")
	inClean := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	inClean.View = newView
	resClean := e.evaluator.Evaluate(inClean)
	assertGateStatus(t, resClean, oath.StatusEligible, oath.ReasonOK)

	bStore, err := publish.NewBindingStore(filepath.Join(t.TempDir(), "bindings.json"))
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}
	pub := publish.NewPublisher(e.git, bStore, e.pol.TrustEpoch)
	recDigest := sha256Hex([]byte("receipt-r42"))
	bindKey := oath.ReceiptBindingKey{ProjectID: testProjectID, TargetRef: testTargetRef, BaseCommit: base, CandidateCommit: cand}
	if _, created, err := bStore.BindEligible(bindKey, resClean.Receipt, recDigest); err != nil || !created {
		t.Fatalf("BindEligible failed: created=%v err=%v", created, err)
	}

	// 3. After binding: assignment/view advances -> PublishTransition fences with stale!
	advancedView := e.makeView(base, "reg-rev-3")
	pubRes, err := pub.PublishTransition(t.Context(), testTargetRef, resClean.Receipt, recDigest, advancedView, e.pol.TrustEpoch, e.now)
	if err == nil || pubRes.Status != oath.StatusStale || pubRes.ReasonCode != oath.ReasonAssignmentAdvanced {
		t.Fatalf("post-binding view advance must fence with stale: %+v err=%v", pubRes, err)
	}

	// 4. Lost ack alone on identical receipt & view is idempotent (no new commit required).
	_, created2, err := bStore.BindEligible(bindKey, resClean.Receipt, recDigest)
	if err != nil || created2 {
		t.Fatalf("idempotent re-bind on lost ack should succeed with created=false: created=%v err=%v", created2, err)
	}

	RecordScenario(t, "R42", "assignment/view advance fences both before and after binding; lost ack is idempotent on same commit")
}

// R43: review_required pauses without burning write-once eligible binding and resumes automatically
// on the SAME commit C upon valid approval; duplicate ack triggers no second run; inconclusive does NOT auto-retry.
func TestR43_ReviewRequiredPreservesBindingAndResumesSameCommit(t *testing.T) {
	e := newTestEnv(t)
	parentSpec := sha256Hex([]byte("spec-v1"))
	newSpec := sha256Hex([]byte("spec-v2"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"h.go": "package h\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"h.go": "package h\n// v2\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestH")
	out := e.makeImplOutcome("run-r43", cand, m, newSpec, e.passingObs("pkg/TestH"))

	bStore, err := publish.NewBindingStore(filepath.Join(t.TempDir(), "b43.json"))
	if err != nil {
		t.Fatalf("NewBindingStore: %v", err)
	}
	bindKey := oath.ReceiptBindingKey{ProjectID: testProjectID, TargetRef: testTargetRef, BaseCommit: base, CandidateCommit: cand}

	// 1. Pending approval pauses with review_required and MUST NOT burn eligible binding.
	key := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-43"}
	pendRec := oath.AssignmentRecord{
		Key:              key,
		Scope:            "spec",
		Revision:         1,
		State:            oath.AssignmentPending,
		Actor:            "alice",
		ActorRole:        "maintainer",
		EventID:          "ev-43-pend",
		ParentSpecDigest: parentSpec,
		ProposalDigest:   newSpec,
		RecordedAt:       e.now,
	}
	if _, err := e.reviewStore.RecordEvent(pendRec); err != nil {
		t.Fatalf("record pending: %v", err)
	}
	inPend := e.baseGateInput(base, cand, newSpec, m, d, inv, out)
	inPend.ParentSpecDigest = parentSpec
	inPend.CandidateSpecDigest = newSpec
	inPend.AssignmentSnapshot = e.reviewStore.Snapshot("s-43-pend", []oath.AssignmentKey{key})
	resPend := e.evaluator.Evaluate(inPend)
	assertGateStatus(t, resPend, oath.StatusReviewRequired, oath.ReasonAssignmentPending)

	// Persist intermediate GateEvaluation; binding slot stays unoccupied.
	if err := bStore.RecordEvaluation(resPend.Evaluation); err != nil {
		t.Fatalf("RecordEvaluation: %v", err)
	}
	if _, bound := bStore.LookupBinding(bindKey); bound {
		t.Fatal("review_required must NOT consume write-once eligible binding")
	}

	// 2. Approval arrives -> resumes automatically on the SAME commit C and binds eligible.
	rev1 := oath.Counter(1)
	apprRec := oath.AssignmentRecord{
		Key:                 key,
		Scope:               "spec",
		Revision:            2,
		PredecessorRevision: &rev1,
		State:               oath.AssignmentApproved,
		Actor:               "alice",
		ActorRole:           "maintainer",
		EventID:             "ev-43-appr",
		ParentSpecDigest:    parentSpec,
		EffectiveSpecDigest: newSpec,
		AuthorizationProof:  "sshsig:alice-43",
		RecordedAt:          e.now.Add(time.Minute),
	}
	if _, err := e.reviewStore.RecordEvent(apprRec); err != nil {
		t.Fatalf("record approve: %v", err)
	}
	// Duplicate ack is idempotent (no second run/event).
	if _, err := e.reviewStore.RecordEvent(apprRec); err != nil {
		t.Fatalf("duplicate ack should be idempotent: %v", err)
	}

	inResume := e.baseGateInput(base, cand, newSpec, m, d, inv, out)
	inResume.ParentSpecDigest = parentSpec
	inResume.CandidateSpecDigest = newSpec
	inResume.AssignmentSnapshot = e.reviewStore.Snapshot("s-43-appr", []oath.AssignmentKey{key})
	resResume := e.evaluator.Evaluate(inResume)
	assertGateStatus(t, resResume, oath.StatusEligible, oath.ReasonOK)
	if _, created, err := bStore.BindEligible(bindKey, resResume.Receipt, sha256Hex([]byte("r43"))); err != nil || !created {
		t.Fatalf("BindEligible on resumed same commit C failed: created=%v err=%v", created, err)
	}
	// Prior intermediate history preserved alongside bound receipt.
	if len(bStore.EvaluationsFor(bindKey)) != 1 {
		t.Fatalf("expected intermediate review_required history preserved")
	}

	// 3. inconclusive MUST NOT auto-retry (Retryable == false).
	inInc := e.baseGateInput(base, cand, newSpec, m, d, inv, out)
	inInc.AssignmentSnapshot = oath.AssignmentSnapshot{SnapshotID: "lost", AuthoritativeLookup: false}
	resInc := e.evaluator.Evaluate(inInc)
	assertGateStatus(t, resInc, oath.StatusInconclusive, oath.ReasonAssignmentMissing)
	if resInc.Retryable {
		t.Fatal("inconclusive must NOT be marked auto-retryable")
	}

	RecordScenario(t, "R43", "review_required preserved binding slot, resumed on same C after approval, duplicate ack idempotent, inconclusive non-retryable")
}
