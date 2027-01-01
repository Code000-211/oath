package review

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

func u64ptr(v oath.Counter) *oath.Counter { return &v }

func baseKey(changeID string) oath.AssignmentKey {
	return oath.AssignmentKey{
		Provider:  "github",
		ProjectID: "proj-oath",
		TargetRef: "refs/heads/main",
		ChangeID:  changeID,
	}
}

func TestStoreTwoStepAndAtomicFlows(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "review_store.json")
	s, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// R39 two-step flow: pending durably persisted first, then approved referencing predecessor.
	k1 := baseKey("pr-101")
	pending := oath.AssignmentRecord{
		Key:              k1,
		Scope:            "spec",
		Revision:         1,
		State:            oath.AssignmentPending,
		Actor:            "alice",
		ActorRole:        "contributor",
		EventID:          "ev-101-1",
		ParentSpecDigest: "sha256:parent1",
		ProposalDigest:   "sha256:prop1",
		RecordedAt:       now,
	}
	got, err := s.RecordEvent(pending)
	if err != nil {
		t.Fatalf("RecordEvent pending: %v", err)
	}
	if got.State != oath.AssignmentPending || got.Revision != 1 {
		t.Fatalf("unexpected pending record: %+v", got)
	}

	// Idempotent replay of exact same event_id returns recorded outcome without error.
	replayed, err := s.RecordEvent(pending)
	if err != nil {
		t.Fatalf("idempotent replay failed: %v", err)
	}
	if replayed.EventID != pending.EventID || replayed.Revision != 1 {
		t.Fatalf("unexpected replay: %+v", replayed)
	}

	// Conflicting reuse of same event_id must be rejected.
	conflict := pending
	conflict.ProposalDigest = "sha256:prop-tampered"
	if _, err := s.RecordEvent(conflict); err == nil {
		t.Fatal("expected conflicting event_id reuse to fail")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
			t.Fatalf("unexpected conflict error: %v", err)
		}
	}

	// Approved without predecessor revision must be rejected.
	badPred := oath.AssignmentRecord{
		Key:                  k1,
		Scope:                "spec",
		Revision:             2,
		State:                oath.AssignmentApproved,
		Actor:                "bob",
		ActorRole:            "maintainer",
		EventID:              "ev-101-2-bad",
		ParentSpecDigest:     "sha256:parent1",
		ProposalDigest:       "sha256:prop1",
		CanonicalDeltaDigest: "sha256:delta1",
		RenderedRevisionHash: "sha256:render1",
		EffectiveSpecDigest:  "sha256:spec2",
		AuthorizationProof:   "ssh:sig-bob",
		RecordedAt:           now.Add(time.Minute),
	}
	if _, err := s.RecordEvent(badPred); err == nil {
		t.Fatal("expected approved without predecessor revision to fail")
	}

	// Idempotent replay with updated RecordedAt timestamp succeeds (P1-15).
	replayedNewTS := pending
	replayedNewTS.RecordedAt = now.Add(5 * time.Minute)
	if _, err := s.RecordEvent(replayedNewTS); err != nil {
		t.Fatalf("idempotent replay with updated RecordedAt failed: %v", err)
	}

	// Approved referencing predecessor revision 1 succeeds.
	approved := badPred
	approved.EventID = "ev-101-2"
	approved.PredecessorRevision = u64ptr(1)
	if _, err := s.RecordEvent(approved); err != nil {
		t.Fatalf("RecordEvent approved: %v", err)
	}

	// Delayed older event cannot overwrite revision 2.
	delayed := oath.AssignmentRecord{
		Key:                 k1,
		Scope:               "spec",
		Revision:            1,
		State:               oath.AssignmentWithdrawn,
		Actor:               "bob",
		ActorRole:           "maintainer",
		EventID:             "ev-101-delayed",
		ParentSpecDigest:    "sha256:parent1",
		AuthorizationProof:  "ssh:sig-bob",
		RecordedAt:          now.Add(2 * time.Minute),
	}
	if _, err := s.RecordEvent(delayed); err == nil {
		t.Fatal("expected delayed older event to be rejected")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusStale {
			t.Fatalf("expected stale error for delayed event, got %v", err)
		}
	}

	// R39 atomic flow: approved directly as initial revision.
	k2 := baseKey("pr-102")
	atomicApproved := oath.AssignmentRecord{
		Key:                  k2,
		Scope:                "spec",
		Revision:             1,
		State:                oath.AssignmentApproved,
		Actor:                "carol",
		ActorRole:            "maintainer",
		EventID:              "ev-102-1",
		ParentSpecDigest:     "sha256:parent1",
		ProposalDigest:       "sha256:prop2",
		CanonicalDeltaDigest: "sha256:delta2",
		RenderedRevisionHash: "sha256:render2",
		EffectiveSpecDigest:  "sha256:spec2b",
		AuthorizationProof:   "ssh:sig-carol",
		RecordedAt:           now,
	}
	if _, err := s.RecordEvent(atomicApproved); err != nil {
		t.Fatalf("atomic approved failed: %v", err)
	}

	// Persistence reload check.
	reloaded, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	gotK1, ok := reloaded.Latest(k1)
	if !ok || gotK1.Revision != 2 || gotK1.State != oath.AssignmentApproved {
		t.Fatalf("reloaded k1 mismatch: ok=%v rec=%+v", ok, gotK1)
	}
	if h := reloaded.History(k1); len(h) != 2 {
		t.Fatalf("expected history len 2 for k1, got %d", len(h))
	}
	gotK2, ok := reloaded.Latest(k2)
	if !ok || gotK2.Revision != 1 || gotK2.State != oath.AssignmentApproved {
		t.Fatalf("reloaded k2 mismatch: ok=%v rec=%+v", ok, gotK2)
	}
	// Idempotent replay survives restart!
	if _, err := reloaded.RecordEvent(pending); err != nil {
		t.Fatalf("replay after restart failed: %v", err)
	}
}

func TestStoreLifecycleTransitionsAndAuthorization(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	k := baseKey("pr-200")
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)

	// Non-allowlisted roles cannot approve (P0-13).
	for _, badRole := range []string{"", "agent", "Agent", "bot", "service", "workload", "contributor"} {
		badApprove := oath.AssignmentRecord{
			Key:                  k,
			Scope:                "spec",
			Revision:             1,
			State:                oath.AssignmentApproved,
			Actor:                "agent-bot",
			ActorRole:            badRole,
			EventID:              "ev-bad-" + badRole,
			ParentSpecDigest:     "sha256:p",
			ProposalDigest:       "sha256:prop",
			CanonicalDeltaDigest: "sha256:delta",
			RenderedRevisionHash: "sha256:render",
			EffectiveSpecDigest:  "sha256:s",
			AuthorizationProof:   "fake",
			RecordedAt:           now,
		}
		if _, err := s.RecordEvent(badApprove); err == nil {
			t.Fatalf("expected actor_role %q approval to be rejected", badRole)
		}
	}

	// Missing mandatory approval digests rejected (P1-23).
	missingDigest := oath.AssignmentRecord{
		Key:                  k,
		Scope:                "spec",
		Revision:             1,
		State:                oath.AssignmentApproved,
		Actor:                "maintainer",
		ActorRole:            "maintainer",
		EventID:              "ev-missing-digest",
		ParentSpecDigest:     "sha256:p",
		ProposalDigest:       "sha256:prop",
		CanonicalDeltaDigest: "",
		RenderedRevisionHash: "sha256:render",
		EffectiveSpecDigest:  "sha256:s",
		AuthorizationProof:   "ssh:sig-m",
		RecordedAt:           now,
	}
	if _, err := s.RecordEvent(missingDigest); err == nil {
		t.Fatal("expected approved assignment without canonical_delta_digest to fail")
	}

	// Valid atomic approval.
	approved := missingDigest
	approved.CanonicalDeltaDigest = "sha256:delta"
	approved.EventID = "ev-200-1"
	approved.AuthorizationProof = "ssh:sig-m"
	if _, err := s.RecordEvent(approved); err != nil {
		t.Fatalf("approve: %v", err)
	}

	// Lifecycle transition without authorization proof must fail.
	noProof := oath.AssignmentRecord{
		Key:                 k,
		Scope:               "spec",
		Revision:            2,
		PredecessorRevision: u64ptr(1),
		State:               oath.AssignmentReturnedToParent,
		Actor:               "maintainer",
		ActorRole:           "maintainer",
		EventID:             "ev-200-2-noproof",
		ParentSpecDigest:    "sha256:p",
		RecordedAt:          now.Add(time.Minute),
	}
	if _, err := s.RecordEvent(noProof); err == nil {
		t.Fatal("expected returned_to_parent without proof to fail")
	}

	// Authorized return to parent succeeds and never resurrects earlier approval (R41).
	returned := noProof
	returned.EventID = "ev-200-2"
	returned.AuthorizationProof = "ssh:sig-m-return"
	if _, err := s.RecordEvent(returned); err != nil {
		t.Fatalf("returned_to_parent: %v", err)
	}

	resolver := NewResolver(s)
	snap := s.Snapshot("snap-1", []oath.AssignmentKey{k})

	// Presenting the old approved spec after return_to_parent must block with ReasonSpecUnapprovedEdit!
	res, err := resolver.ResolveHandoff(&oath.Policy{}, snap, "sha256:p", "sha256:s", "", now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("ResolveHandoff: %v", err)
	}
	if res.Status != oath.StatusReviewRequired || res.ReasonCode != oath.ReasonSpecUnapprovedEdit || res.SpecApproved {
		t.Fatalf("expected unapproved edit block after returned_to_parent, got %+v", res)
	}

	// Presenting parent spec after return_to_parent follows ordinary fix path.
	res, err = resolver.ResolveHandoff(&oath.Policy{}, snap, "sha256:p", "sha256:p", "", now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("ResolveHandoff: %v", err)
	}
	if res.Status != oath.StatusEligible || res.ReasonCode != oath.ReasonOK || res.SpecApproved {
		t.Fatalf("expected ordinary fix path on parent spec after returned_to_parent, got %+v", res)
	}
}

func TestResolveHandoffScenarios(t *testing.T) {
	resolver := NewResolver(nil)
	pol := &oath.Policy{AllowMultiAssignment: false}
	now := time.Date(2027, 1, 3, 10, 0, 0, 0, time.UTC)
	expPast := now.Add(-time.Minute)
	expFuture := now.Add(time.Hour)

	approvedRec := oath.AssignmentRecord{
		Key:                  baseKey("pr-1"),
		Scope:                "spec",
		Revision:             2,
		PredecessorRevision:  u64ptr(1),
		State:                oath.AssignmentApproved,
		Actor:                "maintainer",
		ActorRole:            "maintainer",
		EventID:              "ev-approve",
		ParentSpecDigest:     "sha256:parent",
		ProposalDigest:       "sha256:prop",
		CanonicalDeltaDigest: "sha256:delta",
		RenderedRevisionHash: "sha256:render",
		EffectiveSpecDigest:  "sha256:new",
		AuthorizationProof:   "ssh:sig",
		ExpiresAt:            &expFuture,
	}

	// 1. Tracked vs detached conflict (R40).
	res, err := resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, AuthoritativeAbsent: true}, "sha256:parent", "sha256:a", "sha256:b", now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonSpecTrackedDetachedClash {
		t.Fatalf("tracked/detached clash mismatch: res=%+v err=%v", res, err)
	}

	// 2. Non-authoritative lookup MUST NOT infer ordinary fix (R38).
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: false}, "sha256:parent", "sha256:parent", "", now)
	if err != nil || res.Status != oath.StatusInconclusive || res.ReasonCode != oath.ReasonAssignmentMissing {
		t.Fatalf("non-authoritative lookup mismatch: res=%+v err=%v", res, err)
	}

	// 3. Multi-assignment rejected in Core (R40).
	rec2 := approvedRec
	rec2.Key = baseKey("pr-2")
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec, rec2}}, "sha256:parent", "sha256:new", "", now)
	if err != nil || res.Status != oath.StatusInconclusive || res.ReasonCode != oath.ReasonMultiAssignmentUnsupported {
		t.Fatalf("multi-assignment mismatch: res=%+v err=%v", res, err)
	}

	// 4. Authoritative absence + unchanged parent -> ordinary fix path (R38).
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, AuthoritativeAbsent: true}, "sha256:parent", "sha256:parent", "", now)
	if err != nil || res.Status != oath.StatusEligible || res.ReasonCode != oath.ReasonOK || res.NeedsSpecChange {
		t.Fatalf("ordinary fix mismatch: res=%+v err=%v", res, err)
	}

	// 5. Authoritative absence + unapproved edit -> blocked (R38).
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, AuthoritativeAbsent: true}, "sha256:parent", "sha256:edited", "", now)
	if err != nil || res.Status != oath.StatusReviewRequired || res.ReasonCode != oath.ReasonSpecUnapprovedEdit {
		t.Fatalf("unapproved edit mismatch: res=%+v err=%v", res, err)
	}

	// 6. Pending -> StatusReviewRequired (R39).
	pendingRec := approvedRec
	pendingRec.State = oath.AssignmentPending
	pendingRec.ProposalDigest = "sha256:new"
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{pendingRec}}, "sha256:parent", "sha256:new", "", now)
	if err != nil || res.Status != oath.StatusReviewRequired || res.ReasonCode != oath.ReasonAssignmentPending {
		t.Fatalf("pending mismatch: res=%+v err=%v", res, err)
	}

	// 7. Withdrawn / superseded / revoked -> ReasonAssignmentInvalid (R41).
	for _, tc := range []struct {
		name string
		mod  func(*oath.AssignmentRecord)
	}{
		{"withdrawn", func(r *oath.AssignmentRecord) { r.State = oath.AssignmentWithdrawn }},
		{"superseded", func(r *oath.AssignmentRecord) { r.State = oath.AssignmentSuperseded }},
		{"revoked", func(r *oath.AssignmentRecord) { r.Revoked = true }},
	} {
		r := approvedRec
		tc.mod(&r)
		res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{r}}, "sha256:parent", "sha256:new", "", now)
		if err != nil || res.Status == oath.StatusEligible || res.ReasonCode != oath.ReasonAssignmentInvalid {
			t.Fatalf("%s mismatch: res=%+v err=%v", tc.name, res, err)
		}
	}

	// 8. Expired -> ReasonWaiverExpired.
	expRec := approvedRec
	expRec.ExpiresAt = &expPast
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{expRec}}, "sha256:parent", "sha256:new", "", now)
	if err != nil || res.Status == oath.StatusEligible || res.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("expired mismatch: res=%+v err=%v", res, err)
	}

	// 9. Parent spec changed -> StatusStale / ReasonSpecAdvanced (R42).
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec}}, "sha256:parent-v2", "sha256:new", "", now)
	if err != nil || res.Status != oath.StatusStale || res.ReasonCode != oath.ReasonSpecAdvanced {
		t.Fatalf("parent advanced mismatch: res=%+v err=%v", res, err)
	}

	// 10. Candidate still presents parent when new spec expected -> block (R37).
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec}}, "sha256:parent", "sha256:parent", "", now)
	if err != nil || res.Status != oath.StatusFailed || res.ReasonCode != oath.ReasonSpecMismatch {
		t.Fatalf("R37 candidate mismatch: res=%+v err=%v", res, err)
	}

	// 11. Approved exact match -> eligible with SpecApproved and ApprovalRefs (R04, R37).
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec}}, "sha256:parent", "sha256:new", "", now)
	if err != nil || res.Status != oath.StatusEligible || !res.SpecApproved || len(res.ApprovalRefs) == 0 {
		t.Fatalf("approved match failed: res=%+v err=%v", res, err)
	}
	// Code-only fix preserving same spec keeps valid semantic approval (R04).
	res2, err := resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec}}, "sha256:parent", "sha256:new", "sha256:new", now.Add(time.Minute))
	if err != nil || res2.Status != oath.StatusEligible || !res2.SpecApproved {
		t.Fatalf("R04 code-only fix preservation failed: res=%+v err=%v", res2, err)
	}

	// 12. P0-13: Cross-project and cross-branch replay blocked.
	otherPol := &oath.Policy{ProjectID: "other-proj", TargetRef: "refs/heads/main"}
	res, err = resolver.ResolveHandoff(otherPol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec}}, "sha256:parent", "sha256:new", "", now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonAssignmentInvalid {
		t.Fatalf("cross-project replay should fail, got %+v err=%v", res, err)
	}
	otherBranch := &oath.Policy{ProjectID: "proj-oath", TargetRef: "refs/heads/release"}
	res, err = resolver.ResolveHandoff(otherBranch, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec}}, "sha256:parent", "sha256:new", "", now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonAssignmentInvalid {
		t.Fatalf("cross-branch replay should fail, got %+v err=%v", res, err)
	}

	// 13. P1-23: Pending assignment with parent spec drift returns stale/spec_advanced.
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{pendingRec}}, "sha256:parent-advanced", "sha256:new", "", now)
	if err != nil || res.Status != oath.StatusStale || res.ReasonCode != oath.ReasonSpecAdvanced {
		t.Fatalf("pending parent drift expected stale/spec_advanced, got %+v err=%v", res, err)
	}

	// 14. P1-23: Unauthenticated detached candidate spec rejected when candidateSpecDigest == "".
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, AuthoritativeAbsent: true}, "sha256:parent", "", "sha256:detached-unauth", now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonSpecUnapprovedEdit {
		t.Fatalf("unauthenticated detached spec should be rejected, got %+v err=%v", res, err)
	}
	// Detached spec backed by authorized approved assignment referencing it succeeds.
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{approvedRec}}, "sha256:parent", "", "sha256:new", now)
	if err != nil || res.Status != oath.StatusEligible || !res.SpecApproved {
		t.Fatalf("authorized detached spec should succeed, got %+v err=%v", res, err)
	}

	// 15. P1-12: zero time.Time does NOT skip expiry checks.
	zeroPast := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	expZeroRec := approvedRec
	expZeroRec.ExpiresAt = &zeroPast
	res, err = resolver.ResolveHandoff(pol, oath.AssignmentSnapshot{AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{expZeroRec}}, "sha256:parent", "sha256:new", "", time.Time{})
	if err != nil || res.Status == oath.StatusEligible || res.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("zero now must still enforce expiry, got %+v err=%v", res, err)
	}
}

func TestStoreCrossProcessReloadMerge(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "shared.json")
	s1, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore s1: %v", err)
	}
	s2, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore s2: %v", err)
	}
	now := time.Now().UTC()
	if _, err := s1.RecordEvent(oath.AssignmentRecord{
		Key:              baseKey("pr-a"),
		Scope:            "spec",
		Revision:         1,
		State:            oath.AssignmentPending,
		Actor:            "alice",
		ActorRole:        "contributor",
		EventID:          "ev-a",
		ParentSpecDigest: "sha256:p",
		ProposalDigest:   "sha256:pa",
		RecordedAt:       now,
	}); err != nil {
		t.Fatalf("s1 RecordEvent: %v", err)
	}
	if _, err := s2.RecordEvent(oath.AssignmentRecord{
		Key:              baseKey("pr-b"),
		Scope:            "spec",
		Revision:         1,
		State:            oath.AssignmentPending,
		Actor:            "bob",
		ActorRole:        "contributor",
		EventID:          "ev-b",
		ParentSpecDigest: "sha256:p",
		ProposalDigest:   "sha256:pb",
		RecordedAt:       now,
	}); err != nil {
		t.Fatalf("s2 RecordEvent: %v", err)
	}
	reloaded, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	snap := reloaded.Snapshot("final", nil)
	if len(snap.Assignments) != 2 {
		t.Fatalf("expected both records preserved via flock reload-merge-persist, got %d", len(snap.Assignments))
	}
}

func TestStoreConcurrentReadsAndWrites(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "concurrent.json")
	s, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		idx := i
		k := baseKey("pr-" + string(rune('a'+idx)))
		go func() {
			defer wg.Done()
			_, _ = s.RecordEvent(oath.AssignmentRecord{
				Key:              k,
				Scope:            "spec",
				Revision:         1,
				State:            oath.AssignmentPending,
				Actor:            "alice",
				ActorRole:        "contributor",
				EventID:          "ev-" + k.ChangeID,
				ParentSpecDigest: "sha256:p",
				ProposalDigest:   "sha256:prop",
				RecordedAt:       time.Now().UTC(),
			})
		}()
		go func() {
			defer wg.Done()
			_ = s.Snapshot("snap", nil)
			_, _ = s.Latest(k)
		}()
	}
	wg.Wait()
	snap := s.Snapshot("final", nil)
	if len(snap.Assignments) != 8 {
		t.Fatalf("expected 8 assignments after concurrent writes, got %d", len(snap.Assignments))
	}
}
