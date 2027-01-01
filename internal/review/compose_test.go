package review

import (
	"slices"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

func approvedAssignment(changeID, scope, parentSpec, delta, effective string, exp *time.Time) oath.AssignmentRecord {
	return oath.AssignmentRecord{
		Key:                  baseKey(changeID),
		Scope:                scope,
		Revision:             1,
		State:                oath.AssignmentApproved,
		Actor:                "alice",
		ActorRole:            "maintainer",
		EventID:              "ev-" + changeID,
		ParentSpecDigest:     parentSpec,
		ProposalDigest:       "prop-" + changeID,
		CanonicalDeltaDigest: delta,
		EffectiveSpecDigest:  effective,
		RenderedRevisionHash: "render-" + changeID,
		AuthorizationProof:   "ssh:sig-" + changeID,
		ExpiresAt:            exp,
	}
}

func TestComposeAssignmentsCoreRejectsMultiAssignment(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	a1 := approvedAssignment("pr-1", "spec/auth", "parent", "d1", "e1", &exp)
	a2 := approvedAssignment("pr-2", "spec/billing", "parent", "d2", "e2", &exp)

	snap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-1",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a1, a2},
	}
	res, err := ComposeAssignments(&oath.Policy{ProjectID: "proj-oath", TargetRef: "refs/heads/main", AllowMultiAssignment: false}, snap, "parent", "cand", "", CompositionRule{AllowDisjointParallel: true}, now)
	if err != nil {
		t.Fatalf("ComposeAssignments: %v", err)
	}
	if res.Status != oath.StatusInconclusive || res.ReasonCode != oath.ReasonMultiAssignmentUnsupported {
		t.Fatalf("expected Core rejection multi_assignment_unsupported, got %+v", res)
	}
}

func TestComposeAssignmentsDisjointParallelAndOmissionAndClash(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	pol := &oath.Policy{ProjectID: "proj-oath", TargetRef: "refs/heads/main", AllowMultiAssignment: true}
	a1 := approvedAssignment("pr-1", "spec/auth", "parent", "d1", "e1", &exp)
	a2 := approvedAssignment("pr-2", "spec/billing", "parent", "d2", "e2", &exp)

	expectedCombined := ComputeDefaultCombinedSpecDigest("parent", []oath.AssignmentRecord{a1, a2})
	snap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-disjoint",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a2, a1}, // intentionally unsorted
	}
	rule := CompositionRule{
		AllowDisjointParallel: true,
		ExpectedAssignmentIDs: []string{"pr-1", "pr-2"},
	}

	// Valid disjoint parallel composition succeeds.
	res, err := ComposeAssignments(pol, snap, "parent", expectedCombined, "", rule, now)
	if err != nil {
		t.Fatalf("ComposeAssignments disjoint: %v", err)
	}
	if res.Status != oath.StatusEligible || !res.SpecApproved || len(res.ApprovalRefs) != 2 {
		t.Fatalf("expected eligible disjoint composition, got %+v", res)
	}
	if !slices.Contains(res.ApprovalRefs, "assignment:github:pr-1:rev=1:event=ev-pr-1") ||
		!slices.Contains(res.ApprovalRefs, "assignment:github:pr-2:rev=1:event=ev-pr-2") {
		t.Fatalf("missing contributing approval refs: %v", res.ApprovalRefs)
	}

	// Dropped contributing assignment rejected (omission detection even when len == 1!).
	omittedSnap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-omitted",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a1},
	}
	res, err = ComposeAssignments(pol, omittedSnap, "parent", expectedCombined, "", rule, now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonAssignmentMissing {
		t.Fatalf("expected omitted assignment rejection, got %+v err=%v", res, err)
	}

	// Tracked vs detached candidate conflict rejected.
	res, err = ComposeAssignments(pol, snap, "parent", expectedCombined, "detached-conflict", rule, now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonSpecTrackedDetachedClash {
		t.Fatalf("expected tracked/detached conflict, got %+v err=%v", res, err)
	}

	// One expired contributing assignment rejects entire composition.
	past := now.Add(-time.Minute)
	a2Exp := a2
	a2Exp.ExpiresAt = &past
	expSnap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-exp",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a1, a2Exp},
	}
	res, err = ComposeAssignments(pol, expSnap, "parent", expectedCombined, "", rule, now)
	if err != nil || res.Status != oath.StatusFailed || res.ReasonCode != oath.ReasonWaiverExpired {
		t.Fatalf("expected expired contributor failure, got %+v err=%v", res, err)
	}

	// Wrong candidate spec digest rejected.
	res, err = ComposeAssignments(pol, snap, "parent", "wrong-cand-spec", "", rule, now)
	if err != nil || res.Status != oath.StatusFailed || res.ReasonCode != oath.ReasonSpecMismatch {
		t.Fatalf("expected spec mismatch failure, got %+v err=%v", res, err)
	}
}

func TestComposeAssignmentsOverlappingRequiresAuthorizedOrderingAndCombinedDigest(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	pol := &oath.Policy{ProjectID: "proj-oath", TargetRef: "refs/heads/main", AllowMultiAssignment: true}
	a1 := approvedAssignment("pr-1", "spec/core", "parent", "d1", "e1", &exp)
	a2 := approvedAssignment("pr-2", "spec/core/rules", "parent", "d2", "e2", &exp) // overlaps spec/core!

	snap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-overlap",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a1, a2},
	}

	// Unresolved overlap without ordering + authorized combined digest MUST fail closed!
	res, err := ComposeAssignments(pol, snap, "parent", "cand", "", CompositionRule{AllowDisjointParallel: true}, now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonMultiAssignmentUnsupported {
		t.Fatalf("expected unresolved overlap rejection, got %+v err=%v", res, err)
	}

	// Explicit authorized ordering + combined delta digest succeeds when candidate matches!
	authorizedDigest := ComputeDefaultCombinedSpecDigest("parent", []oath.AssignmentRecord{a2, a1})
	rule := CompositionRule{
		AllowDisjointParallel:        false,
		ExpectedAssignmentIDs:        []string{"pr-1", "pr-2"},
		OrderedChangeIDs:             []string{"pr-2", "pr-1"},
		AuthorizedCombinedSpecDigest: authorizedDigest,
		ComputeCombinedSpecDigest:    ComputeDefaultCombinedSpecDigest,
	}
	res, err = ComposeAssignments(pol, snap, "parent", authorizedDigest, "", rule, now)
	if err != nil || res.Status != oath.StatusEligible || !res.SpecApproved {
		t.Fatalf("expected ordered overlapping composition to succeed, got %+v err=%v", res, err)
	}
}
