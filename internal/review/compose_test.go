package review

import (
	"crypto/ed25519"
	"slices"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func makeApprover(t *testing.T, principal, role string) (ed25519.PrivateKey, oath.SignerIdentity) {
	t.Helper()
	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	_, keyID, err := receipt.ParseOpenSSHPublicKey(pubLine)
	if err != nil {
		t.Fatalf("ParseOpenSSHPublicKey: %v", err)
	}
	return priv, oath.SignerIdentity{
		Principal:  principal,
		Role:       role,
		PublicKey:  pubLine,
		KeyID:      keyID,
		Namespaces: []string{oath.SSHSIGNamespaceApproval},
	}
}

func signAssignment(t *testing.T, rec *oath.AssignmentRecord, priv ed25519.PrivateKey) {
	t.Helper()
	msg, err := AssignmentApprovalPayload(*rec)
	if err != nil {
		t.Fatalf("AssignmentApprovalPayload: %v", err)
	}
	sig, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceApproval, msg)
	if err != nil {
		t.Fatalf("SignSSHSIG: %v", err)
	}
	rec.AuthorizationProof = string(sig)
}

func signCompositionRule(t *testing.T, parentSpec string, rule *CompositionRule, priv ed25519.PrivateKey, actor, role string) {
	t.Helper()
	rule.RuleActor = actor
	rule.RuleActorRole = role
	msg, err := CompositionRulePayload(parentSpec, *rule)
	if err != nil {
		t.Fatalf("CompositionRulePayload: %v", err)
	}
	sig, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceApproval, msg)
	if err != nil {
		t.Fatalf("SignSSHSIG rule: %v", err)
	}
	rule.RuleAuthorizationProof = string(sig)
}

func approvedAssignment(t *testing.T, priv ed25519.PrivateKey, changeID, scope, parentSpec, delta, effective string, exp *time.Time) oath.AssignmentRecord {
	t.Helper()
	rec := oath.AssignmentRecord{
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
		ExpiresAt:            exp,
	}
	signAssignment(t, &rec, priv)
	return rec
}

func TestComposeAssignmentsCoreRejectsMultiAssignment(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	priv, signer := makeApprover(t, "alice", "maintainer")
	a1 := approvedAssignment(t, priv, "pr-1", "spec/auth", "parent", "d1", "e1", &exp)
	a2 := approvedAssignment(t, priv, "pr-2", "spec/billing", "parent", "d2", "e2", &exp)

	snap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-1",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a1, a2},
	}
	res, err := ComposeAssignments(&oath.Policy{
		ProjectID:            "proj-oath",
		TargetRef:            "refs/heads/main",
		Mode:                 oath.ModeEnforced,
		RequirePersonalSig:   true,
		AllowMultiAssignment: false,
	}, snap, "parent", "cand", "", CompositionRule{AllowDisjointParallel: true, AllowedSigners: []oath.SignerIdentity{signer}}, now)
	if err != nil {
		t.Fatalf("ComposeAssignments: %v", err)
	}
	if res.Status != oath.StatusInconclusive || res.ReasonCode != oath.ReasonMultiAssignmentUnsupported {
		t.Fatalf("expected Core rejection multi_assignment_unsupported, got %+v", res)
	}
}

func TestComposeAssignmentsDisjointParallelAndOmissionExtraAndClash(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	priv, signer := makeApprover(t, "alice", "maintainer")
	pol := &oath.Policy{
		ProjectID:            "proj-oath",
		TargetRef:            "refs/heads/main",
		Mode:                 oath.ModeEnforced,
		RequirePersonalSig:   true,
		AllowMultiAssignment: true,
	}
	a1 := approvedAssignment(t, priv, "pr-1", "spec/auth", "parent", "d1", "e1", &exp)
	a2 := approvedAssignment(t, priv, "pr-2", "spec/billing", "parent", "d2", "e2", &exp)
	a3 := approvedAssignment(t, priv, "pr-3", "spec/extra", "parent", "d3", "e3", &exp)

	expectedCombined := ComputeDefaultCombinedSpecDigest("parent", []oath.AssignmentRecord{a1, a2})
	snap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-disjoint",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a2, a1}, // intentionally unsorted
	}
	rule := CompositionRule{
		AllowDisjointParallel: true,
		ExpectedAssignmentIDs: []string{"pr-1", "pr-2"},
		AllowedSigners:        []oath.SignerIdentity{signer},
	}

	// Valid disjoint parallel composition succeeds via ComposeAssignments AND Resolver.WithCompositionRule.
	res, err := NewResolver(nil).WithCompositionRule(rule).ResolveHandoff(pol, snap, "parent", expectedCombined, "", now)
	if err != nil {
		t.Fatalf("ResolveHandoff with rule: %v", err)
	}
	if res.Status != oath.StatusEligible || !res.SpecApproved || len(res.ApprovalRefs) != 2 {
		t.Fatalf("expected eligible disjoint composition, got %+v", res)
	}
	if !slices.Contains(res.ApprovalRefs, "assignment:github:pr-1:rev=1:event=ev-pr-1") ||
		!slices.Contains(res.ApprovalRefs, "assignment:github:pr-2:rev=1:event=ev-pr-2") {
		t.Fatalf("missing contributing approval refs: %v", res.ApprovalRefs)
	}

	// Missing AllowedSigners in ModeEnforced / RequirePersonalSig fails closed (P0-04).
	noSigners := rule
	noSigners.AllowedSigners = nil
	if r, _ := ComposeAssignments(pol, snap, "parent", expectedCombined, "", noSigners, now); r.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected missing AllowedSigners rejected, got %+v", r)
	}

	// Forged or whitespace AuthorizationProof rejected (P0-04).
	forged := a2
	forged.AuthorizationProof = "   "
	forgedSnap := snap
	forgedSnap.Assignments = []oath.AssignmentRecord{a1, forged}
	if r, _ := ComposeAssignments(pol, forgedSnap, "parent", expectedCombined, "", rule, now); r.Status == oath.StatusEligible {
		t.Fatalf("expected whitespace AuthorizationProof rejected, got %+v", r)
	}
	forged.AuthorizationProof = "ssh:fake-sig"
	forgedSnap.Assignments = []oath.AssignmentRecord{a1, forged}
	if r, _ := ComposeAssignments(pol, forgedSnap, "parent", expectedCombined, "", rule, now); r.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected forged AuthorizationProof rejected, got %+v", r)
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

	// Unexpected EXTRA contributing assignment rejected when ExpectedAssignmentIDs is set (P1-05).
	extraSnap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-extra",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a1, a2, a3},
	}
	res, err = ComposeAssignments(pol, extraSnap, "parent", expectedCombined, "", rule, now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonAuthoritativeConflict {
		t.Fatalf("expected extra unexpected assignment rejection, got %+v err=%v", res, err)
	}

	// Pending assignment on index 0 MUST NOT mask policy violation on index 1 (P1-05).
	pend := a1
	pend.State = oath.AssignmentPending
	badProj := a2
	badProj.Key.ProjectID = "evil-other-project"
	maskSnap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-mask",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{pend, badProj},
	}
	res, err = ComposeAssignments(pol, maskSnap, "parent", expectedCombined, "", rule, now)
	if err != nil || res.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected cross-project violation to take precedence over pending, got %+v err=%v", res, err)
	}

	// AuthorizedDisjointSpecDigest mismatch MUST be caught even when ComputeCombinedSpecDigest == nil (P0-04).
	badAuthDisjoint := rule
	badAuthDisjoint.AuthorizedDisjointSpecDigest = "forged-digest"
	badAuthDisjoint.ComputeCombinedSpecDigest = nil
	res, err = ComposeAssignments(pol, snap, "parent", "forged-digest", "", badAuthDisjoint, now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonSpecMismatch {
		t.Fatalf("expected recomputed disjoint spec mismatch even when ComputeCombinedSpecDigest is nil, got %+v err=%v", res, err)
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
	signAssignment(t, &a2Exp, priv)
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

func TestComposeAssignmentsScopeTraversalWildcardAndOverlappingProof(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	priv, signer := makeApprover(t, "alice", "maintainer")
	pol := &oath.Policy{
		ProjectID:            "proj-oath",
		TargetRef:            "refs/heads/main",
		Mode:                 oath.ModeEnforced,
		RequirePersonalSig:   true,
		AllowMultiAssignment: true,
	}

	// Traversal, wildcard, comma, and control-char scopes MUST fail closed (P0-04).
	for _, badScope := range []string{"spec/other/../core", "spec/*", "spec/a,b", "spec/a\x07b", "spec/./auth"} {
		a1 := approvedAssignment(t, priv, "pr-1", "spec/core", "parent", "d1", "e1", &exp)
		a2 := approvedAssignment(t, priv, "pr-2", badScope, "parent", "d2", "e2", &exp)
		snap := oath.AssignmentSnapshot{SnapshotID: "s", AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{a1, a2}}
		rule := CompositionRule{AllowDisjointParallel: true, AllowedSigners: []oath.SignerIdentity{signer}}
		res, _ := ComposeAssignments(pol, snap, "parent", "cand", "", rule, now)
		if res.Status != oath.StatusPolicyViolation {
			t.Fatalf("scope %q: expected policy_violation, got %+v", badScope, res)
		}
	}

	// Overlapping scopes (including Unicode NFC/NFD and case-fold collisions).
	a1 := approvedAssignment(t, priv, "pr-1", "spec/core", "parent", "d1", "e1", &exp)
	a2 := approvedAssignment(t, priv, "pr-2", "spec/core/rules", "parent", "d2", "e2", &exp)
	snap := oath.AssignmentSnapshot{
		SnapshotID:          "snap-overlap",
		AuthoritativeLookup: true,
		Assignments:         []oath.AssignmentRecord{a1, a2},
	}

	// Unresolved overlap without ordering + authorized combined digest MUST fail closed!
	res, err := ComposeAssignments(pol, snap, "parent", "cand", "", CompositionRule{AllowDisjointParallel: true, AllowedSigners: []oath.SignerIdentity{signer}}, now)
	if err != nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonMultiAssignmentUnsupported {
		t.Fatalf("expected unresolved overlap rejection, got %+v err=%v", res, err)
	}

	// Overlapping with nil ComputeCombinedSpecDigest and bogus AuthorizedCombinedSpecDigest MUST fail!
	bogusRule := CompositionRule{
		AllowDisjointParallel:        false,
		ExpectedAssignmentIDs:        []string{"pr-1", "pr-2"},
		OrderedChangeIDs:             []string{"pr-2", "pr-1"},
		AuthorizedCombinedSpecDigest: "bogus-combined-digest",
		AllowedSigners:               []oath.SignerIdentity{signer},
		ComputeCombinedSpecDigest:    nil,
	}
	signCompositionRule(t, "parent", &bogusRule, priv, "alice", "maintainer")
	res, err = ComposeAssignments(pol, snap, "parent", "bogus-combined-digest", "", bogusRule, now)
	if err != nil || res.Status != oath.StatusFailed || res.ReasonCode != oath.ReasonSpecMismatch {
		t.Fatalf("expected recomputed combined spec mismatch when ComputeCombinedSpecDigest==nil, got %+v err=%v", res, err)
	}

	// Overlapping with correct combined digest BUT missing RuleAuthorizationProof MUST fail!
	authorizedDigest := ComputeDefaultCombinedSpecDigest("parent", []oath.AssignmentRecord{a2, a1})
	unsignedRule := CompositionRule{
		AllowDisjointParallel:        false,
		ExpectedAssignmentIDs:        []string{"pr-1", "pr-2"},
		OrderedChangeIDs:             []string{"pr-2", "pr-1"},
		AuthorizedCombinedSpecDigest: authorizedDigest,
		AllowedSigners:               []oath.SignerIdentity{signer},
		ComputeCombinedSpecDigest:    ComputeDefaultCombinedSpecDigest,
	}
	res, err = ComposeAssignments(pol, snap, "parent", authorizedDigest, "", unsignedRule, now)
	if err != nil || res.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected unsigned overlapping composition rule to fail, got %+v err=%v", res, err)
	}

	// Explicit authorized ordering + combined delta digest + signed rule proof succeeds!
	signedRule := unsignedRule
	signCompositionRule(t, "parent", &signedRule, priv, "alice", "maintainer")
	res, err = ComposeAssignments(pol, snap, "parent", authorizedDigest, "", signedRule, now)
	if err != nil || res.Status != oath.StatusEligible || !res.SpecApproved {
		t.Fatalf("expected ordered overlapping composition to succeed, got %+v err=%v", res, err)
	}
}
