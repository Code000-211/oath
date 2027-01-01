package review

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// Resolver evaluates protected assignment snapshots against candidate specs
// following R37, R38, R40, R41, and R42.
type Resolver struct {
	store           *Store
	compositionRule *CompositionRule
}

// NewResolver constructs a Resolver optionally backed by a Store.
func NewResolver(store *Store) *Resolver {
	return &Resolver{store: store}
}

// WithCompositionRule attaches a CompositionRule used when pol.AllowMultiAssignment
// is true and multiple contributing assignments are present (R40).
func (r *Resolver) WithCompositionRule(rule CompositionRule) *Resolver {
	cp := rule
	r.compositionRule = &cp
	return r
}

// Store returns the backing Store, or nil if stateless.
func (r *Resolver) Store() *Store {
	if r == nil {
		return nil
	}
	return r.store
}

// ResolveHandoff resolves the authoritative assignment snapshot against the
// parent spec and candidate (tracked and/or detached) spec representations.
func (r *Resolver) ResolveHandoff(
	pol *oath.Policy,
	snap oath.AssignmentSnapshot,
	parentSpecDigest string,
	candidateSpecDigest string,
	detachedSpecDigest string,
	now time.Time,
) (*oath.HandoffResolution, error) {
	res := &oath.HandoffResolution{
		Snapshot: snap,
	}

	// Never skip expiry checks when now is zero (P1-12).
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Tracked vs detached candidate conflict halts admission immediately (R40, §2.4).
	if candidateSpecDigest != "" && detachedSpecDigest != "" && candidateSpecDigest != detachedSpecDigest {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonSpecTrackedDetachedClash
		res.ExpectedSpecDigest = parentSpecDigest
		res.ActualSpecDigest = candidateSpecDigest
		return res, nil
	}

	// Do NOT silently adopt an unauthenticated detached candidate spec when tracked
	// candidateSpecDigest is empty; it is permitted only if backed by an authorized
	// AssignmentApproved record referencing it (P1-23).
	detachedOnly := candidateSpecDigest == "" && detachedSpecDigest != ""
	actualSpec := candidateSpecDigest
	if actualSpec == "" {
		actualSpec = detachedSpecDigest
	}
	res.ActualSpecDigest = actualSpec

	// Non-authoritative lookup NEVER infers an ordinary fix (R38).
	if !snap.AuthoritativeLookup {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonAssignmentMissing
		res.ExpectedSpecDigest = parentSpecDigest
		return res, nil
	}

	// Contradictory snapshot flags fail closed.
	if snap.AuthoritativeAbsent && len(snap.Assignments) > 0 {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonAuthoritativeConflict
		res.ExpectedSpecDigest = parentSpecDigest
		return res, nil
	}

	// Multi-assignment rejection in Core (R40), or delegate to ComposeAssignments
	// when opted in via pol.AllowMultiAssignment and a CompositionRule is supplied.
	if len(snap.Assignments) > 1 {
		if pol != nil && pol.AllowMultiAssignment && r != nil && r.compositionRule != nil {
			return ComposeAssignments(pol, snap, parentSpecDigest, candidateSpecDigest, detachedSpecDigest, *r.compositionRule, now)
		}
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonMultiAssignmentUnsupported
		res.ExpectedSpecDigest = parentSpecDigest
		return res, nil
	}

	// Confirmed authoritative absence (R38).
	if len(snap.Assignments) == 0 {
		if !snap.AuthoritativeAbsent {
			res.Status = oath.StatusInconclusive
			res.ReasonCode = oath.ReasonAssignmentMissing
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		if detachedOnly {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonSpecUnapprovedEdit
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		return resolveNoDelta(res, parentSpecDigest, actualSpec), nil
	}

	rec := snap.Assignments[0]

	// Block cross-project / cross-branch assignment replay (P0-13).
	if pol != nil {
		if pol.ProjectID != "" && rec.Key.ProjectID != pol.ProjectID {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonAssignmentInvalid
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		if pol.TargetRef != "" && rec.Key.TargetRef != pol.TargetRef {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonAssignmentInvalid
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
	}

	switch rec.State {
	case oath.AssignmentNone:
		if detachedOnly {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonSpecUnapprovedEdit
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		return resolveNoDelta(res, parentSpecDigest, actualSpec), nil

	case oath.AssignmentReturnedToParent:
		if rec.AuthorizationProof == "" || !isAllowedHumanRole(rec.ActorRole) {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonAssignmentInvalid
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		if detachedOnly {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonSpecUnapprovedEdit
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		// Returned to parent contributes no spec delta and NEVER resurrects an earlier approval (R41).
		return resolveNoDelta(res, parentSpecDigest, actualSpec), nil

	case oath.AssignmentPending:
		// Parent spec drift on pending assignment surfaces stale (P1-23).
		if rec.ParentSpecDigest != parentSpecDigest {
			res.Status = oath.StatusStale
			res.ReasonCode = oath.ReasonSpecAdvanced
			res.ExpectedSpecDigest = rec.EffectiveSpecDigest
			if res.ExpectedSpecDigest == "" {
				res.ExpectedSpecDigest = rec.ProposalDigest
			}
			res.NeedsSpecChange = true
			return res, nil
		}
		if detachedOnly {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonSpecUnapprovedEdit
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		expected := rec.EffectiveSpecDigest
		if expected == "" {
			expected = rec.ProposalDigest
		}
		res.Status = oath.StatusReviewRequired
		res.ReasonCode = oath.ReasonAssignmentPending
		res.ExpectedSpecDigest = expected
		res.NeedsSpecChange = true
		res.OpenDecisions = []oath.OpenDecision{
			{
				ID:         fmt.Sprintf("assignment-pending:%s", rec.Key.ChangeID),
				Kind:       "meaning",
				Summary:    fmt.Sprintf("protected assignment %s (rev %d) is pending approval", rec.Key.ChangeID, rec.Revision),
				Scope:      rec.Scope,
				ReasonCode: oath.ReasonAssignmentPending,
			},
		}
		return res, nil

	case oath.AssignmentWithdrawn, oath.AssignmentSuperseded:
		res.Status = oath.StatusFailed
		res.ReasonCode = oath.ReasonAssignmentInvalid
		res.ExpectedSpecDigest = parentSpecDigest
		return res, nil

	case oath.AssignmentApproved:
		if rec.Revoked {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonAssignmentInvalid
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonWaiverExpired
			res.ExpectedSpecDigest = rec.EffectiveSpecDigest
			return res, nil
		}
		if !isAllowedHumanRole(rec.ActorRole) || rec.AuthorizationProof == "" {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonAssignmentInvalid
			res.ExpectedSpecDigest = rec.EffectiveSpecDigest
			return res, nil
		}
		if rec.EffectiveSpecDigest == "" || rec.ProposalDigest == "" || rec.CanonicalDeltaDigest == "" || rec.RenderedRevisionHash == "" {
			res.Status = oath.StatusInconclusive
			res.ReasonCode = oath.ReasonAssignmentInvalid
			res.ExpectedSpecDigest = parentSpecDigest
			return res, nil
		}
		// Parent spec drift invalidates prior approval binding (R37, R42).
		if rec.ParentSpecDigest != parentSpecDigest {
			res.Status = oath.StatusStale
			res.ReasonCode = oath.ReasonSpecAdvanced
			res.ExpectedSpecDigest = rec.EffectiveSpecDigest
			res.NeedsSpecChange = true
			return res, nil
		}
		// Candidate (or authorized detached candidate) must match the exact approved effective spec (R37).
		if actualSpec != rec.EffectiveSpecDigest {
			if detachedOnly {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonSpecUnapprovedEdit
				res.ExpectedSpecDigest = rec.EffectiveSpecDigest
				res.NeedsSpecChange = true
				return res, nil
			}
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonSpecMismatch
			res.ExpectedSpecDigest = rec.EffectiveSpecDigest
			res.NeedsSpecChange = true
			return res, nil
		}
		res.Status = oath.StatusEligible
		res.ReasonCode = oath.ReasonOK
		res.ExpectedSpecDigest = rec.EffectiveSpecDigest
		res.NeedsSpecChange = rec.EffectiveSpecDigest != parentSpecDigest
		res.SpecApproved = true
		res.ApprovalRefs = []string{
			fmt.Sprintf("assignment:%s:%s:rev=%d:event=%s", rec.Key.Provider, rec.Key.ChangeID, rec.Revision, rec.EventID),
		}
		return res, nil

	default:
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonAssignmentInvalid
		res.ExpectedSpecDigest = parentSpecDigest
		return res, nil
	}
}

func resolveNoDelta(res *oath.HandoffResolution, parentSpecDigest, actualSpec string) *oath.HandoffResolution {
	res.ExpectedSpecDigest = parentSpecDigest
	res.SpecApproved = false
	if actualSpec != parentSpecDigest {
		res.Status = oath.StatusReviewRequired
		res.ReasonCode = oath.ReasonSpecUnapprovedEdit
		res.NeedsSpecChange = true
		res.OpenDecisions = []oath.OpenDecision{
			{
				ID:         "spec-unapproved-edit",
				Kind:       "meaning",
				Summary:    "candidate spec differs from protected parent without an approved assignment",
				ReasonCode: oath.ReasonSpecUnapprovedEdit,
			},
		}
		return res
	}
	res.Status = oath.StatusEligible
	res.ReasonCode = oath.ReasonOK
	res.NeedsSpecChange = false
	return res
}

// AssignmentApprovalPayload produces the canonical RFC 8785 JSON payload signed
// by a human approver's SSHSIG AuthorizationProof (P1-R3).
func AssignmentApprovalPayload(rec oath.AssignmentRecord) ([]byte, error) {
	payload := struct {
		Key                  oath.AssignmentKey   `json:"key"`
		Scope                string               `json:"scope"`
		Revision             oath.Counter         `json:"revision"`
		State                oath.AssignmentState `json:"state"`
		Actor                string               `json:"actor"`
		ActorRole            string               `json:"actor_role"`
		EventID              string               `json:"event_id"`
		ParentSpecDigest     string               `json:"parent_spec_digest"`
		ProposalDigest       string               `json:"proposal_digest,omitempty"`
		CanonicalDeltaDigest string               `json:"canonical_delta_digest,omitempty"`
		EffectiveSpecDigest  string               `json:"effective_spec_digest,omitempty"`
		RenderedRevisionHash string               `json:"rendered_revision_hash,omitempty"`
	}{
		Key:                  rec.Key,
		Scope:                rec.Scope,
		Revision:             rec.Revision,
		State:                rec.State,
		Actor:                rec.Actor,
		ActorRole:            rec.ActorRole,
		EventID:              rec.EventID,
		ParentSpecDigest:     rec.ParentSpecDigest,
		ProposalDigest:       rec.ProposalDigest,
		CanonicalDeltaDigest: rec.CanonicalDeltaDigest,
		EffectiveSpecDigest:  rec.EffectiveSpecDigest,
		RenderedRevisionHash: rec.RenderedRevisionHash,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return receipt.CanonicalizeJSON(raw)
}

// VerifyAssignmentApprovalProof cryptographically verifies rec.AuthorizationProof
// against allowed_signers (enforcing global revocation, namespace, validity window,
// human role allowlist, and principal match with rec.Actor — P1-R3).
func VerifyAssignmentApprovalProof(rec oath.AssignmentRecord, allowed []oath.SignerIdentity, now time.Time) error {
	proof := strings.TrimSpace(rec.AuthorizationProof)
	if proof == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, "missing assignment authorization_proof", false, nil)
	}
	if !isAllowedHumanRole(rec.ActorRole) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, fmt.Sprintf("unauthorized assignment actor_role %q", rec.ActorRole), false, nil)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	msg, err := AssignmentApprovalPayload(rec)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, "canonicalize assignment approval payload", false, err)
	}

	revokedKeys := make(map[string]bool)
	for _, s := range allowed {
		if !s.Revoked {
			continue
		}
		if _, keyID, err := receipt.ParseOpenSSHPublicKey(s.PublicKey); err == nil {
			revokedKeys[keyID] = true
		}
	}

	var matchedRevoked bool
	for _, s := range allowed {
		pub, keyID, err := receipt.ParseOpenSSHPublicKey(s.PublicKey)
		if err != nil {
			continue
		}
		if err := receipt.VerifySSHSIG([]byte(proof), pub, oath.SSHSIGNamespaceApproval, msg); err != nil {
			continue
		}
		if s.Revoked || revokedKeys[keyID] {
			matchedRevoked = true
			continue
		}
		if !isAllowedHumanRole(s.Role) {
			continue
		}
		if len(s.Namespaces) > 0 && !slices.Contains(s.Namespaces, oath.SSHSIGNamespaceApproval) {
			continue
		}
		if s.ValidAfter != nil && now.Before(*s.ValidAfter) {
			continue
		}
		if s.ValidBefore != nil && !now.Before(*s.ValidBefore) {
			continue
		}
		if s.Principal != rec.Actor {
			continue
		}
		return nil
	}
	if matchedRevoked {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, "assignment authorization_proof signed by revoked key", false, nil)
	}
	return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, "assignment authorization_proof failed cryptographic SSHSIG verification against allowed_signers", false, nil)
}
