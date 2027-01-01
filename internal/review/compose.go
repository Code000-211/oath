package review

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// CompositionRule defines the explicit authorization rule for composing
// multiple contributing assignments when pol.AllowMultiAssignment is true (R40).
type CompositionRule struct {
	AllowDisjointParallel        bool
	ExpectedAssignmentIDs        []string
	OrderedChangeIDs             []string
	AuthorizedCombinedSpecDigest string
	AuthorizedDisjointSpecDigest string
	ComputeCombinedSpecDigest    func(parentSpecDigest string, ordered []oath.AssignmentRecord) string
}

// ComposeAssignments resolves multiple contributing protected assignments when
// opted in via pol.AllowMultiAssignment (R40 positive path).
// When !pol.AllowMultiAssignment and len(snap.Assignments) > 1, it explicitly
// preserves Core rejection with ReasonMultiAssignmentUnsupported.
func ComposeAssignments(
	pol *oath.Policy,
	snap oath.AssignmentSnapshot,
	parentSpecDigest string,
	candidateSpecDigest string,
	detachedSpecDigest string,
	rule CompositionRule,
	now time.Time,
) (*oath.HandoffResolution, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	res := &oath.HandoffResolution{
		Snapshot:           snap,
		ExpectedSpecDigest: parentSpecDigest,
	}

	// Tracked vs detached candidate conflict halts admission immediately (R40).
	if candidateSpecDigest != "" && detachedSpecDigest != "" && candidateSpecDigest != detachedSpecDigest {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonSpecTrackedDetachedClash
		res.ActualSpecDigest = candidateSpecDigest
		return res, nil
	}

	detachedOnly := candidateSpecDigest == "" && detachedSpecDigest != ""
	actualSpec := candidateSpecDigest
	if actualSpec == "" {
		actualSpec = detachedSpecDigest
	}
	res.ActualSpecDigest = actualSpec

	if !snap.AuthoritativeLookup {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonAssignmentMissing
		return res, nil
	}
	if snap.AuthoritativeAbsent && len(snap.Assignments) > 0 {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonAuthoritativeConflict
		return res, nil
	}

	// Reject multi-assignment when not opted in (preserves Core behavior).
	if len(snap.Assignments) > 1 && (pol == nil || !pol.AllowMultiAssignment) {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonMultiAssignmentUnsupported
		return res, nil
	}

	// Detect omitted contributing assignments even when len(snap.Assignments) drops to 0 or 1.
	byChangeID, err := indexAssignmentsByChangeID(snap.Assignments)
	if err != nil {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonAuthoritativeConflict
		return res, nil
	}
	if len(rule.ExpectedAssignmentIDs) > 0 {
		expectedSeen := make(map[string]bool, len(rule.ExpectedAssignmentIDs))
		for _, id := range rule.ExpectedAssignmentIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if expectedSeen[id] {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonAuthoritativeConflict
				return res, nil
			}
			expectedSeen[id] = true
			if _, ok := byChangeID[id]; !ok {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonAssignmentMissing
				res.OpenDecisions = []oath.OpenDecision{
					{
						ID:         "assignment-omitted:" + id,
						Kind:       "prerequisite",
						Summary:    fmt.Sprintf("contributing assignment %q was omitted from composition snapshot", id),
						ReasonCode: oath.ReasonAssignmentMissing,
					},
				}
				return res, nil
			}
		}
	}

	// Single-assignment or empty snapshot delegates to single-assignment Core resolver.
	if len(snap.Assignments) <= 1 {
		return NewResolver(nil).ResolveHandoff(pol, snap, parentSpecDigest, candidateSpecDigest, detachedSpecDigest, now)
	}

	// Validate EVERY contributing assignment independently.
	for _, rec := range snap.Assignments {
		if pol != nil {
			if pol.ProjectID != "" && rec.Key.ProjectID != pol.ProjectID {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonAssignmentInvalid
				return res, nil
			}
			if pol.TargetRef != "" && rec.Key.TargetRef != pol.TargetRef {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonAssignmentInvalid
				return res, nil
			}
		}
		if rec.Key.Provider == "" || rec.Key.ChangeID == "" || rec.EventID == "" || rec.Actor == "" {
			res.Status = oath.StatusInconclusive
			res.ReasonCode = oath.ReasonAssignmentInvalid
			return res, nil
		}
		switch rec.State {
		case oath.AssignmentPending:
			if rec.ParentSpecDigest != parentSpecDigest {
				res.Status = oath.StatusStale
				res.ReasonCode = oath.ReasonSpecAdvanced
				res.NeedsSpecChange = true
				return res, nil
			}
			res.Status = oath.StatusReviewRequired
			res.ReasonCode = oath.ReasonAssignmentPending
			res.NeedsSpecChange = true
			res.OpenDecisions = append(res.OpenDecisions, oath.OpenDecision{
				ID:         "assignment-pending:" + rec.Key.ChangeID,
				Kind:       "meaning",
				Summary:    fmt.Sprintf("contributing assignment %s (rev %d) is pending approval", rec.Key.ChangeID, rec.Revision),
				Scope:      rec.Scope,
				ReasonCode: oath.ReasonAssignmentPending,
			})
			return res, nil
		case oath.AssignmentApproved:
		default:
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonAssignmentInvalid
			return res, nil
		}

		if rec.Revoked {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonAssignmentInvalid
			return res, nil
		}
		if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonWaiverExpired
			return res, nil
		}
		if !isAllowedHumanRole(rec.ActorRole) || rec.AuthorizationProof == "" {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonAssignmentInvalid
			return res, nil
		}
		if rec.EffectiveSpecDigest == "" || rec.ProposalDigest == "" || rec.CanonicalDeltaDigest == "" || rec.RenderedRevisionHash == "" {
			res.Status = oath.StatusInconclusive
			res.ReasonCode = oath.ReasonAssignmentInvalid
			return res, nil
		}
		if rec.ParentSpecDigest != parentSpecDigest {
			res.Status = oath.StatusStale
			res.ReasonCode = oath.ReasonSpecAdvanced
			res.NeedsSpecChange = true
			return res, nil
		}
	}

	// Determine scope disjointness across all contributing assignments.
	disjoint := allScopesPairwiseDisjoint(snap.Assignments)

	var (
		orderedRecords []oath.AssignmentRecord
		expectedDigest string
	)

	if disjoint && rule.AllowDisjointParallel {
		orderedRecords = make([]oath.AssignmentRecord, len(snap.Assignments))
		copy(orderedRecords, snap.Assignments)
		sort.Slice(orderedRecords, func(i, j int) bool {
			return orderedRecords[i].Key.ChangeID < orderedRecords[j].Key.ChangeID
		})
		computed := computeExpectedCombinedSpecDigest(parentSpecDigest, orderedRecords, rule.ComputeCombinedSpecDigest)
		if rule.AuthorizedDisjointSpecDigest != "" {
			if rule.ComputeCombinedSpecDigest != nil && computed != rule.AuthorizedDisjointSpecDigest {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonSpecMismatch
				res.ExpectedSpecDigest = rule.AuthorizedDisjointSpecDigest
				res.NeedsSpecChange = true
				return res, nil
			}
			expectedDigest = rule.AuthorizedDisjointSpecDigest
		} else {
			expectedDigest = computed
		}
	} else {
		// Overlapping scopes (or parallel disjoint mode disabled) require explicit
		// authorized ordering AND explicit authorized combined delta digest.
		if len(rule.OrderedChangeIDs) == 0 || strings.TrimSpace(rule.AuthorizedCombinedSpecDigest) == "" {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonMultiAssignmentUnsupported
			res.NeedsSpecChange = true
			return res, nil
		}
		orderedRecords, err = orderAssignmentsExactly(byChangeID, rule.OrderedChangeIDs)
		if err != nil {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonMultiAssignmentUnsupported
			res.NeedsSpecChange = true
			return res, nil
		}
		if rule.ComputeCombinedSpecDigest != nil {
			computed := rule.ComputeCombinedSpecDigest(parentSpecDigest, orderedRecords)
			if computed != rule.AuthorizedCombinedSpecDigest {
				res.Status = oath.StatusFailed
				res.ReasonCode = oath.ReasonSpecMismatch
				res.ExpectedSpecDigest = rule.AuthorizedCombinedSpecDigest
				res.NeedsSpecChange = true
				return res, nil
			}
		}
		expectedDigest = rule.AuthorizedCombinedSpecDigest
	}

	res.ExpectedSpecDigest = expectedDigest
	res.NeedsSpecChange = expectedDigest != parentSpecDigest

	if actualSpec != expectedDigest {
		if detachedOnly {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonSpecUnapprovedEdit
			return res, nil
		}
		res.Status = oath.StatusFailed
		res.ReasonCode = oath.ReasonSpecMismatch
		return res, nil
	}

	res.Status = oath.StatusEligible
	res.ReasonCode = oath.ReasonOK
	res.SpecApproved = true
	res.ApprovalRefs = make([]string, 0, len(orderedRecords))
	for _, rec := range orderedRecords {
		res.ApprovalRefs = append(res.ApprovalRefs,
			fmt.Sprintf("assignment:%s:%s:rev=%d:event=%s", rec.Key.Provider, rec.Key.ChangeID, rec.Revision, rec.EventID))
	}
	return res, nil
}

// ComputeDefaultCombinedSpecDigest deterministically hashes parentSpecDigest and
// the ordered contributing deltas via RFC 8785 SHA-256.
func ComputeDefaultCombinedSpecDigest(parentSpecDigest string, ordered []oath.AssignmentRecord) string {
	type deltaItem struct {
		ChangeID             string `json:"change_id"`
		Scope                string `json:"scope"`
		CanonicalDeltaDigest string `json:"canonical_delta_digest"`
		EffectiveSpecDigest  string `json:"effective_spec_digest"`
	}
	payload := struct {
		ParentSpecDigest string      `json:"parent_spec_digest"`
		Deltas           []deltaItem `json:"deltas"`
	}{
		ParentSpecDigest: parentSpecDigest,
		Deltas:           make([]deltaItem, 0, len(ordered)),
	}
	for _, rec := range ordered {
		payload.Deltas = append(payload.Deltas, deltaItem{
			ChangeID:             rec.Key.ChangeID,
			Scope:                normalizeScope(rec.Scope),
			CanonicalDeltaDigest: rec.CanonicalDeltaDigest,
			EffectiveSpecDigest:  rec.EffectiveSpecDigest,
		})
	}
	digest, err := receipt.SHA256Canonical(payload)
	if err != nil {
		return ""
	}
	return digest
}

func computeExpectedCombinedSpecDigest(
	parentSpecDigest string,
	ordered []oath.AssignmentRecord,
	fn func(parentSpecDigest string, ordered []oath.AssignmentRecord) string,
) string {
	if fn != nil {
		return fn(parentSpecDigest, ordered)
	}
	return ComputeDefaultCombinedSpecDigest(parentSpecDigest, ordered)
}

func indexAssignmentsByChangeID(assignments []oath.AssignmentRecord) (map[string]oath.AssignmentRecord, error) {
	out := make(map[string]oath.AssignmentRecord, len(assignments))
	for _, rec := range assignments {
		if _, dup := out[rec.Key.ChangeID]; dup {
			return nil, fmt.Errorf("duplicate change_id %q", rec.Key.ChangeID)
		}
		out[rec.Key.ChangeID] = rec
	}
	return out, nil
}

func orderAssignmentsExactly(byID map[string]oath.AssignmentRecord, orderedIDs []string) ([]oath.AssignmentRecord, error) {
	if len(orderedIDs) != len(byID) {
		return nil, fmt.Errorf("ordered_change_ids count %d does not match contributing assignments %d", len(orderedIDs), len(byID))
	}
	seen := make(map[string]bool, len(orderedIDs))
	out := make([]oath.AssignmentRecord, 0, len(orderedIDs))
	for _, id := range orderedIDs {
		if seen[id] {
			return nil, fmt.Errorf("duplicate change_id %q in ordering", id)
		}
		rec, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("unknown change_id %q in ordering", id)
		}
		seen[id] = true
		out = append(out, rec)
	}
	return out, nil
}

func allScopesPairwiseDisjoint(assignments []oath.AssignmentRecord) bool {
	for i := 0; i < len(assignments); i++ {
		sa := normalizeScope(assignments[i].Scope)
		if sa == "" {
			return false
		}
		for j := i + 1; j < len(assignments); j++ {
			sb := normalizeScope(assignments[j].Scope)
			if sb == "" || scopesOverlap(sa, sb) {
				return false
			}
		}
	}
	return true
}

func normalizeScope(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\\", "/"))
	s = strings.Trim(s, "/")
	return strings.ToLower(s)
}

func scopesOverlap(a, b string) bool {
	if a == b {
		return true
	}
	return strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
