package review

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// CompositionRule defines the explicit authorization rule for composing
// multiple contributing assignments when pol.AllowMultiAssignment is true (R40).
type CompositionRule struct {
	AllowDisjointParallel        bool
	ProjectID                    string
	TargetRef                    string
	ExpectedAssignmentIDs        []string
	OrderedChangeIDs             []string
	AuthorizedCombinedSpecDigest string
	AuthorizedDisjointSpecDigest string
	AllowedSigners               []oath.SignerIdentity
	RuleActor                    string
	RuleActorRole                string
	RuleAuthorizationProof       string
	ComputeCombinedSpecDigest    func(parentSpecDigest string, ordered []oath.AssignmentRecord) string
}

// CompositionRulePayload produces the canonical RFC 8785 JSON payload signed
// by a human approver authorizing an overlapping multi-assignment composition rule.
func CompositionRulePayload(parentSpecDigest string, rule CompositionRule) ([]byte, error) {
	payload := struct {
		ProjectID                    string   `json:"project_id,omitempty"`
		TargetRef                    string   `json:"target_ref,omitempty"`
		ParentSpecDigest             string   `json:"parent_spec_digest"`
		OrderedChangeIDs             []string `json:"ordered_change_ids"`
		AuthorizedCombinedSpecDigest string   `json:"authorized_combined_spec_digest"`
		Actor                        string   `json:"actor"`
		ActorRole                    string   `json:"actor_role"`
	}{
		ProjectID:                    rule.ProjectID,
		TargetRef:                    rule.TargetRef,
		ParentSpecDigest:             parentSpecDigest,
		OrderedChangeIDs:             rule.OrderedChangeIDs,
		AuthorizedCombinedSpecDigest: rule.AuthorizedCombinedSpecDigest,
		Actor:                        rule.RuleActor,
		ActorRole:                    rule.RuleActorRole,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return receipt.CanonicalizeJSON(raw)
}

// VerifyCompositionRuleProof cryptographically verifies rule.RuleAuthorizationProof
// against rule.AllowedSigners for overlapping multi-assignment composition rules.
func VerifyCompositionRuleProof(parentSpecDigest string, rule CompositionRule, now time.Time) error {
	proof := strings.TrimSpace(rule.RuleAuthorizationProof)
	if proof == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid,
			"missing composition rule authorization_proof for overlapping assignments", false, nil)
	}
	if !isAllowedHumanRole(rule.RuleActorRole) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid,
			fmt.Sprintf("unauthorized composition rule actor_role %q", rule.RuleActorRole), false, nil)
	}
	if strings.TrimSpace(rule.RuleActor) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid,
			"missing composition rule actor", false, nil)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	msg, err := CompositionRulePayload(parentSpecDigest, rule)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid,
			"canonicalize composition rule payload", false, err)
	}

	revokedKeys := make(map[string]bool)
	for _, s := range rule.AllowedSigners {
		if !s.Revoked {
			continue
		}
		if _, keyID, err := receipt.ParseOpenSSHPublicKey(s.PublicKey); err == nil {
			revokedKeys[keyID] = true
		}
	}

	var matchedRevoked bool
	for _, s := range rule.AllowedSigners {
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
		if s.Principal != rule.RuleActor {
			continue
		}
		return nil
	}
	if matchedRevoked {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid,
			"composition rule authorization_proof signed by revoked key", false, nil)
	}
	return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid,
		"composition rule authorization_proof failed cryptographic SSHSIG verification against allowed_signers", false, nil)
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

	// Detect duplicate, omitted, AND unexpected extra contributing assignments.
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
		if len(byChangeID) != len(expectedSeen) {
			extra := make([]string, 0, len(byChangeID)-len(expectedSeen))
			for id := range byChangeID {
				if !expectedSeen[id] {
					extra = append(extra, id)
				}
			}
			sort.Strings(extra)
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonAuthoritativeConflict
			for _, id := range extra {
				res.OpenDecisions = append(res.OpenDecisions, oath.OpenDecision{
					ID:         "assignment-unexpected:" + id,
					Kind:       "prerequisite",
					Summary:    fmt.Sprintf("unexpected extra contributing assignment %q not in expected_assignment_ids", id),
					ReasonCode: oath.ReasonAuthoritativeConflict,
				})
			}
			return res, nil
		}
	}

	// Cryptographic verification is required in Mode B2, when RequirePersonalSig is set,
	// or whenever AllowedSigners is provided.
	requireCrypto := len(rule.AllowedSigners) > 0 || (pol != nil && (pol.Mode == oath.ModeEnforced || pol.RequirePersonalSig))

	// Single-assignment or empty snapshot delegates to single-assignment Core resolver
	// and enforces cryptographic AuthorizationProof when requireCrypto is active (NEW-P2-04).
	if len(snap.Assignments) <= 1 {
		singleRes, err := NewResolver(nil).ResolveHandoff(pol, snap, parentSpecDigest, candidateSpecDigest, detachedSpecDigest, now)
		if err != nil || singleRes == nil || len(snap.Assignments) == 0 || !requireCrypto {
			return singleRes, err
		}
		if singleRes.Status == oath.StatusEligible || singleRes.Status == oath.StatusReviewRequired {
			if len(rule.AllowedSigners) == 0 {
				singleRes.Status = oath.StatusPolicyViolation
				singleRes.ReasonCode = oath.ReasonAssignmentInvalid
				return singleRes, nil
			}
			rec := snap.Assignments[0]
			if rec.State == oath.AssignmentApproved {
				if err := VerifyAssignmentApprovalProof(rec, rule.AllowedSigners, now); err != nil {
					singleRes.Status = oath.StatusPolicyViolation
					singleRes.ReasonCode = oath.ReasonAssignmentInvalid
					return singleRes, nil
				}
			}
		}
		return singleRes, nil
	}
	if pol != nil && rule.ProjectID != "" && rule.ProjectID != pol.ProjectID {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonAssignmentInvalid
		return res, nil
	}
	if pol != nil && pol.TargetRef != "" && rule.TargetRef != "" && rule.TargetRef != pol.TargetRef {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonAssignmentInvalid
		return res, nil
	}
	if requireCrypto && len(rule.AllowedSigners) == 0 {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonAssignmentInvalid
		return res, nil
	}

	// Validate ALL contributing assignments BEFORE returning AssignmentPending so
	// StatusPolicyViolation / StatusFailed / StatusStale / StatusInconclusive
	// ALWAYS take precedence over StatusReviewRequired!
	var (
		firstFailed       *oath.HandoffResolution
		firstStale        *oath.HandoffResolution
		firstInconclusive *oath.HandoffResolution
		pendingDecisions  []oath.OpenDecision
	)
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
			if firstInconclusive == nil {
				firstInconclusive = &oath.HandoffResolution{
					Snapshot:           snap,
					Status:             oath.StatusInconclusive,
					ReasonCode:         oath.ReasonAssignmentInvalid,
					ExpectedSpecDigest: parentSpecDigest,
					ActualSpecDigest:   actualSpec,
				}
			}
			continue
		}
		// Strictly validate scope before disjointness checks.
		if _, ok := validateAndNormalizeScope(rec.Scope); !ok {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonAssignmentInvalid
			return res, nil
		}
		switch rec.State {
		case oath.AssignmentPending:
			if rec.ParentSpecDigest != parentSpecDigest {
				if firstStale == nil {
					firstStale = &oath.HandoffResolution{
						Snapshot:           snap,
						Status:             oath.StatusStale,
						ReasonCode:         oath.ReasonSpecAdvanced,
						ExpectedSpecDigest: parentSpecDigest,
						ActualSpecDigest:   actualSpec,
						NeedsSpecChange:    true,
					}
				}
				continue
			}
			pendingDecisions = append(pendingDecisions, oath.OpenDecision{
				ID:         "assignment-pending:" + rec.Key.ChangeID,
				Kind:       "meaning",
				Summary:    fmt.Sprintf("contributing assignment %s (rev %d) is pending approval", rec.Key.ChangeID, rec.Revision),
				Scope:      rec.Scope,
				ReasonCode: oath.ReasonAssignmentPending,
			})
			continue
		case oath.AssignmentApproved:
		default:
			if firstFailed == nil {
				firstFailed = &oath.HandoffResolution{
					Snapshot:           snap,
					Status:             oath.StatusFailed,
					ReasonCode:         oath.ReasonAssignmentInvalid,
					ExpectedSpecDigest: parentSpecDigest,
					ActualSpecDigest:   actualSpec,
				}
			}
			continue
		}

		if rec.Revoked {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonAssignmentInvalid
			return res, nil
		}
		if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
			if firstFailed == nil {
				firstFailed = &oath.HandoffResolution{
					Snapshot:           snap,
					Status:             oath.StatusFailed,
					ReasonCode:         oath.ReasonWaiverExpired,
					ExpectedSpecDigest: parentSpecDigest,
					ActualSpecDigest:   actualSpec,
				}
			}
			continue
		}
		if !isAllowedHumanRole(rec.ActorRole) || strings.TrimSpace(rec.AuthorizationProof) == "" {
			if firstFailed == nil {
				firstFailed = &oath.HandoffResolution{
					Snapshot:           snap,
					Status:             oath.StatusFailed,
					ReasonCode:         oath.ReasonAssignmentInvalid,
					ExpectedSpecDigest: parentSpecDigest,
					ActualSpecDigest:   actualSpec,
				}
			}
			continue
		}
		if requireCrypto {
			if err := VerifyAssignmentApprovalProof(rec, rule.AllowedSigners, now); err != nil {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonAssignmentInvalid
				return res, nil
			}
		}
		if rec.EffectiveSpecDigest == "" || rec.ProposalDigest == "" || rec.CanonicalDeltaDigest == "" || rec.RenderedRevisionHash == "" {
			if firstInconclusive == nil {
				firstInconclusive = &oath.HandoffResolution{
					Snapshot:           snap,
					Status:             oath.StatusInconclusive,
					ReasonCode:         oath.ReasonAssignmentInvalid,
					ExpectedSpecDigest: parentSpecDigest,
					ActualSpecDigest:   actualSpec,
				}
			}
			continue
		}
		if rec.ParentSpecDigest != parentSpecDigest {
			if firstStale == nil {
				firstStale = &oath.HandoffResolution{
					Snapshot:           snap,
					Status:             oath.StatusStale,
					ReasonCode:         oath.ReasonSpecAdvanced,
					ExpectedSpecDigest: parentSpecDigest,
					ActualSpecDigest:   actualSpec,
					NeedsSpecChange:    true,
				}
			}
			continue
		}
	}
	if firstFailed != nil {
		return firstFailed, nil
	}
	if firstStale != nil {
		return firstStale, nil
	}
	if firstInconclusive != nil {
		return firstInconclusive, nil
	}
	if len(pendingDecisions) > 0 {
		res.Status = oath.StatusReviewRequired
		res.ReasonCode = oath.ReasonAssignmentPending
		res.NeedsSpecChange = true
		res.OpenDecisions = pendingDecisions
		return res, nil
	}

	// Determine scope disjointness across all contributing assignments using strictly normalized scopes.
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
		// ALWAYS recompute combined expected spec (defaults to ComputeDefaultCombinedSpecDigest).
		computed := computeExpectedCombinedSpecDigest(parentSpecDigest, orderedRecords, rule.ComputeCombinedSpecDigest)
		if rule.AuthorizedDisjointSpecDigest != "" && computed != rule.AuthorizedDisjointSpecDigest {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonSpecMismatch
			res.ExpectedSpecDigest = rule.AuthorizedDisjointSpecDigest
			res.NeedsSpecChange = true
			return res, nil
		}
		expectedDigest = computed
	} else {
		// Overlapping scopes (or parallel disjoint mode disabled) require explicit
		// authorized ordering, explicit authorized combined delta digest, recomputation,
		// AND authorization proof for the overlapping composition rule.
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
		// ALWAYS recompute combined expected spec (defaults to ComputeDefaultCombinedSpecDigest).
		computed := computeExpectedCombinedSpecDigest(parentSpecDigest, orderedRecords, rule.ComputeCombinedSpecDigest)
		if computed != rule.AuthorizedCombinedSpecDigest {
			res.Status = oath.StatusFailed
			res.ReasonCode = oath.ReasonSpecMismatch
			res.ExpectedSpecDigest = rule.AuthorizedCombinedSpecDigest
			res.NeedsSpecChange = true
			return res, nil
		}
		if requireCrypto {
			if err := VerifyCompositionRuleProof(parentSpecDigest, rule, now); err != nil {
				res.Status = oath.StatusPolicyViolation
				res.ReasonCode = oath.ReasonAssignmentInvalid
				res.NeedsSpecChange = true
				return res, nil
			}
		} else if strings.TrimSpace(rule.RuleAuthorizationProof) == "" {
			res.Status = oath.StatusPolicyViolation
			res.ReasonCode = oath.ReasonAssignmentInvalid
			res.NeedsSpecChange = true
			return res, nil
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
		normScope, _ := validateAndNormalizeScope(rec.Scope)
		payload.Deltas = append(payload.Deltas, deltaItem{
			ChangeID:             rec.Key.ChangeID,
			Scope:                normScope,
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
		sa, okA := validateAndNormalizeScope(assignments[i].Scope)
		if !okA {
			return false
		}
		for j := i + 1; j < len(assignments); j++ {
			sb, okB := validateAndNormalizeScope(assignments[j].Scope)
			if !okB || scopesOverlap(sa, sb) {
				return false
			}
		}
	}
	return true
}

func validateAndNormalizeScope(s string) (string, bool) {
	if s == "" || !utf8.ValidString(s) {
		return "", false
	}
	if strings.TrimSpace(s) != s {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
		switch r {
		case '*', '?', '[', ']', '{', '}', ',', '\\':
			return "", false
		}
	}
	if gitplumb.IsEscapingRelPath(s) {
		return "", false
	}
	return gitplumb.CanonicalCollisionKey(s), true
}

func scopesOverlap(a, b string) bool {
	if a == b {
		return true
	}
	return strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}
