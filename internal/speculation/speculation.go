// Package speculation implements bounded speculation over stacked transitions
// S1 (B -> C1), S2 (C1 -> C2), ..., Sk with full per-tree reclassification,
// accepted-inventory propagation across prefixes, suffix invalidation, ordered
// publication with tree-match verification, and strictly gated monotonic-predicate
// bisection (R64, SPEC §8).
package speculation

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// ErrMonotonicProofRequired is returned when callers ask to force bisection
// without an independently established monotonic failure predicate.
var ErrMonotonicProofRequired = errors.New("speculation: bisection refused without verified monotonic proof")

// StackedTransition defines one candidate transition in a speculative stack.
type StackedTransition struct {
	ID                  string
	BaseCommit          string
	CandidateCommit     string
	CandidateTree       string // optional expected/signed tree OID
	Policy              *oath.Policy
	Platform            string
	SignedRequirements  oath.Inventory
	AuthorizedRenames   map[string]string
	AuthorizedRetires   map[string]bool
	ApprovedAdditions   []oath.InventoryCase
	ObservedCases       []oath.ObservedCase
	ObservedByCandidate bool
	Receipt             *oath.AdmissionReceipt // optional signed receipt for ordered publication
	Revision            int
}

// TransitionEvalResult captures the evaluation outcome for one stack element.
type TransitionEvalResult struct {
	ID                   string
	Index                int
	BaseCommit           string
	CandidateCommit      string
	CandidateTree        string
	DiffClass            *oath.DiffClassificationResult
	InventoryResult      *oath.InventoryReconcileResult
	InputInventoryDigest string
	NextInventoryDigest  string
	EffectiveKey         string
	Passed               bool
	Recomputed           bool
	InvalidatedBy        string
	ReasonCode           string
	Findings             []oath.DiagnosticFinding
}

// MonotonicProof attests that a failure predicate has been independently
// established to be monotonic over stack prefixes (once prefix i fails, all
// prefixes j >= i fail).
type MonotonicProof struct {
	VerifiedMonotonic bool   `json:"verified_monotonic"`
	ProofID           string `json:"proof_id"`
	Method            string `json:"method"`
	DomainDigest      string `json:"domain_digest"`
	AttestedBy        string `json:"attested_by"`
}

// Valid reports whether the monotonic proof is complete and verified.
func (p *MonotonicProof) Valid() bool {
	if p == nil || !p.VerifiedMonotonic {
		return false
	}
	return strings.TrimSpace(p.ProofID) != "" &&
		strings.TrimSpace(p.Method) != "" &&
		strings.TrimSpace(p.DomainDigest) != "" &&
		strings.TrimSpace(p.AttestedBy) != ""
}

// FailurePredicate evaluates whether a stack prefix fails.
type FailurePredicate func(ctx context.Context, prefix []StackedTransition) (failed bool, result *TransitionEvalResult, err error)

// BisectionResult summarizes either monotonic binary search or safe fallback to
// full suffix evaluation.
type BisectionResult struct {
	UsedBisection     bool
	RefusedReason     string
	EvaluationsCount  int
	FirstFailingIndex int // -1 if no prefix failed
	FirstFailingID    string
	Results           []TransitionEvalResult
}

// PublishResult summarizes ordered publication across a speculative stack.
type PublishResult struct {
	PublishedIDs     []string
	PublishedCommits []string
	FailedID         string
	ReasonCode       string
}

// Engine evaluates, invalidates, publishes, and (when proven monotonic) bisects
// bounded speculative transition stacks.
type Engine struct {
	git oath.GitPlumbing
	pol oath.PolicyEngine
}

// NewEngine creates a SpeculationEngine using existing locked oath interfaces.
func NewEngine(git oath.GitPlumbing, pol oath.PolicyEngine) (*Engine, error) {
	if git == nil {
		return nil, errors.New("speculation: GitPlumbing must not be nil")
	}
	if pol == nil {
		return nil, errors.New("speculation: PolicyEngine must not be nil")
	}
	return &Engine{git: git, pol: pol}, nil
}

// EvaluateStack evaluates S1..Sk in order:
//  1. Reclassifies every stacked tree (B -> T1, T1 -> T2, ...).
//  2. Propagates NextInventory(Si) directly into S(i+1)'s AcceptedInventory.
//  3. Invalidates and recomputes ALL dependent suffixes whenever any prefix changes.
func (e *Engine) EvaluateStack(
	ctx context.Context,
	initialAccepted oath.Inventory,
	stack []StackedTransition,
	prevCache map[string]TransitionEvalResult,
) ([]TransitionEvalResult, map[string]TransitionEvalResult, error) {
	results := make([]TransitionEvalResult, 0, len(stack))
	nextCache := make(map[string]TransitionEvalResult, len(stack))

	currentAccepted := cloneInventory(initialAccepted)
	prevEffectiveKey := "root"
	prefixDirty := false
	invalidatedBy := ""

	for i, tr := range stack {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		res := TransitionEvalResult{
			ID:              tr.ID,
			Index:           i,
			BaseCommit:      tr.BaseCommit,
			CandidateCommit: tr.CandidateCommit,
			ReasonCode:      oath.ReasonOK,
		}
		if tr.Policy == nil {
			return nil, nil, fmt.Errorf("speculation: transition %q has nil policy", tr.ID)
		}
		if i > 0 && tr.BaseCommit != stack[i-1].CandidateCommit {
			res.Passed = false
			res.Recomputed = true
			res.ReasonCode = oath.ReasonHeadAdvanced
			res.Findings = append(res.Findings, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonHeadAdvanced,
				Path:       tr.ID,
			})
			prefixDirty = true
			if invalidatedBy == "" {
				invalidatedBy = tr.ID
			}
			results = append(results, res)
			nextCache[tr.ID] = res
			continue
		}

		// Compute canonical input + incoming inventory digest for suffix invalidation.
		inInvDigest, err := receipt.SHA256Canonical(currentAccepted)
		if err != nil {
			return nil, nil, fmt.Errorf("speculation: hash incoming inventory for %q: %w", tr.ID, err)
		}
		res.InputInventoryDigest = inInvDigest

		trDigest, err := transitionInputDigest(tr)
		if err != nil {
			return nil, nil, fmt.Errorf("speculation: hash transition %q: %w", tr.ID, err)
		}
		effKey, err := receipt.SHA256Canonical(struct {
			Prev string `json:"prev"`
			Tr   string `json:"tr"`
			Inv  string `json:"inv"`
		}{Prev: prevEffectiveKey, Tr: trDigest, Inv: inInvDigest})
		if err != nil {
			return nil, nil, err
		}
		res.EffectiveKey = effKey

		if !prefixDirty && prevCache != nil {
			if cached, ok := prevCache[tr.ID]; ok && cached.EffectiveKey == effKey {
				cached.Index = i
				cached.Recomputed = false
				cached.InvalidatedBy = ""
				results = append(results, cached)
				nextCache[tr.ID] = cached
				prevEffectiveKey = effKey
				if cached.InventoryResult != nil && len(cached.InventoryResult.NextInventory.Cases) > 0 {
					currentAccepted = cloneInventory(cached.InventoryResult.NextInventory)
				}
				continue
			}
		}

		res.Recomputed = true
		if prefixDirty {
			res.InvalidatedBy = invalidatedBy
		} else {
			prefixDirty = true
			invalidatedBy = tr.ID
		}

		// Resolve candidate tree and verify signed/expected tree match.
		candTree, err := e.git.CommitTree(ctx, tr.CandidateCommit)
		if err != nil {
			return nil, nil, fmt.Errorf("speculation: commit tree for %q (%s): %w", tr.ID, tr.CandidateCommit, err)
		}
		res.CandidateTree = candTree
		if tr.CandidateTree != "" && tr.CandidateTree != candTree {
			res.Passed = false
			res.ReasonCode = oath.ReasonAuthoritativeConflict
			res.Findings = append(res.Findings, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonAuthoritativeConflict,
				Path:       tr.ID,
			})
			results = append(results, res)
			nextCache[tr.ID] = res
			prevEffectiveKey = effKey
			continue
		}
		if tr.Receipt != nil && tr.Receipt.CandidateTree != "" && tr.Receipt.CandidateTree != candTree {
			res.Passed = false
			res.ReasonCode = oath.ReasonAuthoritativeConflict
			res.Findings = append(res.Findings, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonAuthoritativeConflict,
				Path:       tr.ID,
			})
			results = append(results, res)
			nextCache[tr.ID] = res
			prevEffectiveKey = effKey
			continue
		}

		// 1. Reclassify EVERY stacked tree.
		diff, err := e.git.DiffTree(ctx, tr.BaseCommit, tr.CandidateCommit)
		if err != nil {
			return nil, nil, fmt.Errorf("speculation: diff tree %q: %w", tr.ID, err)
		}
		manifest, err := e.git.BuildSourceManifest(ctx, tr.CandidateCommit, tr.Policy.AllowSubmodules, tr.Policy.AllowLFS)
		if err != nil {
			return nil, nil, fmt.Errorf("speculation: source manifest %q: %w", tr.ID, err)
		}
		diffClass, err := e.pol.ClassifyDiff(tr.Policy, diff, manifest)
		if err != nil {
			return nil, nil, fmt.Errorf("speculation: classify diff %q: %w", tr.ID, err)
		}
		res.DiffClass = diffClass

		// 2. Propagate accepted inventory across S1 -> S2 -> ... -> Sk.
		invRes, err := e.pol.ReconcileInventory(oath.InventoryReconcileInput{
			Policy:              tr.Policy,
			TargetPlatform:      tr.Platform,
			AcceptedInventory:   cloneInventory(currentAccepted),
			SignedRequirements:  cloneInventory(tr.SignedRequirements),
			AuthorizedRenames:   tr.AuthorizedRenames,
			AuthorizedRetires:   tr.AuthorizedRetires,
			ApprovedAdditions:   tr.ApprovedAdditions,
			ObservedCases:       tr.ObservedCases,
			ObservedByCandidate: tr.ObservedByCandidate,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("speculation: reconcile inventory %q: %w", tr.ID, err)
		}
		res.InventoryResult = invRes
		if len(invRes.NextInventory.Cases) > 0 {
			nextDig, err := receipt.SHA256Canonical(invRes.NextInventory)
			if err != nil {
				return nil, nil, err
			}
			res.NextInventoryDigest = nextDig
		}

		// Determine pass/fail strictly from both classification and inventory reconciliation.
		res.Passed = true
		if diffClass.Class == oath.ChangeClassPolicyViolation || diffClass.Class == oath.ChangeClassInconclusive {
			res.Passed = false
			res.ReasonCode = oath.ReasonPolicyViolation
			res.Findings = append(res.Findings, diffClass.ProhibitedFindings...)
		} else if !invRes.Passed {
			res.Passed = false
			res.ReasonCode = classifyInvFailure(invRes)
			for _, id := range invRes.MissingCases {
				res.Findings = append(res.Findings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonRequiredCaseMissing,
					CaseID:     id,
				})
			}
			for _, id := range invRes.FailedCases {
				res.Findings = append(res.Findings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonRequiredCaseFailed,
					CaseID:     id,
				})
			}
			for _, id := range invRes.SkippedCases {
				res.Findings = append(res.Findings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonRequiredCaseSkipped,
					CaseID:     id,
				})
			}
			res.Findings = append(res.Findings, invRes.DowngradeReasons...)
		}

		// Propagate NextInventory(Si) into S(i+1)'s AcceptedInventory.
		if len(invRes.NextInventory.Cases) > 0 {
			currentAccepted = cloneInventory(invRes.NextInventory)
		}
		results = append(results, res)
		nextCache[tr.ID] = res
		prevEffectiveKey = effKey
	}

	return results, nextCache, nil
}

// PublishOrdered publishes validated transitions strictly in order (S1 before
// S2 ...), verifying each landed commit's tree matches the signed candidate tree.
func (e *Engine) PublishOrdered(
	ctx context.Context,
	targetRef string,
	initialBaseOID string,
	results []TransitionEvalResult,
	stack []StackedTransition,
) (*PublishResult, error) {
	if len(results) != len(stack) {
		return nil, errors.New("speculation: results and stack length mismatch")
	}
	pub := &PublishResult{}
	expectedBase := initialBaseOID

	for i, tr := range stack {
		res := results[i]
		if !res.Passed {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.SafeReasonCode(res.ReasonCode)
			return pub, oath.NewGateError(oath.StatusFailed, pub.ReasonCode,
				fmt.Sprintf("cannot publish transition %q or dependent suffixes: failed evaluation", tr.ID), false, nil)
		}
		if tr.BaseCommit != expectedBase {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonHeadAdvanced
			return pub, oath.NewGateError(oath.StatusStale, oath.ReasonHeadAdvanced,
				fmt.Sprintf("transition %q base %s does not match current target %s", tr.ID, tr.BaseCommit, expectedBase), false, nil)
		}

		// Verify live targetRef matches expectedBase before updating.
		liveOID, err := e.git.RevParse(ctx, targetRef)
		if err != nil {
			return pub, fmt.Errorf("speculation: rev-parse %s: %w", targetRef, err)
		}
		if liveOID != expectedBase {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonHeadAdvanced
			return pub, oath.NewGateError(oath.StatusStale, oath.ReasonHeadAdvanced,
				fmt.Sprintf("target ref %s at %s, expected %s", targetRef, liveOID, expectedBase), false, nil)
		}

		// Verify commit tree matches signed candidate tree.
		actualTree, err := e.git.CommitTree(ctx, tr.CandidateCommit)
		if err != nil {
			return pub, err
		}
		if tr.CandidateTree != "" && actualTree != tr.CandidateTree {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("transition %q tree %s != expected %s", tr.ID, actualTree, tr.CandidateTree), false, nil)
		}
		if tr.Receipt != nil {
			if tr.Receipt.Status != oath.StatusEligible ||
				tr.Receipt.BaseCommit != tr.BaseCommit ||
				tr.Receipt.CandidateCommit != tr.CandidateCommit ||
				tr.Receipt.CandidateTree != actualTree {
				pub.FailedID = tr.ID
				pub.ReasonCode = oath.ReasonAuthoritativeConflict
				return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
					fmt.Sprintf("transition %q receipt does not match candidate commit/tree", tr.ID), false, nil)
			}
		}

		if err := e.git.ConditionalUpdateRef(ctx, targetRef, tr.CandidateCommit, expectedBase); err != nil {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonHeadAdvanced
			return pub, err
		}

		// Re-verify landed ref commit tree matches signed candidate tree.
		landedOID, err := e.git.RevParse(ctx, targetRef)
		if err != nil {
			return pub, err
		}
		landedTree, err := e.git.CommitTree(ctx, landedOID)
		if err != nil {
			return pub, err
		}
		if landedOID != tr.CandidateCommit || landedTree != actualTree {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("post-publish mismatch for %q", tr.ID), false, nil)
		}

		pub.PublishedIDs = append(pub.PublishedIDs, tr.ID)
		pub.PublishedCommits = append(pub.PublishedCommits, landedOID)
		expectedBase = landedOID
	}

	return pub, nil
}

// BisectFailure locates the earliest failing prefix in stack.
// It STRICTLY requires an independently established monotonic proof. If proof is
// absent or not VerifiedMonotonic, bisection is REFUSED and the engine falls
// back to full sequential evaluation over the entire stack.
func (e *Engine) BisectFailure(
	ctx context.Context,
	initialAccepted oath.Inventory,
	stack []StackedTransition,
	predicate FailurePredicate,
	proof *MonotonicProof,
) (*BisectionResult, error) {
	if len(stack) == 0 {
		return &BisectionResult{FirstFailingIndex: -1}, nil
	}

	if !proof.Valid() {
		// Refuse bisection; perform complete sequential evaluation instead.
		out := &BisectionResult{
			UsedBisection:     false,
			RefusedReason:     "monotonic_proof_required",
			FirstFailingIndex: -1,
		}
		if predicate != nil {
			for i := range stack {
				failed, evalRes, err := predicate(ctx, stack[:i+1])
				if err != nil {
					return nil, err
				}
				out.EvaluationsCount++
				if evalRes != nil {
					out.Results = append(out.Results, *evalRes)
				}
				if failed && out.FirstFailingIndex == -1 {
					out.FirstFailingIndex = i
					out.FirstFailingID = stack[i].ID
				}
			}
			return out, nil
		}
		res, _, err := e.EvaluateStack(ctx, initialAccepted, stack, nil)
		if err != nil {
			return nil, err
		}
		out.Results = res
		out.EvaluationsCount = len(res)
		for i, r := range res {
			if !r.Passed {
				out.FirstFailingIndex = i
				out.FirstFailingID = r.ID
				break
			}
		}
		return out, nil
	}

	if predicate == nil {
		return nil, errors.New("speculation: predicate must not be nil for monotonic bisection")
	}

	out := &BisectionResult{
		UsedBisection:     true,
		FirstFailingIndex: -1,
	}

	// Verify the full stack fails first (fast exit if all pass).
	lastFailed, lastRes, err := predicate(ctx, stack)
	if err != nil {
		return nil, err
	}
	out.EvaluationsCount++
	if lastRes != nil {
		out.Results = append(out.Results, *lastRes)
	}
	if !lastFailed {
		return out, nil
	}

	lo, hi := 0, len(stack)-1
	for lo < hi {
		mid := lo + (hi-lo)/2
		failed, midRes, err := predicate(ctx, stack[:mid+1])
		if err != nil {
			return nil, err
		}
		out.EvaluationsCount++
		if midRes != nil {
			out.Results = append(out.Results, *midRes)
		}
		if failed {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	out.FirstFailingIndex = lo
	out.FirstFailingID = stack[lo].ID
	return out, nil
}

func transitionInputDigest(tr StackedTransition) (string, error) {
	return receipt.SHA256Canonical(struct {
		ID                  string               `json:"id"`
		BaseCommit          string               `json:"base_commit"`
		CandidateCommit     string               `json:"candidate_commit"`
		CandidateTree       string               `json:"candidate_tree,omitempty"`
		Platform            string               `json:"platform"`
		Revision            int                  `json:"revision"`
		SignedRequirements  oath.Inventory       `json:"signed_requirements"`
		AuthorizedRenames   map[string]string    `json:"authorized_renames,omitempty"`
		AuthorizedRetires   map[string]bool      `json:"authorized_retires,omitempty"`
		ApprovedAdditions   []oath.InventoryCase `json:"approved_additions,omitempty"`
		ObservedCases       []oath.ObservedCase  `json:"observed_cases,omitempty"`
		ObservedByCandidate bool                 `json:"observed_by_candidate"`
	}{
		ID:                  tr.ID,
		BaseCommit:          tr.BaseCommit,
		CandidateCommit:     tr.CandidateCommit,
		CandidateTree:       tr.CandidateTree,
		Platform:            tr.Platform,
		Revision:            tr.Revision,
		SignedRequirements:  tr.SignedRequirements,
		AuthorizedRenames:   tr.AuthorizedRenames,
		AuthorizedRetires:   tr.AuthorizedRetires,
		ApprovedAdditions:   tr.ApprovedAdditions,
		ObservedCases:       tr.ObservedCases,
		ObservedByCandidate: tr.ObservedByCandidate,
	})
}

func classifyInvFailure(inv *oath.InventoryReconcileResult) string {
	switch {
	case len(inv.MissingCases) > 0:
		return oath.ReasonRequiredCaseMissing
	case len(inv.FailedCases) > 0:
		return oath.ReasonRequiredCaseFailed
	case len(inv.SkippedCases) > 0:
		return oath.ReasonRequiredCaseSkipped
	case len(inv.DuplicateCases) > 0:
		return oath.ReasonDuplicateTerminalEvent
	case len(inv.IncompleteCases) > 0:
		return oath.ReasonIncompleteExecution
	case len(inv.UnclassifiedCases) > 0:
		return oath.ReasonUnclassifiedCase
	case len(inv.DowngradeReasons) > 0:
		return oath.SafeReasonCode(inv.DowngradeReasons[0].ReasonCode)
	default:
		return oath.ReasonPolicyViolation
	}
}

func cloneInventory(inv oath.Inventory) oath.Inventory {
	cp := inv
	if inv.Cases != nil {
		cp.Cases = make([]oath.InventoryCase, len(inv.Cases))
		copy(cp.Cases, inv.Cases)
	}
	return cp
}
