// Package speculation implements bounded speculation over stacked transitions
// S1 (B -> C1), S2 (C1 -> C2), ..., Sk with full per-tree reclassification,
// accepted-inventory propagation across prefixes, suffix invalidation, ordered
// publication with tree-match verification, and strictly gated monotonic-predicate
// bisection (R64, SPEC §8).
package speculation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// AllowedAdmissionRoles defines the authorized signer roles for speculative publication receipts.
var AllowedAdmissionRoles = []string{"publisher", "maintainer", "owner", "security"}

// AllowedProofRoles defines the authorized signer roles for monotonic bisection proofs.
var AllowedProofRoles = []string{"verifier", "publisher", "maintainer", "owner", "security"}

// EngineConfig configures Engine with trust anchors for AdmissionReceipt and MonotonicProof verification.
type EngineConfig struct {
	Git              oath.GitPlumbing
	Policy           oath.PolicyEngine
	AllowedSigners   []oath.SignerIdentity
	ActiveTrustEpoch oath.Counter
	NowFn            func() time.Time
}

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
	Receipt             *oath.AdmissionReceipt // optional parsed copy checked against ReceiptEnvelope
	ReceiptEnvelope     *oath.DSSEEnvelope     // mandatory DSSE-signed AdmissionReceipt for PublishOrdered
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
// prefixes j >= i fail). SignaturePEM must be a valid SSHSIG signature over
// the canonical proof digest under oath.SSHSIGNamespaceSpec by an authorized signer.
type MonotonicProof struct {
	VerifiedMonotonic bool   `json:"verified_monotonic"`
	ProofID           string `json:"proof_id"`
	Method            string `json:"method"`
	DomainDigest      string `json:"domain_digest"`
	AttestedBy        string `json:"attested_by"`
	KeyID             string `json:"key_id,omitempty"`
	SignaturePEM      string `json:"signature_pem,omitempty"`
}

// Valid reports whether the monotonic proof fields are structurally complete and verified.
// Cryptographic verification against allowed signers and stack domain digest is enforced
// by Engine.BisectFailure.
func (p *MonotonicProof) Valid() bool {
	if p == nil || !p.VerifiedMonotonic {
		return false
	}
	return strings.TrimSpace(p.ProofID) != "" &&
		strings.TrimSpace(p.Method) != "" &&
		strings.TrimSpace(p.DomainDigest) != "" &&
		strings.TrimSpace(p.AttestedBy) != "" &&
		strings.TrimSpace(p.SignaturePEM) != ""
}

// MonotonicProofDigest returns the canonical SHA-256 digest signed by SSHSIG
// for a MonotonicProof (excluding KeyID and SignaturePEM).
func MonotonicProofDigest(p *MonotonicProof) (string, error) {
	if p == nil {
		return "", errors.New("speculation: proof must not be nil")
	}
	return receipt.SHA256Canonical(struct {
		VerifiedMonotonic bool   `json:"verified_monotonic"`
		ProofID           string `json:"proof_id"`
		Method            string `json:"method"`
		DomainDigest      string `json:"domain_digest"`
		AttestedBy        string `json:"attested_by"`
	}{
		VerifiedMonotonic: p.VerifiedMonotonic,
		ProofID:           p.ProofID,
		Method:            p.Method,
		DomainDigest:      p.DomainDigest,
		AttestedBy:        p.AttestedBy,
	})
}

// StackDomainDigest computes the canonical SHA-256 domain digest binding a
// MonotonicProof to the exact evaluated speculative stack.
func StackDomainDigest(stack []StackedTransition) (string, error) {
	digests := make([]string, 0, len(stack))
	for _, tr := range stack {
		d, err := transitionInputDigest(tr)
		if err != nil {
			return "", err
		}
		digests = append(digests, d)
	}
	return receipt.SHA256Canonical(digests)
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
	git              oath.GitPlumbing
	pol              oath.PolicyEngine
	allowedSigners   []oath.SignerIdentity
	activeTrustEpoch oath.Counter
	nowFn            func() time.Time
}

// NewEngine creates a SpeculationEngine using existing locked oath interfaces.
// Call SetTrustConfig or use NewEngineWithConfig before PublishOrdered or
// verified monotonic BisectFailure (both fail closed without allowed signers).
func NewEngine(git oath.GitPlumbing, pol oath.PolicyEngine) (*Engine, error) {
	return NewEngineWithConfig(EngineConfig{
		Git:    git,
		Policy: pol,
	})
}

// NewEngineWithConfig creates a SpeculationEngine with role-scoped allowed signers
// and active trust epoch.
func NewEngineWithConfig(cfg EngineConfig) (*Engine, error) {
	if cfg.Git == nil {
		return nil, errors.New("speculation: GitPlumbing must not be nil")
	}
	if cfg.Policy == nil {
		return nil, errors.New("speculation: PolicyEngine must not be nil")
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	var signers []oath.SignerIdentity
	if len(cfg.AllowedSigners) > 0 {
		signers = append([]oath.SignerIdentity(nil), cfg.AllowedSigners...)
	}
	return &Engine{
		git:              cfg.Git,
		pol:              cfg.Policy,
		allowedSigners:   signers,
		activeTrustEpoch: cfg.ActiveTrustEpoch,
		nowFn:            nowFn,
	}, nil
}

// SetTrustConfig configures allowed signers and active trust epoch on Engine.
func (e *Engine) SetTrustConfig(allowedSigners []oath.SignerIdentity, activeTrustEpoch oath.Counter) {
	if len(allowedSigners) > 0 {
		e.allowedSigners = append([]oath.SignerIdentity(nil), allowedSigners...)
	} else {
		e.allowedSigners = nil
	}
	e.activeTrustEpoch = activeTrustEpoch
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
		// Fail closed: ONLY ordinary and pre_authorized diffs may pass without approval.
		res.Passed = true
		if diffClass.Class != oath.ChangeClassOrdinary && diffClass.Class != oath.ChangeClassPreAuthorized {
			res.Passed = false
			if diffClass.Class == oath.ChangeClassReviewRequired {
				res.ReasonCode = oath.ReasonControlChangeUnapproved
			} else {
				res.ReasonCode = oath.ReasonPolicyViolation
			}
			res.Findings = append(res.Findings, diffClass.ProhibitedFindings...)
			for _, dec := range diffClass.ReviewReasons {
				res.Findings = append(res.Findings, oath.DiagnosticFinding{
					ReasonCode: oath.SafeReasonCode(dec.ReasonCode),
					Path:       dec.ID,
				})
			}
			if len(res.Findings) == 0 {
				res.Findings = append(res.Findings, oath.DiagnosticFinding{
					ReasonCode: res.ReasonCode,
					Path:       tr.ID,
				})
			}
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
// S2 ...), enforcing protected branch refs/heads/*, exact results[i]-to-stack[i]
// binding, exact sole parent CommitParents(C) == [expectedBase], and a mandatory
// DSSE-signed, validated AdmissionReceipt matching targetRef, commits, tree,
// active trust epoch, and non-expired expires_at.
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
	if !strings.HasPrefix(targetRef, "refs/heads/") || !gitplumb.IsValidGitRefName(targetRef) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("target_ref %q must be a valid protected branch ref under refs/heads/", targetRef), false, nil)
	}
	if len(e.allowedSigners) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"publish refused: no allowed signers configured for admission receipt verification", false, nil)
	}
	now := e.nowFn()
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
		if res.ID != tr.ID || res.BaseCommit != tr.BaseCommit || res.CandidateCommit != tr.CandidateCommit {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("results[%d] does not match stack[%d] (%q)", i, i, tr.ID), false, nil)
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

		// Verify commit tree matches signed candidate tree and evaluation result.
		actualTree, err := e.git.CommitTree(ctx, tr.CandidateCommit)
		if err != nil {
			return pub, err
		}
		if res.CandidateTree != actualTree {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("transition %q evaluated tree %s != actual tree %s", tr.ID, res.CandidateTree, actualTree), false, nil)
		}
		if tr.CandidateTree != "" && actualTree != tr.CandidateTree {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("transition %q tree %s != expected %s", tr.ID, actualTree, tr.CandidateTree), false, nil)
		}

		// Enforce exact sole parent: CommitParents(C) == [expectedBase] (R49).
		parents, err := e.git.CommitParents(ctx, tr.CandidateCommit)
		if err != nil {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonInfraFault
			return pub, fmt.Errorf("speculation: commit parents %s: %w", tr.CandidateCommit, err)
		}
		if len(parents) != 1 || parents[0] != expectedBase {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonSpecMismatch
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch,
				fmt.Sprintf("transition %q candidate %s must have exact sole parent %s, got %v", tr.ID, tr.CandidateCommit, expectedBase, parents), false, nil)
		}

		// Mandatory DSSE-signed and validated AdmissionReceipt.
		if tr.ReceiptEnvelope == nil {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonInvalidSignatureOrSchema
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("transition %q missing required DSSE-signed AdmissionReceipt envelope", tr.ID), false, nil)
		}
		stmt, _, err := receipt.VerifyEnvelopeQuorum(
			tr.ReceiptEnvelope,
			oath.SSHSIGNamespaceAdmission,
			e.allowedSigners,
			AllowedAdmissionRoles,
			1,
			now,
		)
		if err != nil {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonInvalidSignatureOrSchema
			return pub, err
		}
		if stmt.PredicateType != oath.PredicateTypeAdmission {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonInvalidSignatureOrSchema
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("transition %q expected predicateType %q, got %q", tr.ID, oath.PredicateTypeAdmission, stmt.PredicateType), false, nil)
		}
		// NEW-P2-02: Bind statement subject sha256 to signed predicate digest.
		predSum := sha256.Sum256(stmt.Predicate)
		predHex := hex.EncodeToString(predSum[:])
		subjectMatched := false
		for _, subj := range stmt.Subject {
			if strings.EqualFold(subj.Digest["sha256"], predHex) {
				subjectMatched = true
				break
			}
		}
		if !subjectMatched {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonInvalidSignatureOrSchema
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("transition %q admission envelope subject sha256 does not bind predicate digest", tr.ID), false, nil)
		}
		rec, err := receipt.ValidateAdmissionReceipt(stmt.Predicate)
		if err != nil {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonInvalidSignatureOrSchema
			return pub, err
		}
		if rec.ExpiresAt == nil {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonInvalidSignatureOrSchema
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("transition %q admission receipt missing expires_at", tr.ID), false, nil)
		}
		if !now.Before(*rec.ExpiresAt) {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("transition %q admission receipt expired", tr.ID), false, nil)
		}
		if e.activeTrustEpoch == 0 || rec.TrustEpoch != e.activeTrustEpoch {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("transition %q receipt trust_epoch %d != active %d", tr.ID, rec.TrustEpoch, e.activeTrustEpoch), false, nil)
		}
		if rec.Status != oath.StatusEligible ||
			rec.TargetRef != targetRef ||
			rec.BaseCommit != tr.BaseCommit ||
			rec.CandidateCommit != tr.CandidateCommit ||
			rec.CandidateTree != actualTree {
			pub.FailedID = tr.ID
			pub.ReasonCode = oath.ReasonAuthoritativeConflict
			return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("transition %q receipt does not match target/commit/tree", tr.ID), false, nil)
		}
		if tr.Receipt != nil {
			envDig, err1 := receipt.SHA256Canonical(rec)
			rawDig, err2 := receipt.SHA256Canonical(tr.Receipt)
			if err1 != nil || err2 != nil || envDig != rawDig {
				pub.FailedID = tr.ID
				pub.ReasonCode = oath.ReasonAuthoritativeConflict
				return pub, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
					fmt.Sprintf("transition %q receipt field does not match signed envelope", tr.ID), false, nil)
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

	if !e.verifyMonotonicProof(proof, stack) {
		// Refuse bisection; perform complete sequential evaluation AND return ErrMonotonicProofRequired.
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
			return out, ErrMonotonicProofRequired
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
		return out, ErrMonotonicProofRequired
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

func (e *Engine) verifyMonotonicProof(proof *MonotonicProof, stack []StackedTransition) bool {
	if !proof.Valid() || len(e.allowedSigners) == 0 {
		return false
	}
	stackDigest, err := StackDomainDigest(stack)
	if err != nil || proof.DomainDigest != stackDigest {
		return false
	}
	proofDigest, err := MonotonicProofDigest(proof)
	if err != nil {
		return false
	}
	now := e.nowFn()
	sigPEM := []byte(proof.SignaturePEM)
	msg := []byte(proofDigest)
	for _, signer := range e.allowedSigners {
		if signer.Revoked {
			continue
		}
		if signer.ValidAfter != nil && now.Before(*signer.ValidAfter) {
			continue
		}
		if signer.ValidBefore != nil && !now.Before(*signer.ValidBefore) {
			continue
		}
		if len(signer.Namespaces) > 0 {
			okNS := false
			for _, ns := range signer.Namespaces {
				if ns == oath.SSHSIGNamespaceSpec {
					okNS = true
					break
				}
			}
			if !okNS {
				continue
			}
		}
		okRole := false
		for _, r := range AllowedProofRoles {
			if signer.Role == r {
				okRole = true
				break
			}
		}
		if !okRole {
			continue
		}
		pub, derivedKeyID, err := receipt.ParseOpenSSHPublicKey(signer.PublicKey)
		if err != nil {
			continue
		}
		if proof.KeyID != "" && proof.KeyID != signer.KeyID && proof.KeyID != derivedKeyID {
			continue
		}
		if receipt.VerifySSHSIG(sigPEM, pub, oath.SSHSIGNamespaceSpec, msg) == nil {
			// Verify AttestedBy matches the verified signer principal when set.
			if proof.AttestedBy == signer.Principal {
				// Also ensure this key is not globally revoked anywhere in allowedSigners.
				revoked := false
				for _, cand := range e.allowedSigners {
					if !cand.Revoked {
						continue
					}
					if _, rID, err := receipt.ParseOpenSSHPublicKey(cand.PublicKey); err == nil && rID == derivedKeyID {
						revoked = true
						break
					}
				}
				if !revoked {
					return true
				}
			}
		}
	}
	return false
}

func transitionInputDigest(tr StackedTransition) (string, error) {
	var policyDigest string
	if tr.Policy != nil {
		d, err := receipt.SHA256Canonical(tr.Policy)
		if err != nil {
			return "", err
		}
		policyDigest = d
	}
	var receiptDigest string
	if tr.Receipt != nil {
		d, err := receipt.SHA256Canonical(tr.Receipt)
		if err != nil {
			return "", err
		}
		receiptDigest = d
	}
	var envelopeDigest string
	if tr.ReceiptEnvelope != nil {
		d, err := receipt.SHA256Canonical(tr.ReceiptEnvelope)
		if err != nil {
			return "", err
		}
		envelopeDigest = d
	}
	return receipt.SHA256Canonical(struct {
		ID                  string               `json:"id"`
		BaseCommit          string               `json:"base_commit"`
		CandidateCommit     string               `json:"candidate_commit"`
		CandidateTree       string               `json:"candidate_tree,omitempty"`
		PolicyDigest        string               `json:"policy_digest,omitempty"`
		ReceiptDigest       string               `json:"receipt_digest,omitempty"`
		EnvelopeDigest      string               `json:"envelope_digest,omitempty"`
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
		PolicyDigest:        policyDigest,
		ReceiptDigest:       receiptDigest,
		EnvelopeDigest:      envelopeDigest,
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
