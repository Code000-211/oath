package publish

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

// QualificationResult reports whether a target ref is qualified for enforced
// exact-C publication (ModeEnforced / B2) or must stay in observation (ModeObserve / B1).
type QualificationResult struct {
	TargetRef       string                `json:"target_ref"`
	RecommendedMode oath.DeploymentMode   `json:"recommended_mode"`
	Qualified       bool                  `json:"qualified"`
	Probe           *oath.CapabilityProbe `json:"probe,omitempty"`
	Blockers        []string              `json:"blockers,omitempty"`
	ReasonCode      string                `json:"reason_code"`
}

// PublishResult describes the outcome of a conditional B -> C publication attempt.
type PublishResult struct {
	Status         oath.GateStatus `json:"status"`
	ReasonCode     string          `json:"reason_code"`
	TargetRef      string          `json:"target_ref"`
	BaseCommit     string          `json:"base_commit"`
	Candidate      string          `json:"candidate_commit"`
	ReceiptDigest  string          `json:"receipt_digest"`
	BindingCreated bool            `json:"binding_created"`
	Landed         bool            `json:"landed"`
	Retryable      bool            `json:"retryable"`
}

// ReconcileState enumerates crash-recovery outcomes (R50).
type ReconcileState string

const (
	ReconcileLanded              ReconcileState = "landed"
	ReconcileRetryableAfterReval ReconcileState = "retryable_after_revalidation"
	ReconcileHaltInconsistent    ReconcileState = "halt_for_reconciliation"
)

// ReconcileOutcome describes the result of reconciling after a lost response or crash.
type ReconcileOutcome struct {
	State          ReconcileState  `json:"state"`
	Status         oath.GateStatus `json:"status"`
	ReasonCode     string          `json:"reason_code"`
	TargetRef      string          `json:"target_ref"`
	CurrentHead    string          `json:"current_head"`
	BindingMatched bool            `json:"binding_matched"`
	Detail         string          `json:"detail"`
}

// Publisher enforces setup qualification, write-once receipt binding,
// conditional exact-C ref updates, crash reconciliation, and administrative
// recovery (R48-R51).
type Publisher struct {
	git   oath.GitPlumbing
	store *BindingStore

	pubMu sync.Mutex // serializes PublishTransition against AdminRecover/Resume (P1-11)

	mu         sync.RWMutex
	suspended  bool
	trustEpoch oath.Counter
}

// NewPublisher constructs a Publisher over git plumbing and a durable BindingStore.
func NewPublisher(git oath.GitPlumbing, store *BindingStore, initialTrustEpoch oath.Counter) *Publisher {
	return &Publisher{
		git:        git,
		store:      store,
		trustEpoch: initialTrustEpoch,
	}
}

// TrustEpoch returns the publisher's current active trust epoch.
func (p *Publisher) TrustEpoch() oath.Counter {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.trustEpoch
}

// IsSuspended reports whether publication is suspended pending administrative recovery.
func (p *Publisher) IsSuspended() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.suspended
}

// AdminRecover suspends publication and strictly advances the trust epoch,
// invalidating all open grants minted under prior epochs until restored (R51).
// Acquires pubMu so it cannot race with an in-flight PublishTransition (P1-11).
func (p *Publisher) AdminRecover(newTrustEpoch oath.Counter) oath.Counter {
	p.pubMu.Lock()
	defer p.pubMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.suspended = true
	if newTrustEpoch > p.trustEpoch {
		p.trustEpoch = newTrustEpoch
	} else {
		p.trustEpoch++
	}
	return p.trustEpoch
}

// Resume lifts the administrative suspension while keeping the bumped trust epoch.
func (p *Publisher) Resume() {
	p.pubMu.Lock()
	defer p.pubMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.suspended = false
}

// QualifySetup verifies real Git capabilities, authoritative writer identity,
// absence of competing write/rewind/delete/recreate paths, and sole-parent
// exact-C enforceability (R49). Returns ModeObserve (B1) if any condition fails.
func (p *Publisher) QualifySetup(ctx context.Context, targetRef string, competingPaths []string, writerVerified bool) (*QualificationResult, error) {
	res := &QualificationResult{
		TargetRef:       targetRef,
		RecommendedMode: oath.ModeObserve,
		Qualified:       false,
		ReasonCode:      oath.ReasonOK,
	}

	if !writerVerified {
		res.Blockers = append(res.Blockers, "authoritative publisher writer identity is not verified")
		res.ReasonCode = oath.ReasonWriterNotQualified
	}
	if len(competingPaths) > 0 {
		for _, cp := range competingPaths {
			res.Blockers = append(res.Blockers, fmt.Sprintf("competing write path not blocked: %s", cp))
		}
		res.ReasonCode = oath.ReasonCompetingWritePath
	}

	if p.git == nil {
		res.Blockers = append(res.Blockers, "git plumbing unavailable")
		if res.ReasonCode == oath.ReasonOK {
			res.ReasonCode = oath.ReasonInfraFault
		}
		return res, oath.NewGateError(oath.StatusInconclusive, res.ReasonCode, "git plumbing is nil", false, nil)
	}

	probe, err := p.git.ProbeCapabilities(ctx, targetRef)
	if err != nil {
		res.Blockers = append(res.Blockers, fmt.Sprintf("capability probe failed: %v", err))
		if res.ReasonCode == oath.ReasonOK {
			res.ReasonCode = oath.ReasonInfraFault
		}
		return res, oath.NewGateError(oath.StatusInconclusive, res.ReasonCode, "probe capabilities", true, err)
	}
	res.Probe = probe

	if !probe.GitMeetsMinimum {
		res.Blockers = append(res.Blockers, fmt.Sprintf("git version %q does not meet >= 2.38 minimum", probe.GitVersion))
		if res.ReasonCode == oath.ReasonOK {
			res.ReasonCode = oath.ReasonWriterNotQualified
		}
	}
	if !probe.SoleParentEnforceable {
		res.Blockers = append(res.Blockers, "sole-parent exact-C conditional transition is not enforceable")
		if res.ReasonCode == oath.ReasonOK {
			res.ReasonCode = oath.ReasonWriterNotQualified
		}
	}
	if len(probe.CompetingWritePaths) > 0 {
		for _, cp := range probe.CompetingWritePaths {
			res.Blockers = append(res.Blockers, fmt.Sprintf("probe detected competing write path: %s", cp))
		}
		res.ReasonCode = oath.ReasonCompetingWritePath
	}
	if len(probe.Blockers) > 0 {
		res.Blockers = append(res.Blockers, probe.Blockers...)
		if res.ReasonCode == oath.ReasonOK {
			res.ReasonCode = oath.ReasonWriterNotQualified
		}
	}

	if len(res.Blockers) == 0 {
		res.RecommendedMode = oath.ModeEnforced
		res.Qualified = true
		res.ReasonCode = oath.ReasonOK
	}
	return res, nil
}

// PublishTransition validates expiry, trust epoch, live authoritative view,
// live head == B, exact sole parent CommitParents(C) == [B], binds the eligible
// receipt write-once, and executes ConditionalUpdateRef(targetRef, C, B).
func (p *Publisher) PublishTransition(
	ctx context.Context,
	targetRef string,
	receipt *oath.AdmissionReceipt,
	receiptDigest string,
	liveView oath.AuthoritativeView,
	trustEpoch oath.Counter,
	now time.Time,
) (*PublishResult, error) {
	// Never skip expiry checks when now is zero (P1-12).
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Hold dedicated publication mutex across suspended/trustEpoch check,
	// BindEligible, and ConditionalUpdateRef so AdminRecover cannot race (P1-11).
	p.pubMu.Lock()
	defer p.pubMu.Unlock()

	p.mu.RLock()
	suspended := p.suspended
	activeEpoch := p.trustEpoch
	p.mu.RUnlock()

	res := &PublishResult{
		TargetRef:     targetRef,
		ReceiptDigest: receiptDigest,
	}
	if receipt != nil {
		res.BaseCommit = receipt.BaseCommit
		res.Candidate = receipt.CandidateCommit
	}

	if suspended {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonWriterNotQualified
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonWriterNotQualified, "publication is suspended pending administrative recovery", false, nil)
	}
	if p.git == nil || p.store == nil {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonInfraFault
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "publisher dependencies not configured", false, nil)
	}
	// Validate full AdmissionReceipt completeness and canonical SHA-256 digest (P0-14).
	if err := validateEligibleReceipt(receipt, receiptDigest); err != nil {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonInvalidSignatureOrSchema
		var ge *oath.GateError
		if errors.As(err, &ge) {
			res.Status = ge.Status
			res.ReasonCode = ge.ReasonCode
			res.Retryable = ge.Retryable
		}
		return res, err
	}
	if receipt.TargetRef != targetRef {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonObservableInputsMismatch
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, fmt.Sprintf("receipt target_ref %q does not match %q", receipt.TargetRef, targetRef), false, nil)
	}

	// Deadline / expiry check (R51, P1-12).
	if receipt.ExpiresAt != nil && !now.Before(*receipt.ExpiresAt) {
		res.Status = oath.StatusFailed
		res.ReasonCode = oath.ReasonWaiverExpired
		return res, oath.NewGateError(oath.StatusFailed, oath.ReasonWaiverExpired, "admission receipt has expired", false, nil)
	}

	// Trust epoch check (R51).
	if trustEpoch != activeEpoch || receipt.TrustEpoch != activeEpoch {
		res.Status = oath.StatusStale
		res.ReasonCode = oath.ReasonAssignmentAdvanced
		return res, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonAssignmentAdvanced,
			fmt.Sprintf("trust epoch mismatch (active=%d, caller=%d, receipt=%d)", activeEpoch, trustEpoch, receipt.TrustEpoch),
			false,
			nil,
		)
	}

	// Authoritative view consistency check (R42).
	if liveView.ViewDigest == "" || liveView.ViewDigest != receipt.View.ViewDigest {
		reason := oath.ReasonAssignmentAdvanced
		if liveView.BaseCommit != "" && liveView.BaseCommit != receipt.BaseCommit {
			reason = oath.ReasonHeadAdvanced
		}
		res.Status = oath.StatusStale
		res.ReasonCode = reason
		res.Retryable = true
		return res, oath.NewGateError(oath.StatusStale, reason, "live authoritative view differs from receipt view", true, nil)
	}

	// Live head == B check (R48).
	head, err := p.git.RevParse(ctx, targetRef)
	if err != nil {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonInfraFault
		res.Retryable = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "resolve target ref head", true, err)
	}
	if head != receipt.BaseCommit {
		res.Status = oath.StatusStale
		res.ReasonCode = oath.ReasonHeadAdvanced
		res.Retryable = true
		return res, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonHeadAdvanced,
			fmt.Sprintf("target ref head %s advanced past base %s", head, receipt.BaseCommit),
			true,
			nil,
		)
	}

	// Verify candidate commit tree matches receipt.CandidateTree (P0-14).
	actualTree, err := p.git.CommitTree(ctx, receipt.CandidateCommit)
	if err != nil {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonInfraFault
		res.Retryable = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "read candidate commit tree", true, err)
	}
	if actualTree != receipt.CandidateTree {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonObservableInputsMismatch
		return res, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonObservableInputsMismatch,
			fmt.Sprintf("candidate commit tree %s does not match receipt candidate_tree %s", actualTree, receipt.CandidateTree),
			false,
			nil,
		)
	}

	// Exact sole parent CommitParents(C) == [B] check (R49).
	parents, err := p.git.CommitParents(ctx, receipt.CandidateCommit)
	if err != nil {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonInfraFault
		res.Retryable = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "read candidate commit parents", true, err)
	}
	if len(parents) != 1 || parents[0] != receipt.BaseCommit {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonSpecMismatch
		return res, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonSpecMismatch,
			fmt.Sprintf("candidate %s must have exact sole parent %s, got %v", receipt.CandidateCommit, receipt.BaseCommit, parents),
			false,
			nil,
		)
	}

	// Phase 1 of unified 2-phase one-use waiver lifecycle (R47, R50):
	// Atomically bind write-once slot and exclusively reserve waivers under cross-process Flock
	// BEFORE updating the target ref (not consumed until transition landing is confirmed).
	key := oath.ReceiptBindingKey{
		ProjectID:       receipt.ProjectID,
		TargetRef:       targetRef,
		BaseCommit:      receipt.BaseCommit,
		CandidateCommit: receipt.CandidateCommit,
	}
	_, created, err := p.store.ReserveBindingAndWaivers(key, receipt, receiptDigest, receipt.WaiverRefs)
	if err != nil {
		res.Status = oath.StatusPolicyViolation
		res.ReasonCode = oath.ReasonReceiptAlreadyBound
		var ge *oath.GateError
		if errors.As(err, &ge) {
			res.Status = ge.Status
			res.ReasonCode = ge.ReasonCode
			res.Retryable = ge.Retryable
		}
		return res, err
	}
	res.BindingCreated = created

	// Conditional forward-only update B -> C (R49, R50).
	if err := p.git.ConditionalUpdateRef(ctx, targetRef, receipt.CandidateCommit, receipt.BaseCommit); err != nil {
		// Re-check live head to distinguish landed/lost-response vs proven non-landed vs ambiguous state (P1-3, P2-3).
		if postHead, revErr := p.git.RevParse(ctx, targetRef); revErr == nil {
			if postHead == receipt.CandidateCommit {
				// Lost response where C actually landed: durably commit waivers consumed!
				if cErr := p.store.CommitWaiversConsumed(key, receiptDigest, receipt.WaiverRefs); cErr != nil {
					res.Status = oath.StatusInconclusive
					res.ReasonCode = oath.ReasonInfraFault
					res.Landed = true
					res.Retryable = true
					return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "transition landed but failed to persist waiver consumption; run crash reconciliation", true, cErr)
				}
				res.Status = oath.StatusLanded
				res.ReasonCode = oath.ReasonOK
				res.Landed = true
				return res, nil
			}
			if postHead == receipt.BaseCommit {
				// Proven NOT landed (ref is still at B): safe to release in-flight reservation.
				_ = p.store.ReleaseWaiverReservations(key, receiptDigest, receipt.WaiverRefs)
				res.Status = oath.StatusInconclusive
				res.ReasonCode = oath.ReasonInfraFault
				res.Retryable = true
				return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "conditional ref update failed while ref remained at base", true, err)
			}
			// Head moved to some other commit; check ancestry before deciding commit vs release!
			isAnc, ancErr := p.git.IsAncestor(ctx, receipt.CandidateCommit, postHead)
			if ancErr == nil && isAnc {
				if cErr := p.store.CommitWaiversConsumed(key, receiptDigest, receipt.WaiverRefs); cErr != nil {
					res.Status = oath.StatusInconclusive
					res.ReasonCode = oath.ReasonInfraFault
					res.Landed = true
					res.Retryable = true
					return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "transition landed (ancestor of head) but failed to persist waiver consumption; run crash reconciliation", true, cErr)
				}
				res.Status = oath.StatusLanded
				res.ReasonCode = oath.ReasonOK
				res.Landed = true
				return res, nil
			}
			if ancErr == nil && !isAnc {
				// Proven NOT landed (moved to an unrelated commit): release in-flight reservations cleanly.
				_ = p.store.ReleaseWaiverReservations(key, receiptDigest, receipt.WaiverRefs)
				res.Status = oath.StatusStale
				res.ReasonCode = oath.ReasonHeadAdvanced
				res.Retryable = true
				return res, oath.NewGateError(oath.StatusStale, oath.ReasonHeadAdvanced, "target ref moved during conditional update; run crash reconciliation", true, err)
			}
			// ancErr != nil: ambiguous state — keep reservation in-flight until crash reconciliation!
		}
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonInfraFault
		res.Retryable = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "conditional ref update outcome ambiguous; run crash reconciliation", true, err)
	}

	// Phase 2a: Durably commit reserved waivers as consumed strictly upon confirmed publication (R47).
	if err := p.store.CommitWaiversConsumed(key, receiptDigest, receipt.WaiverRefs); err != nil {
		res.Status = oath.StatusInconclusive
		res.ReasonCode = oath.ReasonInfraFault
		res.Retryable = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "commit waivers consumed after publish", true, err)
	}

	res.Status = oath.StatusLanded
	res.ReasonCode = oath.ReasonOK
	res.Landed = true
	return res, nil
}

// ReconcileAfterCrash handles lost-response recovery (R50):
//   - If C is at or an ancestor of targetRef with sole parent B and matching bound
//     receipt digest, returns ReconcileLanded (even after later merges).
//   - If targetRef is still at B and binding is valid, returns ReconcileRetryableAfterReval.
//   - Otherwise halts for trusted reconciliation.
func (p *Publisher) ReconcileAfterCrash(
	ctx context.Context,
	targetRef string,
	key oath.ReceiptBindingKey,
	expectedReceiptDigest string,
) (*ReconcileOutcome, error) {
	out := &ReconcileOutcome{
		State:      ReconcileHaltInconsistent,
		Status:     oath.StatusInconclusive,
		ReasonCode: oath.ReasonAuthoritativeConflict,
		TargetRef:  targetRef,
	}

	if p.git == nil || p.store == nil {
		out.ReasonCode = oath.ReasonInfraFault
		out.Detail = "publisher dependencies not configured"
		return out, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, out.Detail, false, nil)
	}
	if key.TargetRef != targetRef {
		out.Status = oath.StatusPolicyViolation
		out.ReasonCode = oath.ReasonObservableInputsMismatch
		out.Detail = fmt.Sprintf("binding target_ref %q does not match %q", key.TargetRef, targetRef)
		return out, nil
	}

	binding, ok := p.store.LookupBinding(key)
	if !ok {
		out.ReasonCode = oath.ReasonAssignmentMissing
		out.Detail = "no write-once eligible receipt binding found for transition"
		return out, nil
	}
	if expectedReceiptDigest == "" || binding.ReceiptDigest != expectedReceiptDigest {
		out.Status = oath.StatusPolicyViolation
		out.ReasonCode = oath.ReasonReceiptAlreadyBound
		out.Detail = fmt.Sprintf("bound receipt digest %q does not match expected %q", binding.ReceiptDigest, expectedReceiptDigest)
		return out, nil
	}
	out.BindingMatched = true

	head, err := p.git.RevParse(ctx, targetRef)
	if err != nil {
		out.ReasonCode = oath.ReasonInfraFault
		out.Detail = fmt.Sprintf("failed to read target ref head: %v", err)
		return out, err
	}
	out.CurrentHead = head

	parents, err := p.git.CommitParents(ctx, key.CandidateCommit)
	if err != nil {
		out.ReasonCode = oath.ReasonInfraFault
		out.Detail = fmt.Sprintf("failed to read candidate commit parents: %v", err)
		return out, err
	}
	if len(parents) != 1 || parents[0] != key.BaseCommit {
		out.Status = oath.StatusPolicyViolation
		out.ReasonCode = oath.ReasonSpecMismatch
		out.Detail = fmt.Sprintf("candidate %s does not have exact sole parent %s", key.CandidateCommit, key.BaseCommit)
		return out, nil
	}

	if head == key.CandidateCommit {
		if cErr := p.store.CommitWaiversConsumed(key, binding.ReceiptDigest, binding.Receipt.WaiverRefs); cErr != nil {
			out.ReasonCode = oath.ReasonInfraFault
			out.Detail = fmt.Sprintf("candidate landed at head but failed to commit waiver consumption: %v", cErr)
			return out, cErr
		}
		out.State = ReconcileLanded
		out.Status = oath.StatusLanded
		out.ReasonCode = oath.ReasonOK
		out.Detail = "candidate commit is currently at target ref head with matching bound receipt"
		return out, nil
	}

	isAnc, err := p.git.IsAncestor(ctx, key.CandidateCommit, head)
	if err != nil {
		out.ReasonCode = oath.ReasonInfraFault
		out.Detail = fmt.Sprintf("failed to check ancestry of candidate commit: %v", err)
		return out, err
	}
	if isAnc {
		if cErr := p.store.CommitWaiversConsumed(key, binding.ReceiptDigest, binding.Receipt.WaiverRefs); cErr != nil {
			out.ReasonCode = oath.ReasonInfraFault
			out.Detail = fmt.Sprintf("candidate landed as ancestor of head but failed to commit waiver consumption: %v", cErr)
			return out, cErr
		}
		out.State = ReconcileLanded
		out.Status = oath.StatusLanded
		out.ReasonCode = oath.ReasonOK
		out.Detail = "candidate commit is an ancestor of target ref head with matching bound receipt"
		return out, nil
	}

	if head == key.BaseCommit {
		out.State = ReconcileRetryableAfterReval
		out.Status = oath.StatusInconclusive
		out.ReasonCode = oath.ReasonOK
		out.Detail = "target ref is still at base commit with valid binding; retry only after revalidation"
		return out, nil
	}

	out.State = ReconcileHaltInconsistent
	out.Status = oath.StatusStale
	out.ReasonCode = oath.ReasonHeadAdvanced
	out.Detail = fmt.Sprintf("target ref head %s diverged from both base %s and candidate %s", head, key.BaseCommit, key.CandidateCommit)
	return out, nil
}
