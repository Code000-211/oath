package micropi

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
	formaldesign "github.com/Code000-211/oath/profiles/formal-design"
)

// SchemaVersionSession identifies persisted FormalWorkflowSession snapshots.
const SchemaVersionSession = "oath.micropi-session/v1"

// ApprovalGap describes one blocking pre-approval check gap (R06/R16 Freeze-Review §4).
type ApprovalGap struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	ReasonCode string `json:"reason_code"`
	Detail     string `json:"detail"`
}

// BoundAnswer represents a backtranslation, solver, or dialog answer strictly bound to
// (ObjectiveID, GraphID, Revision, DependentDigest) (R54).
type BoundAnswer struct {
	ObjectiveID     string `json:"objective_id"`
	GraphID         string `json:"graph_id"`
	Revision        string `json:"revision"`
	DependentDigest string `json:"dependent_digest"`
	Kind            string `json:"kind"` // "backtranslation" | "solver" | "dialog"
	Payload         string `json:"payload"`
}

// FormalWorkflowSession tracks formal-design workflow state across edits, reloads,
// resumes, delegations, and mode switches (R53, R54, Freeze-Review §4).
type FormalWorkflowSession struct {
	SchemaVersion           string              `json:"schema_version"`
	ObjectiveID             string              `json:"objective_id"`
	GraphID                 string              `json:"graph_id"`
	FormalDesignOrigin      bool                `json:"formal_design_origin"`
	FrozenRevision          string              `json:"frozen_revision"`
	FrozenDependentDigest   string              `json:"frozen_dependent_digest"`
	DraftRevision           string              `json:"draft_revision"`
	DraftDependentDigest    string              `json:"draft_dependent_digest"`
	AutoVerifyTriggeredRev  string              `json:"auto_verify_triggered_rev,omitempty"`
	VerificationActive      bool                `json:"verification_active"`
	ActiveGraph             *spec.ContractGraph `json:"active_graph"`
	DraftGraph              *spec.ContractGraph `json:"draft_graph,omitempty"`
	DelegatedPeer           string              `json:"delegated_peer,omitempty"`
	ExecutionMode           string              `json:"execution_mode,omitempty"`
	LastStoredEvalRevision  string              `json:"last_stored_eval_revision,omitempty"`
	LastStoredEvalPassed    bool                `json:"last_stored_eval_passed"`
	LastStoredEvalStale     bool                `json:"last_stored_eval_stale"`
	OptionalAuditorEnabled  bool                `json:"optional_auditor_enabled"`
	MicroPiPresent          bool                `json:"micropi_present"`
	ApprovalGaps            []ApprovalGap       `json:"approval_gaps,omitempty"`
	AcceptedAnswers         []BoundAnswer       `json:"accepted_answers,omitempty"`
}

// NewFormalWorkflowSession starts a fresh session bound to graph's initial revision.
func NewFormalWorkflowSession(objectiveID, graphID string, formalDesignOrigin bool, graph *spec.ContractGraph) (*FormalWorkflowSession, error) {
	if strings.TrimSpace(objectiveID) == "" || strings.TrimSpace(graphID) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "objective_id and graph_id must not be empty", false, nil)
	}
	if err := spec.ValidateGraph(graph); err != nil {
		return nil, err
	}
	digest, err := spec.ComputeGraphDigest(graph)
	if err != nil {
		return nil, err
	}
	return &FormalWorkflowSession{
		SchemaVersion:          SchemaVersionSession,
		ObjectiveID:            objectiveID,
		GraphID:                graphID,
		FormalDesignOrigin:     formalDesignOrigin,
		FrozenRevision:         graph.Revision,
		FrozenDependentDigest:  digest,
		DraftRevision:          graph.Revision,
		DraftDependentDigest:   digest,
		ActiveGraph:            cloneGraph(graph),
		DraftGraph:             cloneGraph(graph),
		ExecutionMode:          "default",
		OptionalAuditorEnabled: true,
		MicroPiPresent:         true,
	}, nil
}

// StartNewObjective spawns a completely separate fresh graph and session (R53).
func (s *FormalWorkflowSession) StartNewObjective(newObjectiveID, newGraphID string, newGraph *spec.ContractGraph) (*FormalWorkflowSession, error) {
	if s != nil && (newObjectiveID == s.ObjectiveID || newGraphID == s.GraphID) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "new objective must use distinct objective_id and graph_id", false, nil)
	}
	return NewFormalWorkflowSession(newObjectiveID, newGraphID, true, newGraph)
}

// ReviseFreeText applies a user free-text edit as a new DraftRevision while preserving
// FormalDesignOrigin and FrozenRevision immutably (R53, R54).
func (s *FormalWorkflowSession) ReviseFreeText(newDraft *spec.ContractGraph) error {
	if err := spec.ValidateGraph(newDraft); err != nil {
		return err
	}
	if newDraft.GraphID != s.GraphID {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "free-text revision must stay within the same graph_id (use StartNewObjective for a new objective)", false, nil)
	}
	digest, err := spec.ComputeGraphDigest(newDraft)
	if err != nil {
		return err
	}
	if newDraft.Revision == s.DraftRevision && digest != s.DraftDependentDigest {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "revised draft content requires a distinct revision identifier", false, nil)
	}
	s.DraftRevision = newDraft.Revision
	s.DraftDependentDigest = digest
	s.DraftGraph = cloneGraph(newDraft)
	if s.LastStoredEvalRevision != "" && s.LastStoredEvalRevision != s.DraftRevision {
		s.LastStoredEvalStale = true
	}
	// FrozenRevision, FrozenDependentDigest, ActiveGraph, FormalDesignOrigin remain UNCHANGED.
	return nil
}

// Resume preserves FormalDesignOrigin, FrozenRevision, and AutoVerifyTriggeredRev (R53).
func (s *FormalWorkflowSession) Resume() {
	// Intentionally preserves origin, frozen revision, and auto-verify trigger state.
}

// Delegate assigns a peer while preserving FormalDesignOrigin, FrozenRevision, and AutoVerifyTriggeredRev (R53).
func (s *FormalWorkflowSession) Delegate(peer string) {
	s.DelegatedPeer = strings.TrimSpace(peer)
}

// SwitchMode changes local execution mode without altering FormalDesignOrigin, FrozenRevision, or protected obligations (R53).
func (s *FormalWorkflowSession) SwitchMode(mode string) {
	s.ExecutionMode = strings.TrimSpace(mode)
}

// TriggerPostImplVerify triggers automatic post-implementation verification at most once
// per active revision (R53).
func (s *FormalWorkflowSession) TriggerPostImplVerify() (bool, error) {
	activeRev := s.DraftRevision
	if activeRev == "" {
		activeRev = s.FrozenRevision
	}
	if activeRev == "" {
		return false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "no active revision to verify", false, nil)
	}
	if s.AutoVerifyTriggeredRev == activeRev {
		return false, nil
	}
	s.AutoVerifyTriggeredRev = activeRev
	s.VerificationActive = true
	return true, nil
}

// CompleteVerification ends the active verification lock on FrozenRevision without mutating it.
func (s *FormalWorkflowSession) CompleteVerification() {
	s.VerificationActive = false
}

// RecordStoredEvaluation stores the latest local evaluation projection for the given revision.
func (s *FormalWorkflowSession) RecordStoredEvaluation(revision string, passed bool, gaps []ApprovalGap) {
	s.LastStoredEvalRevision = revision
	s.LastStoredEvalPassed = passed
	s.LastStoredEvalStale = (revision != s.FrozenRevision || revision != s.DraftRevision)
	s.ApprovalGaps = append([]ApprovalGap(nil), gaps...)
}

// FreezeDraftForApproval explicitly promotes the current DraftGraph to FrozenRevision/ActiveGraph
// so a plan can become approvable again after ReviseFreeText (P1-15).
// Strictly gated on !s.VerificationActive, valid draft graph digest, and a passing stored
// evaluation bound to s.DraftRevision with zero approval gaps.
func (s *FormalWorkflowSession) FreezeDraftForApproval() error {
	if s.VerificationActive {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "cannot freeze draft while verification is active", false, nil)
	}
	if s.DraftGraph == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "no draft graph available to freeze", false, nil)
	}
	if err := spec.ValidateGraph(s.DraftGraph); err != nil {
		return err
	}
	if s.DraftGraph.GraphID != s.GraphID {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "draft graph_id does not match session graph_id", false, nil)
	}
	if s.DraftGraph.Revision != s.DraftRevision {
		return oath.NewGateError(oath.StatusStale, oath.ReasonSpecAdvanced, "draft graph revision does not match session draft_revision", false, nil)
	}
	digest, err := spec.ComputeGraphDigest(s.DraftGraph)
	if err != nil {
		return err
	}
	if digest != s.DraftDependentDigest {
		return oath.NewGateError(oath.StatusStale, oath.ReasonObservableInputsMismatch, "draft graph digest mismatch against draft_dependent_digest", false, nil)
	}
	if s.LastStoredEvalRevision != s.DraftRevision || !s.LastStoredEvalPassed || len(s.ApprovalGaps) > 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonIncompleteExecution, "draft requires a passing stored evaluation for draft_revision with zero approval gaps before freezing", false, nil)
	}
	s.FrozenRevision = s.DraftRevision
	s.FrozenDependentDigest = digest
	s.ActiveGraph = cloneGraph(s.DraftGraph)
	s.LastStoredEvalStale = false
	return nil
}

// PromoteDraft is an alias for FreezeDraftForApproval.
func (s *FormalWorkflowSession) PromoteDraft() error {
	return s.FreezeDraftForApproval()
}

// SubmitBoundAnswer strictly validates (ObjectiveID, GraphID, Revision, DependentDigest)
// so a late backtranslation, solver, or dialog answer for draft A can NEVER bind to draft B (R54).
func (s *FormalWorkflowSession) SubmitBoundAnswer(ans BoundAnswer) error {
	if ans.ObjectiveID != s.ObjectiveID {
		return oath.NewGateError(oath.StatusStale, oath.ReasonAssignmentAdvanced, fmt.Sprintf("answer objective_id %q != session %q", ans.ObjectiveID, s.ObjectiveID), false, nil)
	}
	if ans.GraphID != s.GraphID {
		return oath.NewGateError(oath.StatusStale, oath.ReasonSpecAdvanced, fmt.Sprintf("answer graph_id %q != session %q", ans.GraphID, s.GraphID), false, nil)
	}
	expectedRev := s.DraftRevision
	expectedDigest := s.DraftDependentDigest
	if s.VerificationActive {
		expectedRev = s.FrozenRevision
		expectedDigest = s.FrozenDependentDigest
	}
	if ans.Revision != expectedRev {
		return oath.NewGateError(oath.StatusStale, oath.ReasonSpecAdvanced, fmt.Sprintf("late answer revision %q rejected (expected %q)", ans.Revision, expectedRev), false, nil)
	}
	if ans.DependentDigest == "" || ans.DependentDigest != expectedDigest {
		return oath.NewGateError(oath.StatusStale, oath.ReasonObservableInputsMismatch, fmt.Sprintf("late answer dependent_digest %q rejected (expected %q)", ans.DependentDigest, expectedDigest), false, nil)
	}
	switch ans.Kind {
	case "backtranslation", "solver", "dialog":
	default:
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unknown bound answer kind %q", ans.Kind), false, nil)
	}
	s.AcceptedAnswers = append(s.AcceptedAnswers, ans)
	return nil
}

// CanApprovePlan enforces R54 (missing UI grants zero approval) and Freeze-Review §4
// R06/R16 (plan approval stays blocked whenever stored evaluation is missing or stale).
func (s *FormalWorkflowSession) CanApprovePlan(uiAvailable bool) (bool, []ApprovalGap) {
	var gaps []ApprovalGap
	if !uiAvailable {
		gaps = append(gaps, ApprovalGap{
			ID:         "ui_missing",
			Kind:       "ui",
			ReasonCode: oath.ReasonIncompleteExecution,
			Detail:     "missing UI grants zero plan approval",
		})
	}
	if s.LastStoredEvalRevision == "" {
		gaps = append(gaps, ApprovalGap{
			ID:         "stored_eval_missing",
			Kind:       "pre_approval_eval",
			ReasonCode: oath.ReasonIncompleteExecution,
			Detail:     "stored pre-approval evaluation is missing",
		})
	} else if s.LastStoredEvalRevision != s.FrozenRevision || s.LastStoredEvalRevision != s.DraftRevision || s.LastStoredEvalStale {
		gaps = append(gaps, ApprovalGap{
			ID:         "stored_eval_stale",
			Kind:       "pre_approval_eval",
			ReasonCode: oath.ReasonSpecAdvanced,
			Detail:     fmt.Sprintf("stored evaluation revision %q is stale (frozen=%q, draft=%q)", s.LastStoredEvalRevision, s.FrozenRevision, s.DraftRevision),
		})
	} else if !s.LastStoredEvalPassed {
		gaps = append(gaps, ApprovalGap{
			ID:         "stored_eval_failed",
			Kind:       "pre_approval_eval",
			ReasonCode: oath.ReasonRequiredCaseMissing,
			Detail:     "stored pre-approval evaluation did not pass",
		})
	}
	gaps = append(gaps, s.ApprovalGaps...)
	return len(gaps) == 0, gaps
}

// EffectiveProtectedObligations guarantees disabling the optional auditor or removing µPi
// leaves protected obligations 100% unchanged (R54).
func (s *FormalWorkflowSession) EffectiveProtectedObligations(base []formaldesign.DerivedObligation) []formaldesign.DerivedObligation {
	out := make([]formaldesign.DerivedObligation, len(base))
	for i, ob := range base {
		cp := ob
		cp.TransitiveDeps = append([]string(nil), ob.TransitiveDeps...)
		cp.RequiredCases = append([]string(nil), ob.RequiredCases...)
		cp.RequiredCategories = append([]string(nil), ob.RequiredCategories...)
		cp.NonFormalChildren = append([]string(nil), ob.NonFormalChildren...)
		out[i] = cp
	}
	return out
}

// SaveAtomic persists the session atomically via temp file + fsync + rename under Flock.
func (s *FormalWorkflowSession) SaveAtomic(path string) error {
	if err := rejectSymlink(path); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		return err
	}
	return atomicWriteFileFlocked(path, canon)
}

// ReloadSession loads and strictly validates a persisted FormalWorkflowSession,
// verifying graph digests and preserving FormalDesignOrigin, FrozenRevision, and
// AutoVerifyTriggeredRev (R53, P1-15).
func ReloadSession(path string) (*FormalWorkflowSession, error) {
	if err := rejectSymlinkWithAncestors(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s FormalWorkflowSession
	if err := receipt.DecodeStrictJSON(raw, &s); err != nil {
		return nil, err
	}
	if s.SchemaVersion != SchemaVersionSession {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid session schema_version %q", s.SchemaVersion), false, nil)
	}
	if s.ActiveGraph == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "reloaded session missing active_graph", false, nil)
	}
	if err := spec.ValidateGraph(s.ActiveGraph); err != nil {
		return nil, err
	}
	activeDigest, err := spec.ComputeGraphDigest(s.ActiveGraph)
	if err != nil {
		return nil, err
	}
	if s.ActiveGraph.GraphID != s.GraphID {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, fmt.Sprintf("reloaded active_graph graph_id %q != session graph_id %q", s.ActiveGraph.GraphID, s.GraphID), false, nil)
	}
	if s.ActiveGraph.Revision != s.FrozenRevision {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, fmt.Sprintf("reloaded active_graph revision %q != frozen_revision %q", s.ActiveGraph.Revision, s.FrozenRevision), false, nil)
	}
	if activeDigest != s.FrozenDependentDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, "reloaded active_graph digest does not match frozen_dependent_digest", false, nil)
	}
	if s.DraftGraph == nil && strings.TrimSpace(s.DraftRevision) != "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, "reloaded session has draft_revision set without draft_graph", false, nil)
	}
	if s.DraftGraph != nil {
		if err := spec.ValidateGraph(s.DraftGraph); err != nil {
			return nil, err
		}
		if s.DraftGraph.GraphID != s.GraphID {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, fmt.Sprintf("reloaded draft_graph graph_id %q != session graph_id %q", s.DraftGraph.GraphID, s.GraphID), false, nil)
		}
		draftDigest, err := spec.ComputeGraphDigest(s.DraftGraph)
		if err != nil {
			return nil, err
		}
		if s.DraftGraph.Revision != s.DraftRevision {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, fmt.Sprintf("reloaded draft_graph revision %q != draft_revision %q", s.DraftGraph.Revision, s.DraftRevision), false, nil)
		}
		if draftDigest != s.DraftDependentDigest {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, "reloaded draft_graph digest does not match draft_dependent_digest", false, nil)
		}
	}
	return &s, nil
}

func cloneGraph(g *spec.ContractGraph) *spec.ContractGraph {
	if g == nil {
		return nil
	}
	raw, err := json.Marshal(g)
	if err != nil {
		return nil
	}
	var cp spec.ContractGraph
	if err := receipt.DecodeStrictJSON(raw, &cp); err != nil {
		return nil
	}
	return &cp
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "refusing symlink path in micropi session/controller", false, nil)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func rejectSymlinkWithAncestors(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	cur := abs
	for {
		if err := rejectSymlink(cur); err != nil {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func fsyncDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer df.Close()
	return df.Sync()
}

func atomicWriteFileFlocked(path string, data []byte) error {
	if err := rejectSymlinkWithAncestors(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := rejectSymlinkWithAncestors(dir); err != nil {
		return err
	}
	lockPath := path + ".lock"
	if err := rejectSymlink(lockPath); err != nil {
		return err
	}
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "refusing symlink lock file in micropi", false, err)
		}
		return err
	}
	defer lf.Close()
	linfo, err := lf.Stat()
	if err != nil {
		return err
	}
	if !linfo.Mode().IsRegular() {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "lock file must be a regular file", false, nil)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	// Re-check symlink on path and ancestors under lock.
	if err := rejectSymlinkWithAncestors(path); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".micropi-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return fsyncDir(dir)
}
