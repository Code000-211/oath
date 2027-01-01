package micropi

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
)

// AuditHistoryEntry records one prior verification attempt or resume transition.
type AuditHistoryEntry struct {
	AttemptID string    `json:"attempt_id"`
	Revision  uint64    `json:"revision"`
	Fresh     bool      `json:"fresh"`
	Timestamp time.Time `json:"timestamp"`
	Note      string    `json:"note"`
}

// StoredProjection is the single revision-bound read model shared by ToolStatus()
// and SlashStatus() with ZERO Git, solver, or subprocess launches (R57, R60).
type StoredProjection struct {
	Revision        uint64              `json:"revision"`
	Status          string              `json:"status"` // "local_complete" | "ci_pending" | "passed" | "failed" | "stale"
	CIPending       bool                `json:"ci_pending"`
	OpenObligations []string            `json:"open_obligations,omitempty"`
	ValidResults    map[string]string   `json:"valid_results,omitempty"`
	AuditHistory    []AuditHistoryEntry `json:"audit_history,omitempty"`
	UpdatedAt       time.Time           `json:"updated_at"`
}

// VerifyAttempt describes the outcome of ResumeVerify (R57).
type VerifyAttempt struct {
	AttemptID     string              `json:"attempt_id"`
	Fresh         bool                `json:"fresh"`
	ValidResults  map[string]string   `json:"valid_results,omitempty"`
	AuditHistory  []AuditHistoryEntry `json:"audit_history,omitempty"`
}

// CaptureParams captures every parameter required to share a blind diff reconstruction (R56).
type CaptureParams struct {
	Complete            bool     `json:"complete"`
	ExplicitBase        string   `json:"explicit_base"`
	FullContentDigest   string   `json:"full_content_digest"`
	RevisionIdentity    string   `json:"revision_identity"`
	Reader              string   `json:"reader"`
	Prompt              string   `json:"prompt"`
	ContextRestrictions []string `json:"context_restrictions"`
	IsolationTier       oath.IsolationTier `json:"isolation_tier"`
	ReviewPurpose       string   `json:"review_purpose"`
}

// AuditorVote represents a non-authoritative local model/auditor vote (R56).
type AuditorVote struct {
	AuditorID string `json:"auditor_id"`
	Vote      string `json:"vote"`
	CaseID    string `json:"case_id"`
}

// VerifyController coordinates off-lock persistence, unified status reads, ci_pending
// termination, and resume/fresh attempt semantics (R56, R57, R60).
type VerifyController struct {
	mu             sync.Mutex
	persistMu      sync.Mutex // Serializes disk writes separately from c.mu so reads stay non-blocking.
	reportPath     string
	graphPath      string
	activeRevision uint64
	attemptSeq     int
	projection     StoredProjection
	// Optional hook invoked strictly OFF-LOCK during tests to verify zero lock contention.
	onBeforePersistIO func()
}

// NewVerifyController constructs a VerifyController writing reports and graphs off-lock.
func NewVerifyController(reportPath, graphPath string) *VerifyController {
	return &VerifyController{
		reportPath: reportPath,
		graphPath:  graphPath,
		projection: StoredProjection{
			Revision:     0,
			Status:       "stale",
			ValidResults: make(map[string]string),
		},
	}
}

// AdvanceRevision atomically advances the active input revision under a brief mutex lock,
// marking the stored projection stale so late writes for older revisions are discarded (R60).
func (c *VerifyController) AdvanceRevision() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeRevision++
	c.projection.Status = "stale"
	return c.activeRevision
}

// ActiveRevision returns the current active revision without doing any I/O.
func (c *VerifyController) ActiveRevision() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeRevision
}

// PersistState copies immutable state under a brief lock, serializes disk writes via a
// dedicated persistMu (never holding c.mu during I/O so ToolStatus/SlashStatus remain
// strictly non-blocking and zero-I/O), re-checks reportCopy.Revision == c.activeRevision
// under c.mu while holding persistMu immediately before writing, and never mutates
// c.activeRevision (R60).
func (c *VerifyController) PersistState(report StoredProjection, graph *spec.ContractGraph) (bool, error) {
	// Validate graph off-lock before touching mutex/disk.
	if graph != nil {
		if err := spec.ValidateGraph(graph); err != nil {
			return false, err
		}
	}

	// Brief lock strictly to inspect activeRevision and snapshot immutable copies.
	c.mu.Lock()
	startRev := c.activeRevision
	if report.Revision != startRev {
		c.mu.Unlock()
		return false, nil
	}
	reportCopy := cloneProjection(report)
	if reportCopy.UpdatedAt.IsZero() {
		reportCopy.UpdatedAt = time.Now().UTC()
	}
	reportPath := c.reportPath
	graphPath := c.graphPath
	hook := c.onBeforePersistIO
	c.mu.Unlock()

	if hook != nil {
		hook()
	}

	// Serialize canonically OFF-LOCK.
	rawReport, err := json.Marshal(reportCopy)
	if err != nil {
		return false, err
	}
	canonReport, err := receipt.CanonicalizeJSON(rawReport)
	if err != nil {
		return false, err
	}

	var canonGraph []byte
	if graph != nil {
		rawGraph, err := json.Marshal(graph)
		if err != nil {
			return false, err
		}
		canonGraph, err = receipt.CanonicalizeJSON(rawGraph)
		if err != nil {
			return false, err
		}
	}

	// Serialize all disk writes with persistMu (separate from read/status c.mu).
	c.persistMu.Lock()
	defer c.persistMu.Unlock()

	// Re-check revision under c.mu while holding persistMu immediately before writing.
	c.mu.Lock()
	if c.activeRevision != startRev || reportCopy.Revision != c.activeRevision {
		c.mu.Unlock()
		return false, nil
	}
	c.mu.Unlock()

	// ALL file I/O executes strictly OFF c.mu (R60).
	if reportPath != "" {
		if err := atomicWriteFileFlocked(reportPath, canonReport); err != nil {
			return false, err
		}
	}
	if graph != nil && graphPath != "" {
		if err := atomicWriteFileFlocked(graphPath, canonGraph); err != nil {
			return false, err
		}
	}

	// Brief lock strictly to install projection if revision is STILL unchanged.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeRevision != startRev || reportCopy.Revision != c.activeRevision {
		return false, nil
	}
	c.projection = reportCopy
	return true, nil
}

// ToolStatus reads strictly from the unified revision-bound stored projection
// with ZERO Git, solver, or subprocess launches (R57, R60).
func (c *VerifyController) ToolStatus() StoredProjection {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloneProjection(c.projection)
}

// SlashStatus reads strictly from the EXACT same unified revision-bound stored projection
// as ToolStatus() with ZERO Git, solver, or subprocess launches (R57, R60).
func (c *VerifyController) SlashStatus() StoredProjection {
	return c.ToolStatus()
}

// TerminateIfCIPending stops the local pass immediately when only protected CI checks remain,
// with zero polling or extra turns (R57).
func (c *VerifyController) TerminateIfCIPending() (terminated bool, nextAction string) {
	p := c.ToolStatus()
	if p.CIPending || p.Status == "ci_pending" {
		return true, "terminate_local_pass"
	}
	return false, "continue_local"
}

// ResumeVerify preserves valid results and audit history on both manual and automatic resume.
// It creates a fresh attempt ONLY when explicitFresh == true, while still retaining prior history (R57).
func (c *VerifyController) ResumeVerify(explicitFresh bool) (*VerifyAttempt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.attemptSeq++
	attemptID := fmt.Sprintf("verify-attempt-%d", c.attemptSeq)
	note := "resumed preserving valid results and audit history"
	if explicitFresh {
		note = "explicit fresh attempt started; prior audit history retained"
	}
	entry := AuditHistoryEntry{
		AttemptID: attemptID,
		Revision:  c.activeRevision,
		Fresh:     explicitFresh,
		Timestamp: time.Now().UTC(),
		Note:      note,
	}
	c.projection.AuditHistory = append(c.projection.AuditHistory, entry)

	valid := make(map[string]string)
	if !explicitFresh {
		for k, v := range c.projection.ValidResults {
			valid[k] = v
		}
	}
	history := append([]AuditHistoryEntry(nil), c.projection.AuditHistory...)
	return &VerifyAttempt{
		AttemptID:    attemptID,
		Fresh:        explicitFresh,
		ValidResults: valid,
		AuditHistory: history,
	}, nil
}

// CanShareBlindReconstruction returns true iff BOTH captures are complete AND every single
// parameter matches exactly (R56).
func CanShareBlindReconstruction(a, b CaptureParams) bool {
	if !a.Complete || !b.Complete {
		return false
	}
	if a.ExplicitBase == "" || a.FullContentDigest == "" || a.RevisionIdentity == "" ||
		a.Reader == "" || a.Prompt == "" || a.ReviewPurpose == "" {
		return false
	}
	if a.ExplicitBase != b.ExplicitBase ||
		a.FullContentDigest != b.FullContentDigest ||
		a.RevisionIdentity != b.RevisionIdentity ||
		a.Reader != b.Reader ||
		a.Prompt != b.Prompt ||
		a.IsolationTier != b.IsolationTier ||
		a.ReviewPurpose != b.ReviewPurpose {
		return false
	}
	// Compare ContextRestrictions as a canonical sorted non-empty set (P2-06).
	aRes := dedupSortedCopy(a.ContextRestrictions)
	bRes := dedupSortedCopy(b.ContextRestrictions)
	if len(aRes) == 0 || len(bRes) == 0 || len(aRes) != len(bRes) {
		return false
	}
	for i := range aRes {
		if aRes[i] != bRes[i] {
			return false
		}
	}
	return true
}

// ConvertAuditorVoteToTestResult unconditionally rejects converting auditor/LLM votes
// into trusted test results (R56).
func ConvertAuditorVoteToTestResult(_ AuditorVote) (*oath.ObservedCase, error) {
	return nil, oath.NewGateError(
		oath.StatusPolicyViolation,
		oath.ReasonPolicyViolation,
		"auditor votes never convert into trusted test results",
		false,
		nil,
	)
}

func cloneProjection(p StoredProjection) StoredProjection {
	cp := p
	if p.OpenObligations != nil {
		cp.OpenObligations = append([]string(nil), p.OpenObligations...)
	}
	if p.ValidResults != nil {
		cp.ValidResults = make(map[string]string, len(p.ValidResults))
		for k, v := range p.ValidResults {
			cp.ValidResults[k] = v
		}
	}
	if p.AuditHistory != nil {
		cp.AuditHistory = append([]AuditHistoryEntry(nil), p.AuditHistory...)
	}
	return cp
}
