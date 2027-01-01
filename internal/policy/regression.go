package policy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// SchemaVersionRegressionSet identifies the canonical signed external regression-set pointer.
const SchemaVersionRegressionSet = "oath.regression-set/v1"

// AllowedRegressionPublisherRoles defines roles permitted to sign external regression-set pointers.
var AllowedRegressionPublisherRoles = []string{"maintainer", "publisher", "owner", "security"}

// RegressionCaseEntry captures one confirmed regression case in an external signed set.
// Unconfirmed failure reports MUST NEVER be admitted (R10).
type RegressionCaseEntry struct {
	CaseID                     string `json:"case_id"`
	Title                      string `json:"title,omitempty"`
	Confirmed                  bool   `json:"confirmed"`
	ConfirmedBy                string `json:"confirmed_by"`
	ConfirmationEvidenceDigest string `json:"confirmation_evidence_digest"`
	Severity                   string `json:"severity,omitempty"`
}

// RegressionSetPointer represents an external, versioned, DSSE-signed regression-set
// pointer bound into authoritative view V (R10, R42).
type RegressionSetPointer struct {
	SchemaVersion string                `json:"schema_version"`
	ProjectID     string                `json:"project_id"`
	TargetRef     string                `json:"target_ref"`
	Revision      oath.Counter          `json:"revision"`
	SetDigest     string                `json:"set_digest"`
	Cases         []RegressionCaseEntry `json:"cases"`
	PublishedAt   time.Time             `json:"published_at"`
	ExpiresAt     *time.Time            `json:"expires_at,omitempty"`
}

// BoundRegressionSet returns the verified pointer, signer identity, and updated
// AuthoritativeView binding (BaseCommit, LedgerCommit, Revision, SetDigest).
type BoundRegressionSet struct {
	Pointer RegressionSetPointer
	Signer  oath.SignerIdentity
	View    oath.AuthoritativeView
}

// ComputeRegressionSetDigest computes the RFC 8785 canonical SHA-256 digest over
// cases sorted deterministically by CaseID.
func ComputeRegressionSetDigest(cases []RegressionCaseEntry) (string, error) {
	sorted := make([]RegressionCaseEntry, len(cases))
	copy(sorted, cases)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].CaseID < sorted[j].CaseID
	})
	return receipt.SHA256Canonical(sorted)
}

// ComputeBoundViewDigest computes the canonical authoritative ViewDigest binding
// (baseView.Mode, baseView.BaseCommit, baseView.LedgerCommit, revision, setDigest)
// so advancing the external regression-set revision invalidates pending decisions
// even when B is unchanged (R10, R42).
func ComputeBoundViewDigest(baseView oath.AuthoritativeView, revision string, setDigest string) (string, error) {
	tuple := struct {
		Mode                  string `json:"mode"`
		BaseCommit            string `json:"base_commit"`
		LedgerCommit          string `json:"ledger_commit"`
		RegressionSetRevision string `json:"regression_set_revision"`
		RegressionSetDigest   string `json:"regression_set_digest"`
	}{
		Mode:                  baseView.Mode,
		BaseCommit:            baseView.BaseCommit,
		LedgerCommit:          baseView.LedgerCommit,
		RegressionSetRevision: revision,
		RegressionSetDigest:   setDigest,
	}
	return receipt.SHA256Canonical(tuple)
}

// ComputeAuthoritativeViewDigest is the canonical view-digest helper delegating
// to ComputeBoundViewDigest using view's own RegressionSetRevision and
// RegressionSetDigest fields.
func ComputeAuthoritativeViewDigest(view oath.AuthoritativeView) (string, error) {
	return ComputeBoundViewDigest(view, view.RegressionSetRevision, view.RegressionSetDigest)
}

// VerifyAndBindRegressionPointer cryptographically verifies an external signed
// regression-set pointer against expectedProjectID and expectedTargetRef,
// enforces independent confirmation evidence and monotonic revision (rejecting
// rollback, non-numeric prior revisions, and same-revision equivocation), and
// returns a fresh AuthoritativeView binding the new revision and set digest (R10, R42).
func VerifyAndBindRegressionPointer(
	env *oath.DSSEEnvelope,
	allowed []oath.SignerIdentity,
	baseView oath.AuthoritativeView,
	expectedProjectID string,
	expectedTargetRef string,
	now time.Time,
) (*BoundRegressionSet, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(baseView.BaseCommit) == "" || strings.TrimSpace(baseView.Mode) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"base authoritative view must specify mode and base_commit", false, nil)
	}
	if strings.TrimSpace(expectedProjectID) == "" || strings.TrimSpace(expectedTargetRef) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			"expected project_id and target_ref are required for regression pointer verification", false, nil)
	}
	if env == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression-set DSSE envelope must not be nil", false, nil)
	}

	stmt, signers, err := receipt.VerifyEnvelopeQuorum(
		env,
		oath.SSHSIGNamespaceSpec,
		allowed,
		AllowedRegressionPublisherRoles,
		1,
		now,
	)
	if err != nil {
		return nil, err
	}
	if stmt.PredicateType != oath.PredicateTypeSpecChange {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("regression pointer requires predicateType %q, got %q", oath.PredicateTypeSpecChange, stmt.PredicateType), false, nil)
	}

	var ptr RegressionSetPointer
	if err := receipt.DecodeStrictJSON(stmt.Predicate, &ptr); err != nil {
		return nil, err
	}
	if err := validateRegressionPointer(&ptr, now); err != nil {
		return nil, err
	}

	// Block cross-project and cross-branch regression-set replay (P0-05).
	if ptr.ProjectID != expectedProjectID {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("regression pointer project_id %q does not match expected %q", ptr.ProjectID, expectedProjectID), false, nil)
	}
	if ptr.TargetRef != expectedTargetRef {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("regression pointer target_ref %q does not match expected %q", ptr.TargetRef, expectedTargetRef), false, nil)
	}

	// Recompute canonical set digest and confirm exact binding to both ptr.SetDigest and in-toto subject.
	computedDigest, err := ComputeRegressionSetDigest(ptr.Cases)
	if err != nil {
		return nil, err
	}
	if ptr.SetDigest != computedDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("regression set_digest mismatch: declared %q vs computed %q", ptr.SetDigest, computedDigest), false, nil)
	}
	subjectMatched := false
	for _, subj := range stmt.Subject {
		if subj.Digest["sha256"] == computedDigest {
			subjectMatched = true
			break
		}
	}
	if !subjectMatched {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"in-toto statement subject sha256 does not bind regression set_digest", false, nil)
	}

	revStr := strconv.FormatUint(uint64(ptr.Revision), 10)
	viewDigest, err := ComputeBoundViewDigest(baseView, revStr, computedDigest)
	if err != nil {
		return nil, err
	}

	// Fail closed on non-numeric prior revision, rollback, and same-revision equivocation.
	if prev := strings.TrimSpace(baseView.RegressionSetRevision); prev != "" {
		prevNum, err := strconv.ParseUint(prev, 10, 64)
		if err != nil {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("bound regression set revision %q is not a valid unsigned integer", prev), false, err)
		}
		if uint64(ptr.Revision) < prevNum {
			return nil, oath.NewGateError(oath.StatusStale, oath.ReasonSpecAdvanced,
				fmt.Sprintf("regression set revision %d regresses below bound revision %d", ptr.Revision, prevNum), false, nil)
		}
		if uint64(ptr.Revision) == prevNum {
			if viewDigest != baseView.ViewDigest || (baseView.RegressionSetDigest != "" && baseView.RegressionSetDigest != computedDigest) {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
					fmt.Sprintf("equivocating regression set pointer at revision %d (view_digest mismatch)", ptr.Revision), false, nil)
			}
		}
	}

	nextView := baseView
	nextView.RegressionSetRevision = revStr
	nextView.RegressionSetDigest = computedDigest
	nextView.ViewDigest = viewDigest

	return &BoundRegressionSet{
		Pointer: ptr,
		Signer:  signers[0],
		View:    nextView,
	}, nil
}

// VerifyAndBindRegressionPointerForPolicy verifies and binds a regression pointer
// using ProjectID and TargetRef from pol.
func VerifyAndBindRegressionPointerForPolicy(
	env *oath.DSSEEnvelope,
	allowed []oath.SignerIdentity,
	baseView oath.AuthoritativeView,
	pol *oath.Policy,
	now time.Time,
) (*BoundRegressionSet, error) {
	if pol == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			"policy is required for regression pointer verification", false, nil)
	}
	return VerifyAndBindRegressionPointer(env, allowed, baseView, pol.ProjectID, pol.TargetRef, now)
}

func validateRegressionPointer(ptr *RegressionSetPointer, now time.Time) error {
	if ptr.SchemaVersion != SchemaVersionRegressionSet {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("invalid regression pointer schema_version %q, want %q", ptr.SchemaVersion, SchemaVersionRegressionSet), false, nil)
	}
	if strings.TrimSpace(ptr.ProjectID) == "" || strings.TrimSpace(ptr.TargetRef) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression pointer requires project_id and target_ref", false, nil)
	}
	if ptr.Revision == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression pointer revision must be >= 1", false, nil)
	}
	if !isLowerHex64Digest(ptr.SetDigest) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression pointer set_digest must be a 64-hex sha256 digest", false, nil)
	}
	if ptr.PublishedAt.IsZero() {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression pointer published_at must be set", false, nil)
	}
	if now.Before(ptr.PublishedAt) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression pointer published_at is in the future", false, nil)
	}
	if ptr.ExpiresAt != nil && !ptr.ExpiresAt.After(ptr.PublishedAt) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression pointer expires_at must be after published_at", false, nil)
	}
	if ptr.ExpiresAt != nil && !now.Before(*ptr.ExpiresAt) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverExpired,
			"regression pointer has expired", false, nil)
	}
	if len(ptr.Cases) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"regression pointer must contain at least one confirmed case", false, nil)
	}

	seen := make(map[string]bool, len(ptr.Cases))
	for _, c := range ptr.Cases {
		if strings.TrimSpace(c.CaseID) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				"regression case_id must not be empty", false, nil)
		}
		if seen[c.CaseID] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey,
				fmt.Sprintf("duplicate regression case_id %q", c.CaseID), false, nil)
		}
		seen[c.CaseID] = true
		if !c.Confirmed {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("unconfirmed regression failure report %q cannot enter signed regression set", c.CaseID), false, nil)
		}
		if strings.TrimSpace(c.ConfirmedBy) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("regression case %q missing confirmed_by", c.CaseID), false, nil)
		}
		if !isLowerHex64Digest(c.ConfirmationEvidenceDigest) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("regression case %q missing valid 64-hex confirmation_evidence_digest", c.CaseID), false, nil)
		}
	}
	return nil
}

func isLowerHex64Digest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
