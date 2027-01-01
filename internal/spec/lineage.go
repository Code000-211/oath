package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// SpecLineageLink records one immutable signed step in a strict spec-commit lineage.
type SpecLineageLink struct {
	CommitOID        string             `json:"commit_oid"`
	ParentCommitOID  string             `json:"parent_commit_oid,omitempty"`
	RawSHA256        string             `json:"raw_sha256"`
	SignaturePresent bool               `json:"signature_present"`
	Envelope         *oath.DSSEEnvelope `json:"envelope,omitempty"`
}

// specChangePredicate is the strictly decoded DSSE statement predicate binding a signed
// spec-change envelope to exact commit_oid, parent_commit_oid, and raw_sha256 (R12).
type specChangePredicate struct {
	SchemaVersion   string `json:"schema_version,omitempty"`
	CommitOID       string `json:"commit_oid"`
	ParentCommitOID string `json:"parent_commit_oid,omitempty"`
	RawSHA256       string `json:"raw_sha256"`
}

// StrictConfig configures strict-mode raw SHA-256 and signed spec-commit lineage verification (R12).
// Cryptographic DSSE envelope verification is unconditionally mandatory; RequireCryptoEnv is
// retained strictly for schema compatibility and can never disable signature checks.
type StrictConfig struct {
	Enabled             bool                  `json:"enabled"`
	ExpectedSpecCommit  string                `json:"expected_spec_commit"`
	ExpectedRawSHA256   string                `json:"expected_raw_sha256"`
	Lineage             []SpecLineageLink     `json:"lineage"`
	SignedEnvelope      *oath.DSSEEnvelope    `json:"signed_envelope,omitempty"`
	AllowedSigners      []oath.SignerIdentity `json:"allowed_signers,omitempty"`
	RequireCryptoEnv    bool                  `json:"require_crypto_env,omitempty"`
	RequiredSignerRoles []string              `json:"required_signer_roles,omitempty"`
	EvaluationTime      time.Time             `json:"evaluation_time,omitempty"`
}

// VerifyStrictLineage verifies exact raw SHA-256 AND exact signed spec-commit lineage (R12).
//   - If liveSpecCommit advanced past ExpectedSpecCommit mid-gate -> StatusStale / ReasonSpecAdvanced.
//   - If raw bytes were tampered or lineage is broken/unsigned -> StatusPolicyViolation.
func VerifyStrictLineage(strictCfg *StrictConfig, liveSpecCommit string, liveRawBytes []byte) error {
	if strictCfg == nil || !strictCfg.Enabled {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict lineage config must be non-nil and enabled", false, nil)
	}
	expectedCommit := strings.TrimSpace(strictCfg.ExpectedSpecCommit)
	liveCommit := strings.TrimSpace(liveSpecCommit)
	expectedHash := strings.TrimSpace(strictCfg.ExpectedRawSHA256)

	if expectedCommit == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict config missing expected_spec_commit", false, nil)
	}
	if !isLowerHex64(expectedHash) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict config expected_raw_sha256 must be 64-char lowercase hex", false, nil)
	}
	if liveCommit == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "live spec commit must not be empty", false, nil)
	}
	if len(liveRawBytes) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "live spec raw bytes must not be empty", false, nil)
	}
	if len(strictCfg.AllowedSigners) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict lineage verification requires non-empty allowed_signers", false, nil)
	}

	// Protected spec commit advanced mid-gate -> stale / spec_advanced (R12).
	if liveCommit != expectedCommit {
		return oath.NewGateError(
			oath.StatusStale,
			oath.ReasonSpecAdvanced,
			fmt.Sprintf("protected spec commit advanced from %q to %q mid-gate", expectedCommit, liveCommit),
			false,
			nil,
		)
	}

	// Exact raw SHA-256 verification.
	sum := sha256.Sum256(liveRawBytes)
	actualHash := hex.EncodeToString(sum[:])
	if actualHash != expectedHash {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonSpecMismatch,
			fmt.Sprintf("strict raw spec SHA-256 mismatch: got %s, want %s", actualHash, expectedHash),
			false,
			nil,
		)
	}

	// Verify continuous, non-empty, cryptographically signed lineage terminating at expectedCommit with expectedHash.
	if len(strictCfg.Lineage) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict config missing spec-commit lineage chain", false, nil)
	}
	seenCommits := make(map[string]bool, len(strictCfg.Lineage))
	for i, link := range strictCfg.Lineage {
		c := strings.TrimSpace(link.CommitOID)
		parent := strings.TrimSpace(link.ParentCommitOID)
		if c == "" || c != link.CommitOID {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("lineage[%d] missing or malformed commit_oid", i), false, nil)
		}
		if parent != link.ParentCommitOID {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("lineage[%d] malformed parent_commit_oid", i), false, nil)
		}
		if seenCommits[c] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("lineage contains duplicate/forked commit %q", c), false, nil)
		}
		seenCommits[c] = true
		if !isLowerHex64(link.RawSHA256) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("lineage[%d] invalid raw_sha256", i), false, nil)
		}
		if i > 0 {
			prev := strictCfg.Lineage[i-1].CommitOID
			if parent != prev {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonInvalidSignatureOrSchema,
					fmt.Sprintf("broken spec lineage at index %d: parent %q != previous commit %q", i, parent, prev),
					false,
					nil,
				)
			}
		}
		// Unconditionally require a valid cryptographic DSSE envelope (SignaturePresent alone is rejected).
		if link.Envelope == nil {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("lineage[%d] commit %q missing mandatory cryptographic DSSE envelope", i, c), false, nil)
		}
		if err := verifySpecEnvelope(link.Envelope, link.RawSHA256, c, parent, strictCfg); err != nil {
			return err
		}
	}

	tip := strictCfg.Lineage[len(strictCfg.Lineage)-1]
	if tip.CommitOID != expectedCommit {
		return oath.NewGateError(
			oath.StatusStale,
			oath.ReasonSpecAdvanced,
			fmt.Sprintf("strict lineage tip %q does not match expected commit %q", tip.CommitOID, expectedCommit),
			false,
			nil,
		)
	}
	if tip.RawSHA256 != actualHash {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonSpecMismatch,
			fmt.Sprintf("strict lineage tip raw_sha256 %s does not match live raw SHA-256 %s", tip.RawSHA256, actualHash),
			false,
			nil,
		)
	}

	// Unconditionally require top-level signed DSSE envelope bound to the tip commit and raw SHA-256.
	if strictCfg.SignedEnvelope == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict config requires mandatory top-level signed DSSE envelope", false, nil)
	}
	if err := verifySpecEnvelope(strictCfg.SignedEnvelope, actualHash, tip.CommitOID, tip.ParentCommitOID, strictCfg); err != nil {
		return err
	}

	return nil
}

func verifySpecEnvelope(env *oath.DSSEEnvelope, expectedRawSHA256, expectedCommitOID, expectedParentCommitOID string, cfg *StrictConfig) error {
	if env == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "spec DSSE envelope must not be nil", false, nil)
	}
	if len(cfg.AllowedSigners) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "cannot verify spec DSSE envelope without allowed_signers", false, nil)
	}
	roles := cfg.RequiredSignerRoles
	if len(roles) == 0 {
		roles = []string{"maintainer", "owner", "security"}
	}
	now := cfg.EvaluationTime
	if now.IsZero() {
		now = time.Now().UTC()
	}
	stmt, _, err := receipt.VerifyEnvelopeQuorum(env, oath.SSHSIGNamespaceSpec, cfg.AllowedSigners, roles, 1, now)
	if err != nil {
		return err
	}
	if stmt.PredicateType != oath.PredicateTypeSpecChange {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("spec envelope predicateType %q != %q", stmt.PredicateType, oath.PredicateTypeSpecChange), false, nil)
	}
	matched := false
	for _, subj := range stmt.Subject {
		if subj.Digest["sha256"] == expectedRawSHA256 {
			matched = true
			break
		}
	}
	if !matched {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, "signed spec DSSE envelope subject digest does not match live raw SHA-256", false, nil)
	}
	// Strictly decode predicate and bind commit_oid, parent_commit_oid, and raw_sha256.
	var pred specChangePredicate
	if err := receipt.DecodeStrictJSON(stmt.Predicate, &pred); err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "signed spec DSSE predicate failed strict JSON decode", false, err)
	}
	if pred.CommitOID != expectedCommitOID {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonSpecMismatch,
			fmt.Sprintf("signed spec envelope predicate commit_oid %q != expected %q", pred.CommitOID, expectedCommitOID),
			false,
			nil,
		)
	}
	if pred.ParentCommitOID != expectedParentCommitOID {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonSpecMismatch,
			fmt.Sprintf("signed spec envelope predicate parent_commit_oid %q != expected %q", pred.ParentCommitOID, expectedParentCommitOID),
			false,
			nil,
		)
	}
	if pred.RawSHA256 != expectedRawSHA256 {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonSpecMismatch,
			fmt.Sprintf("signed spec envelope predicate raw_sha256 %q != expected %q", pred.RawSHA256, expectedRawSHA256),
			false,
			nil,
		)
	}
	return nil
}

func isLowerHex64(s string) bool {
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
