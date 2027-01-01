package receipt

import (
	"fmt"
	"strings"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

// ValidateVerifierOutcome strictly validates Record 1 (R36, R45, R46, P0-02, P0-04):
//   - rejects duplicate / case-variant JSON keys and unknown fields
//   - validates SchemaVersionVerifierOutcome and the complete shared mandatory header
//   - enforces explicit nullable execution_error (absent != null)
//   - validates salt and observable_inputs_digest whenever expected values are non-empty
//   - enforces strict separation between design and implementation payloads
func ValidateVerifierOutcome(raw []byte, expectedSalt, expectedObservableDigest string) (*oath.VerifierOutcome, error) {
	var out oath.VerifierOutcome
	if err := DecodeStrictJSON(raw, &out); err != nil {
		return nil, err
	}
	if out.SchemaVersion != oath.SchemaVersionVerifierOutcome {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid verifier outcome schema_version %q, want %q", out.SchemaVersion, oath.SchemaVersionVerifierOutcome), false, nil)
	}

	required := []struct {
		name string
		val  string
	}{
		{"project_id", out.ProjectID},
		{"subject_kind", string(out.SubjectKind)},
		{"manifest_digest", out.ManifestDigest},
		{"purpose", out.Purpose},
		{"group", out.Group},
		{"obligation_revision", out.ObligationRevision},
		{"dependency_manifest_digest", out.DependencyManifestDigest},
		{"policy_digest", out.PolicyDigest},
		{"spec_identity", out.SpecIdentity},
		{"salt", out.Salt},
		{"observable_inputs_digest", out.ObservableInputsDigest},
		{"run_id", out.RunID},
		{"shard_id", out.ShardID},
		{"verifier_id", out.VerifierID},
		{"verifier_binary_digest", out.VerifierBinaryDigest},
		{"checker_id", out.CheckerID},
		{"checker_digest", out.CheckerDigest},
		{"invocation_digest", out.InvocationDigest},
		{"environment_digest", out.EnvironmentDigest},
		{"platform", out.Platform},
		{"profile", out.Profile},
		{"trust_domain", out.TrustDomain},
		{"evidence_kind", out.EvidenceKind},
		{"oracle_independence", out.OracleIndependence},
		{"replay_status", out.ReplayStatus},
		{"domain_verdict", string(out.DomainVerdict)},
	}
	for _, field := range required {
		if strings.TrimSpace(field.val) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("missing mandatory verifier outcome header field %q", field.name), false, nil)
		}
	}
	if !isLowerHex64(out.ManifestDigest) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "verifier outcome manifest_digest must be a 64-hex sha256 digest", false, nil)
	}

	switch out.ReplayStatus {
	case "replayed", "unreplayed", "not_applicable":
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid replay_status %q", out.ReplayStatus), false, nil)
	}

	switch out.DomainVerdict {
	case oath.VerdictPass, oath.VerdictFail, oath.VerdictUnknown, oath.VerdictTimeout:
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid domain_verdict %q", out.DomainVerdict), false, nil)
	}

	// Explicit nullable execution_error: absent key is NEVER treated as JSON null (R36, R46).
	if !out.ExecutionError.Present {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonMissingExecutionErrorField, "execution_error field must be explicitly present (null or non-empty string)", false, nil)
	}

	// Salt is validated even with no result cache (R45).
	if expectedSalt != "" && out.Salt != expectedSalt {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSaltMismatch, fmt.Sprintf("verifier outcome salt mismatch: got %q, want %q", out.Salt, expectedSalt), false, nil)
	}
	if expectedObservableDigest != "" && out.ObservableInputsDigest != expectedObservableDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, fmt.Sprintf("observable_inputs_digest mismatch: got %q, want %q", out.ObservableInputsDigest, expectedObservableDigest), false, nil)
	}

	switch out.SubjectKind {
	case oath.SubjectKindDesign:
		if out.Design == nil || out.Implementation != nil {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, "design outcome must include design payload and omit implementation payload", false, nil)
		}
		if strings.TrimSpace(out.Design.StatementID) == "" ||
			strings.TrimSpace(out.Design.TargetDigest) == "" ||
			strings.TrimSpace(out.Design.DomainDigest) == "" ||
			strings.TrimSpace(out.Design.QualificationDigest) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "design outcome missing required design payload fields", false, nil)
		}
		switch out.Design.ObservedSolverVerdict {
		case "", "sat", "unsat":
		case "unknown":
			if out.DomainVerdict == oath.VerdictPass {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "design outcome cannot report domain_verdict=pass with observed_solver_verdict=unknown", false, nil)
			}
		default:
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("design outcome invalid observed_solver_verdict %q", out.Design.ObservedSolverVerdict), false, nil)
		}
	case oath.SubjectKindImplementation:
		if out.Implementation == nil || out.Design != nil {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, "implementation outcome must include implementation payload and omit design payload", false, nil)
		}
		if strings.TrimSpace(out.Implementation.ProducingCommit) == "" ||
			strings.TrimSpace(out.Implementation.CandidateTree) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "implementation outcome missing producing_commit or candidate_tree", false, nil)
		}
		if !isLowerHex64(out.Implementation.SourceManifest.Digest) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "implementation outcome missing valid 64-hex source_manifest.digest", false, nil)
		}
		if out.Implementation.SourceManifest.Digest != out.ManifestDigest {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "implementation outcome source_manifest.digest does not match manifest_digest", false, nil)
		}
		if strings.TrimSpace(out.Implementation.TestedObjectDigest) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "implementation outcome missing tested_object_digest", false, nil)
		}
		if strings.TrimSpace(out.Implementation.EffectiveConfigDigest) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "implementation outcome missing effective_config_digest", false, nil)
		}
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, fmt.Sprintf("invalid subject_kind %q", out.SubjectKind), false, nil)
	}

	return &out, nil
}

// ValidateAdmissionReceipt strictly validates Record 3 (R36, R46, Freeze-Review §2B, P1-13).
// AdmissionReceipt is restricted exclusively to StatusEligible and StatusLanded.
func ValidateAdmissionReceipt(raw []byte) (*oath.AdmissionReceipt, error) {
	var rec oath.AdmissionReceipt
	if err := DecodeStrictJSON(raw, &rec); err != nil {
		return nil, err
	}
	if rec.SchemaVersion != oath.SchemaVersionAdmission {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid admission schema_version %q, want %q", rec.SchemaVersion, oath.SchemaVersionAdmission), false, nil)
	}

	required := []struct {
		name string
		val  string
	}{
		{"project_id", rec.ProjectID},
		{"target_ref", rec.TargetRef},
		{"base_commit", rec.BaseCommit},
		{"candidate_commit", rec.CandidateCommit},
		{"candidate_tree", rec.CandidateTree},
		{"source_manifest_digest", rec.SourceManifestDigest},
		{"view.mode", rec.View.Mode},
		{"view.base_commit", rec.View.BaseCommit},
		{"view.view_digest", rec.View.ViewDigest},
		{"active_policy_digest", rec.ActivePolicyDigest},
		{"proposed_policy_digest", rec.ProposedPolicyDigest},
		{"expected_spec_digest", rec.ExpectedSpecDigest},
		{"actual_spec_digest", rec.ActualSpecDigest},
	}
	for _, field := range required {
		if strings.TrimSpace(field.val) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("missing mandatory admission receipt field %q", field.name), false, nil)
		}
	}
	if rec.View.BaseCommit != rec.BaseCommit {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt view.base_commit must match base_commit", false, nil)
	}
	if rec.IssuedAt.IsZero() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt issued_at must be set", false, nil)
	}

	// Record 3 carries ONLY terminal eligible/landed states (P1-13).
	switch rec.Status {
	case oath.StatusEligible, oath.StatusLanded:
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("admission receipt status %q invalid (only eligible/landed allowed)", rec.Status), false, nil)
	}

	if rec.ExpectedSpecDigest != rec.ActualSpecDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, "admission receipt requires expected_spec_digest == actual_spec_digest", false, nil)
	}
	if len(rec.RequiredProfiles) == 0 || len(rec.RequiredVerifiers) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt requires non-empty required_profiles and required_verifiers", false, nil)
	}
	if len(rec.SealedGroupIDs) == 0 || len(rec.SealedRunIDs) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt requires non-empty sealed_group_ids and sealed_run_ids", false, nil)
	}
	if len(rec.ImplEvidenceDigests) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt requires non-empty impl_evidence_digests", false, nil)
	}
	if strings.TrimSpace(rec.ExpectedInventory.SchemaVersion) == "" || len(rec.ExpectedInventory.Cases) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt requires non-empty expected_inventory", false, nil)
	}
	if len(rec.ObservedCases) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt requires non-empty observed_cases", false, nil)
	}
	if strings.TrimSpace(rec.NextInventory.SchemaVersion) == "" || len(rec.NextInventory.Cases) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt requires non-empty next_inventory", false, nil)
	}

	return &rec, nil
}

// ValidateGateEvaluation strictly validates Record 2 (intermediate/open/blocked evaluations).
func ValidateGateEvaluation(raw []byte) (*oath.GateEvaluation, error) {
	var ev oath.GateEvaluation
	if err := DecodeStrictJSON(raw, &ev); err != nil {
		return nil, err
	}
	if ev.SchemaVersion != oath.SchemaVersionGateEvaluation {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid gate evaluation schema_version %q, want %q", ev.SchemaVersion, oath.SchemaVersionGateEvaluation), false, nil)
	}
	switch ev.Status {
	case oath.StatusFailed, oath.StatusReviewRequired, oath.StatusInconclusive, oath.StatusStale, oath.StatusPolicyViolation:
	case oath.StatusEligible, oath.StatusLanded:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("gate evaluation must not carry terminal status %q", ev.Status), false, nil)
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid gate evaluation status %q", ev.Status), false, nil)
	}

	required := []struct {
		name string
		val  string
	}{
		{"eval_id", ev.EvalID},
		{"project_id", ev.ProjectID},
		{"target_ref", ev.TargetRef},
		{"base_commit", ev.BaseCommit},
		{"candidate_commit", ev.CandidateCommit},
		{"candidate_tree", ev.CandidateTree},
		{"view.mode", ev.View.Mode},
		{"view.base_commit", ev.View.BaseCommit},
		{"view.view_digest", ev.View.ViewDigest},
		{"reason_code", ev.ReasonCode},
		{"active_policy_digest", ev.ActivePolicyDigest},
		{"expected_spec_digest", ev.ExpectedSpecDigest},
		{"actual_spec_digest", ev.ActualSpecDigest},
	}
	for _, field := range required {
		if strings.TrimSpace(field.val) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("missing mandatory gate evaluation field %q", field.name), false, nil)
		}
	}
	if !oath.AllowlistedReasonCodes[ev.ReasonCode] {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("non-allowlisted gate evaluation reason_code %q", ev.ReasonCode), false, nil)
	}
	return &ev, nil
}

// AllowedWaiverRoles defines the strict role allowlist for waiver signers (P0-12).
var AllowedWaiverRoles = map[string]bool{
	"maintainer": true,
	"publisher":  true,
	"owner":      true,
	"security":   true,
}

// ValidateWaiverStructure validates standalone structural and semantic invariants
// of a waiver even when policy/transition context is not yet supplied (P1-19).
func ValidateWaiverStructure(waiver *oath.Waiver, now time.Time) error {
	if waiver == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver must not be nil", false, nil)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if waiver.SchemaVersion != oath.SchemaVersionWaiver {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("invalid waiver schema_version %q, want %q", waiver.SchemaVersion, oath.SchemaVersionWaiver), false, nil)
	}
	if strings.TrimSpace(waiver.WaiverID) == "" ||
		strings.TrimSpace(waiver.Reason) == "" ||
		strings.TrimSpace(waiver.SignerID) == "" ||
		strings.TrimSpace(waiver.SignerRole) == "" ||
		strings.TrimSpace(waiver.OldPolicyDigest) == "" ||
		strings.TrimSpace(waiver.NewPolicyDigest) == "" ||
		strings.TrimSpace(waiver.OldSpecDigest) == "" ||
		strings.TrimSpace(waiver.NewSpecDigest) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver missing required metadata or identity fields", false, nil)
	}

	// Strict role allowlist (P0-12): never allow agent/bot/service/verifier/arbitrary strings.
	role := strings.ToLower(strings.TrimSpace(waiver.SignerRole))
	if !AllowedWaiverRoles[role] {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("waiver signer_role %q is not in authorized human role allowlist", waiver.SignerRole), false, nil)
	}

	perm := strings.ToLower(strings.TrimSpace(waiver.PermittedChange))
	if perm == "" || perm == "*" || perm == "all" || perm == "any" || perm == "generic" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver permitted_change must be specific, not generic", false, nil)
	}
	if len(waiver.AffectedCases) == 0 && len(waiver.AffectedControls) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver must specify at least one affected case or control", false, nil)
	}
	// Reject wildcard / generic entries inside AffectedCases or AffectedControls (P0-05).
	for _, c := range waiver.AffectedCases {
		norm := strings.ToLower(strings.TrimSpace(c))
		if norm == "" || norm == "*" || norm == "all" || norm == "any" || norm == "generic" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("waiver affected_cases contains generic entry %q", c), false, nil)
		}
	}
	for _, c := range waiver.AffectedControls {
		norm := strings.ToLower(strings.TrimSpace(c))
		if norm == "" || norm == "*" || norm == "all" || norm == "any" || norm == "generic" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("waiver affected_controls contains generic entry %q", c), false, nil)
		}
	}

	if waiver.ExpiresAt == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver must declare an explicit expiration timestamp", false, nil)
	}
	if !now.Before(*waiver.ExpiresAt) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverExpired, "waiver has expired", false, nil)
	}

	if !waiver.DistinctFromMeaning {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver must be explicitly distinct from meaning approval", false, nil)
	}

	if floor := attemptedHardFloorWaiver(waiver.PermittedChange, waiver.AffectedControls); floor != "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonHardFloorViolation, fmt.Sprintf("waiver cannot relax hard floor %q", floor), false, nil)
	}

	return nil
}

// ValidateWaiver validates a detached, transition-specific exception envelope (R47, P0-05, P0-12).
func ValidateWaiver(waiver *oath.Waiver, pol *oath.Policy, baseCommit, candCommit, treeDigest, diffDigest string, now time.Time) error {
	if waiver == nil || pol == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver and policy must not be nil", false, nil)
	}
	if err := ValidateWaiverStructure(waiver, now); err != nil {
		return err
	}

	if waiver.ProjectID != pol.ProjectID ||
		waiver.TargetRef != pol.TargetRef ||
		baseCommit == "" || waiver.BaseCommit != baseCommit ||
		candCommit == "" || waiver.CandidateCommit != candCommit ||
		treeDigest == "" || waiver.TreeDigest != treeDigest ||
		diffDigest == "" || waiver.DiffDigest != diffDigest {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver target binding does not match (project, ref, base, candidate, tree, diff)", false, nil)
	}

	// Bind waiver to active policy digest when present (P0-12).
	if pol.Digest != "" && waiver.OldPolicyDigest != pol.Digest {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("waiver old_policy_digest %q does not match active policy digest %q", waiver.OldPolicyDigest, pol.Digest), false, nil)
	}

	if pol.RequirePersonalSig && strings.TrimSpace(waiver.PersonalProofRef) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "policy requires personal_proof_ref on waiver", false, nil)
	}

	uniqueQuorum := make(map[string]struct{}, len(waiver.QuorumSigners))
	for _, s := range waiver.QuorumSigners {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			uniqueQuorum[trimmed] = struct{}{}
		}
	}
	if uint64(len(uniqueQuorum)) < uint64(pol.RequiredReviewQuorum) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("waiver quorum %d below required %d", len(uniqueQuorum), pol.RequiredReviewQuorum), false, nil)
	}

	return nil
}

// ValidateWaiverCryptoContext enforces cryptographic signer binding, multi-signature
// quorum count, and policy/spec digest consistency on top of ValidateWaiver (P0-12).
func ValidateWaiverCryptoContext(
	waiver *oath.Waiver,
	pol *oath.Policy,
	baseCommit, candCommit, treeDigest, diffDigest string,
	parentSpecDigest, actualSpecDigest, proposedPolicyDigest string,
	verifiedSigners []oath.SignerIdentity,
	now time.Time,
) error {
	if err := ValidateWaiver(waiver, pol, baseCommit, candCommit, treeDigest, diffDigest, now); err != nil {
		return err
	}
	if proposedPolicyDigest != "" && waiver.NewPolicyDigest != proposedPolicyDigest {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver new_policy_digest does not match proposed policy digest", false, nil)
	}
	if parentSpecDigest != "" && waiver.OldSpecDigest != parentSpecDigest {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver old_spec_digest does not match protected parent spec digest", false, nil)
	}
	if actualSpecDigest != "" && waiver.NewSpecDigest != actualSpecDigest {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver new_spec_digest does not match actual candidate spec digest", false, nil)
	}
	// P0-R4: Cryptographic signer verification is MANDATORY (never fail open on empty verifiedSigners).
	if len(verifiedSigners) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "missing cryptographically verified waiver signers", false, nil)
	}
	distinctPrincipals := make(map[string]oath.SignerIdentity, len(verifiedSigners))
	distinctKeys := make(map[string]bool, len(verifiedSigners))
	primaryMatched := false
	for _, s := range verifiedSigners {
		if s.Revoked || !AllowedWaiverRoles[strings.ToLower(strings.TrimSpace(s.Role))] {
			continue
		}
		keyKey := s.KeyID
		if keyKey == "" {
			keyKey = s.PublicKey
		}
		if keyKey != "" && distinctKeys[keyKey] {
			continue
		}
		if keyKey != "" {
			distinctKeys[keyKey] = true
		}
		distinctPrincipals[s.Principal] = s
		if s.Principal == waiver.SignerID && strings.EqualFold(s.Role, waiver.SignerRole) {
			primaryMatched = true
		}
	}
	if !primaryMatched {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("waiver signer_id %q (role %q) not matched by verified cryptographic signer", waiver.SignerID, waiver.SignerRole), false, nil)
	}
	minQ := int(pol.RequiredReviewQuorum)
	if minQ < 1 {
		minQ = 1
	}
	if len(distinctPrincipals) < minQ {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("cryptographically verified waiver signer quorum %d below required %d", len(distinctPrincipals), minQ), false, nil)
	}
	// Reconcile verified principals against declared QuorumSigners when quorum is declared.
	if len(waiver.QuorumSigners) > 0 {
		declared := make(map[string]bool, len(waiver.QuorumSigners))
		for _, q := range waiver.QuorumSigners {
			if trimmed := strings.TrimSpace(q); trimmed != "" {
				declared[trimmed] = true
			}
		}
		matchedQuorum := 0
		for principal := range distinctPrincipals {
			if declared[principal] {
				matchedQuorum++
			}
		}
		if matchedQuorum < minQ {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("cryptographically verified signers matching waiver quorum_signers (%d) below required %d", matchedQuorum, minQ), false, nil)
		}
	}
	return nil
}

var prohibitedHardFloors = []string{
	"min_isolation",
	"isolation_tier",
	"isolation_floor",
	"protected_oracle",
	"oracle_floor",
	"signing",
	"mandatory_replay",
	"replay_required",
	"replay_floor",
	"axiom_floor",
	"allowed_axioms",
	"sorryax",
}

func attemptedHardFloorWaiver(permittedChange string, affectedControls []string) string {
	candidates := append([]string{permittedChange}, affectedControls...)
	for _, raw := range candidates {
		norm := strings.ToLower(strings.TrimSpace(raw))
		for _, floor := range prohibitedHardFloors {
			if strings.Contains(norm, floor) {
				return floor
			}
		}
	}
	return ""
}
