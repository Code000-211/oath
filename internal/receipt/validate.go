package receipt

import (
	"fmt"
	"strings"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

// ValidateVerifierOutcome strictly validates Record 1 (R36, R45, R46):
//   - rejects duplicate JSON keys and unknown fields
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
		{"replay_status", out.ReplayStatus},
		{"domain_verdict", string(out.DomainVerdict)},
	}
	for _, field := range required {
		if strings.TrimSpace(field.val) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("missing mandatory verifier outcome header field %q", field.name), false, nil)
		}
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
	case oath.SubjectKindImplementation:
		if out.Implementation == nil || out.Design != nil {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, "implementation outcome must include implementation payload and omit design payload", false, nil)
		}
		if strings.TrimSpace(out.Implementation.ProducingCommit) == "" ||
			strings.TrimSpace(out.Implementation.CandidateTree) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "implementation outcome missing producing_commit or candidate_tree", false, nil)
		}
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, fmt.Sprintf("invalid subject_kind %q", out.SubjectKind), false, nil)
	}

	return &out, nil
}

// ValidateAdmissionReceipt strictly validates Record 3 (R36, R46, Freeze-Review §2B).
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

	switch rec.Status {
	case oath.StatusEligible, oath.StatusLanded, oath.StatusFailed, oath.StatusReviewRequired, oath.StatusInconclusive, oath.StatusStale, oath.StatusPolicyViolation:
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid admission status %q", rec.Status), false, nil)
	}

	if rec.Status == oath.StatusEligible {
		if rec.ExpectedSpecDigest != rec.ActualSpecDigest {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, "eligible admission receipt requires expected_spec_digest == actual_spec_digest", false, nil)
		}
		if len(rec.SealedGroupIDs) == 0 || len(rec.SealedRunIDs) == 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "eligible admission receipt requires non-empty sealed_group_ids and sealed_run_ids", false, nil)
		}
		if len(rec.ImplEvidenceDigests) == 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "eligible admission receipt requires non-empty impl_evidence_digests", false, nil)
		}
		if strings.TrimSpace(rec.ExpectedInventory.SchemaVersion) == "" || len(rec.ExpectedInventory.Cases) == 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "eligible admission receipt requires non-empty expected_inventory", false, nil)
		}
		if len(rec.ObservedCases) == 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "eligible admission receipt requires non-empty observed_cases", false, nil)
		}
		if strings.TrimSpace(rec.NextInventory.SchemaVersion) == "" || len(rec.NextInventory.Cases) == 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "eligible admission receipt requires non-empty next_inventory", false, nil)
		}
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

// ValidateWaiver validates a detached, transition-specific exception envelope (R47).
func ValidateWaiver(waiver *oath.Waiver, pol *oath.Policy, baseCommit, candCommit, treeDigest, diffDigest string, now time.Time) error {
	if waiver == nil || pol == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver and policy must not be nil", false, nil)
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

	role := strings.ToLower(strings.TrimSpace(waiver.SignerRole))
	switch role {
	case "agent", "service", "workload", "bot":
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("waiver cannot be signed by role %q", waiver.SignerRole), false, nil)
	}

	perm := strings.ToLower(strings.TrimSpace(waiver.PermittedChange))
	if perm == "" || perm == "*" || perm == "all" || perm == "any" || perm == "generic" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver permitted_change must be specific, not generic", false, nil)
	}
	if len(waiver.AffectedCases) == 0 && len(waiver.AffectedControls) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver must specify at least one affected case or control", false, nil)
	}

	if waiver.ExpiresAt == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver must declare an explicit expiration timestamp", false, nil)
	}
	if !now.Before(*waiver.ExpiresAt) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverExpired, "waiver has expired", false, nil)
	}

	if waiver.ProjectID != pol.ProjectID ||
		waiver.TargetRef != pol.TargetRef ||
		baseCommit == "" || waiver.BaseCommit != baseCommit ||
		candCommit == "" || waiver.CandidateCommit != candCommit ||
		treeDigest == "" || waiver.TreeDigest != treeDigest ||
		diffDigest == "" || waiver.DiffDigest != diffDigest {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver target binding does not match (project, ref, base, candidate, tree, diff)", false, nil)
	}

	if !waiver.DistinctFromMeaning {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiver must be explicitly distinct from meaning approval", false, nil)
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

	if floor := attemptedHardFloorWaiver(waiver.PermittedChange, waiver.AffectedControls); floor != "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonHardFloorViolation, fmt.Sprintf("waiver cannot relax hard floor %q", floor), false, nil)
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
