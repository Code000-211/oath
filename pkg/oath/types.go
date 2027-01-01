package oath

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Schema and predicate constants per docs/SPEC.md v3.5.1 (Frozen Baseline).
const (
	DSSEPayloadTypeInToto = "application/vnd.in-toto+json"

	InTotoStatementTypeV1 = "https://in-toto.io/Statement/v1"

	PredicateTypeVerifierOutcome = "https://oath.dev/verifier/v1.2"
	PredicateTypeGateEvaluation  = "https://oath.dev/eval/v1"
	PredicateTypeAdmission       = "https://oath.dev/admission/v1"
	PredicateTypeWaiver          = "https://oath.dev/waiver/v1"
	PredicateTypeSpecChange      = "https://oath.dev/spec-change/v1"
	PredicateTypeProvenance      = "https://oath.dev/provenance/v1"

	SchemaVersionVerifierOutcome = "oath.verifier/v1.2"
	SchemaVersionGateEvaluation  = "oath.eval/v1"
	SchemaVersionAdmission       = "oath.admission/v1"
	SchemaVersionWaiver          = "oath.waiver/v1"
	SchemaVersionSourceManifest  = "oath.source-manifest/v1"
	SchemaVersionPolicy          = "oath.policy/v1"

	SSHSIGNamespaceVerifier   = "oath-verifier-v1"
	SSHSIGNamespaceAdmission  = "oath-admission-v1"
	SSHSIGNamespaceWaiver     = "oath-waiver-v1"
	SSHSIGNamespaceApproval   = "oath-approval-v1"
	SSHSIGNamespaceSpec       = "oath-spec-v1"
	SSHSIGNamespaceProvenance = "oath-provenance-v1"

	MaxPeerWitnessBytes = 4096
)

// ExitCode maps CLI outcomes to standardized process exit codes (§1).
type ExitCode int

const (
	ExitSuccess         ExitCode = 0
	ExitFailed          ExitCode = 1
	ExitIncomplete      ExitCode = 2
	ExitReviewRequired  ExitCode = 3
	ExitStale           ExitCode = 4
	ExitPolicyViolation ExitCode = 5
)

// GateStatus enumerates normative gate evaluation states (§5).
type GateStatus string

const (
	StatusEligible        GateStatus = "eligible"
	StatusLanded          GateStatus = "landed"
	StatusFailed          GateStatus = "failed"
	StatusReviewRequired  GateStatus = "review_required"
	StatusInconclusive    GateStatus = "inconclusive"
	StatusStale           GateStatus = "stale"
	StatusPolicyViolation GateStatus = "policy_violation"
)

// ExitCodeForStatus returns the normative CLI exit code for a GateStatus.
func ExitCodeForStatus(s GateStatus) ExitCode {
	switch s {
	case StatusEligible, StatusLanded:
		return ExitSuccess
	case StatusFailed:
		return ExitFailed
	case StatusInconclusive:
		return ExitIncomplete
	case StatusReviewRequired:
		return ExitReviewRequired
	case StatusStale:
		return ExitStale
	case StatusPolicyViolation:
		return ExitPolicyViolation
	default:
		return ExitIncomplete
	}
}

// DeploymentMode represents the operating mode (§2).
type DeploymentMode string

const (
	ModeLocal     DeploymentMode = "A"
	ModeObserve   DeploymentMode = "B1"
	ModeEnforced  DeploymentMode = "B2"
	ModeDedicated DeploymentMode = "C"
)

// IsolationTier represents the verified isolation tier (§2).
type IsolationTier int

const (
	Tier0 IsolationTier = 0 // In-process (advisory only)
	Tier1 IsolationTier = 1 // Subprocess (advisory only)
	Tier2 IsolationTier = 2 // Verified ephemeral sandbox + external supervisor
	Tier3 IsolationTier = 3 // Tier 2 + separate trusted held-out controller
)

// IsolationProperties enumerates the actual verified properties required for Tier 2/3 (§2).
type IsolationProperties struct {
	EphemeralSandbox       bool `json:"ephemeral_sandbox"`
	ReadOnlyInputs         bool `json:"read_only_inputs"`
	PrivateWritableOutputs bool `json:"private_writable_outputs"`
	CleanHomeTmp           bool `json:"clean_home_tmp"`
	NetworkDenied          bool `json:"network_denied"`
	ResourceLimitsEnforced bool `json:"resource_limits_enforced"`
	ExternalSupervisor     bool `json:"external_supervisor"`
	HeldOutController      bool `json:"held_out_controller,omitempty"`
}

// VerifiedTier2 reports whether every mandatory Tier 2 property is genuinely verified.
func (p IsolationProperties) VerifiedTier2() bool {
	return p.EphemeralSandbox &&
		p.ReadOnlyInputs &&
		p.PrivateWritableOutputs &&
		p.CleanHomeTmp &&
		p.NetworkDenied &&
		p.ResourceLimitsEnforced &&
		p.ExternalSupervisor
}

// VerifiedTier3 reports whether all Tier 2 properties plus held-out controller isolation hold.
func (p IsolationProperties) VerifiedTier3() bool {
	return p.VerifiedTier2() && p.HeldOutController
}

// Counter encodes 64-bit unsigned counters strictly as JSON decimal strings (§2, §5).
type Counter uint64

func (c Counter) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatUint(uint64(c), 10) + `"`), nil
}

func (c *Counter) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return fmt.Errorf("counter must be encoded as a JSON decimal string, got %s", string(trimmed))
	}
	raw := string(trimmed[1 : len(trimmed)-1])
	if raw == "" {
		return errors.New("counter string must not be empty")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return fmt.Errorf("counter must contain ASCII digits only, got %q", raw)
		}
	}
	if len(raw) > 1 && raw[0] == '0' {
		return fmt.Errorf("counter must not have leading zeros, got %q", raw)
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("counter uint64 overflow: %w", err)
	}
	*c = Counter(v)
	return nil
}

// NullableError models the explicit nullable execution_error field where a missing key
// is INVALID and is NEVER treated as JSON null (R36, R46).
type NullableError struct {
	Present bool
	Value   *string
}

// NullExecutionError returns a valid explicitly-null execution_error value.
func NullExecutionError() NullableError {
	return NullableError{Present: true, Value: nil}
}

// SomeExecutionError returns an explicitly populated execution_error value.
func SomeExecutionError(code string) NullableError {
	v := code
	return NullableError{Present: true, Value: &v}
}

// IsExplicitNull returns true iff the field was explicitly present in JSON and set to null.
func (n NullableError) IsExplicitNull() bool {
	return n.Present && n.Value == nil
}

func (n NullableError) MarshalJSON() ([]byte, error) {
	if !n.Present {
		return nil, errors.New("cannot marshal absent execution_error; use NullExecutionError() or SomeExecutionError()")
	}
	if n.Value == nil {
		return []byte("null"), nil
	}
	return json.Marshal(*n.Value)
}

func (n *NullableError) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	n.Present = true
	if bytes.Equal(trimmed, []byte("null")) {
		n.Value = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return fmt.Errorf("execution_error must be null or non-empty string: %w", err)
	}
	if s == "" {
		return errors.New("execution_error string must not be empty; use explicit null for no error")
	}
	n.Value = &s
	return nil
}

// SubjectKind distinguishes reusable design outcomes from candidate-bound implementation outcomes.
type SubjectKind string

const (
	SubjectKindDesign         SubjectKind = "design"
	SubjectKindImplementation SubjectKind = "implementation"
)

// DomainVerdict enumerates verifier domain verdicts (§5).
type DomainVerdict string

const (
	VerdictPass    DomainVerdict = "pass"
	VerdictFail    DomainVerdict = "fail"
	VerdictUnknown DomainVerdict = "unknown"
	VerdictTimeout DomainVerdict = "timeout"
)

// Zone identifies one of the three normative repository zones (§2).
type Zone string

const (
	ZoneSpecRoot  Zone = "spec_root"
	ZoneCodeRoot  Zone = "code_root"
	ZoneEvidence  Zone = "evidence"
	ZoneAmbiguous Zone = "ambiguous"
)

// ChangeClass classifies diffs in non-cancellable pre-flight (§3).
type ChangeClass string

const (
	ChangeClassOrdinary        ChangeClass = "ordinary"
	ChangeClassPreAuthorized   ChangeClass = "pre_authorized"
	ChangeClassReviewRequired  ChangeClass = "review_required"
	ChangeClassPolicyViolation ChangeClass = "policy_violation"
	ChangeClassInconclusive    ChangeClass = "inconclusive"
)

// SourceManifestEntry represents one entry in the canonical source manifest (§5):
// [base64(raw_path), git_mode, object_type, sha256(raw_content)], sorted by raw path bytes.
type SourceManifestEntry struct {
	PathBase64   string `json:"path_base64"`
	GitMode      string `json:"git_mode"`
	ObjectType   string `json:"object_type"`
	SHA256       string `json:"sha256"`
	SubmoduleOID string `json:"submodule_oid,omitempty"`
	LFSPointer   bool   `json:"lfs_pointer,omitempty"`
}

// SourceManifest is the canonical, byte-exact inventory of a Git tree/commit (§5).
type SourceManifest struct {
	SchemaVersion string                `json:"schema_version"`
	CommitOID     string                `json:"commit_oid,omitempty"`
	TreeOID       string                `json:"tree_oid"`
	Entries       []SourceManifestEntry `json:"entries"`
	Digest        string                `json:"digest,omitempty"`
}

// AuthoritativeView represents the single consistent protected view V (§2, §6).
type AuthoritativeView struct {
	Mode                  string `json:"mode"` // "git_only" or "ledger"
	BaseCommit            string `json:"base_commit"`
	LedgerCommit          string `json:"ledger_commit,omitempty"`
	RegressionSetRevision string `json:"regression_set_revision,omitempty"`
	RegressionSetDigest   string `json:"regression_set_digest,omitempty"`
	ViewDigest            string `json:"view_digest"`
}

// PlatformRule pre-declares platform applicability per case; NEVER inferred from t.Skip() (R21).
type PlatformRule struct {
	RequiredPlatforms []string `json:"required_platforms,omitempty"` // e.g. ["linux/amd64", "windows/amd64"]
	ExcludedPlatforms []string `json:"excluded_platforms,omitempty"`
}

// AppliesTo reports whether a case is required to execute on targetPlatform (e.g. "linux/amd64").
func (r PlatformRule) AppliesTo(targetPlatform string) bool {
	for _, ex := range r.ExcludedPlatforms {
		if ex == targetPlatform {
			return false
		}
	}
	if len(r.RequiredPlatforms) == 0 {
		return true
	}
	for _, req := range r.RequiredPlatforms {
		if req == targetPlatform || req == "*" {
			return true
		}
	}
	return false
}

// AssuranceDimensions captures every non-compensable commitment dimension (R07).
type AssuranceDimensions struct {
	MinIsolationTier     IsolationTier `json:"min_isolation_tier"`
	RequireVerifiedTier2 bool          `json:"require_verified_tier2"`
	OracleIndependence   string        `json:"oracle_independence"` // "protected_blackbox" | "protected_pinned" | "held_out" | "proof_replay" | "candidate_self"
	EvidenceKind         string        `json:"evidence_kind"`       // e.g. "go_test_json", "blackbox_tests", "formal_fixtures", "lean_proof"
	CoverageMode         string        `json:"coverage_mode"`       // "enumerated" | "sampled" | "bounded"
	MinBound             Counter       `json:"min_bound"`
	ReplayRequired       bool          `json:"replay_required"`
	AllowedAssumptions   []string      `json:"allowed_assumptions"`
	AllowedAxioms        []string      `json:"allowed_axioms"`
	QualifiedCheckers    []string      `json:"qualified_checkers,omitempty"`
	ToolchainConstraint  string        `json:"toolchain_constraint,omitempty"`
	ProofFormat          string        `json:"proof_format,omitempty"`
	ProvenanceRequired   bool          `json:"provenance_required"`
	FreshnessRequired    bool          `json:"freshness_required"`
	RawDigestsRequired   bool          `json:"raw_digests_required"`
}

// InventoryCase represents one committed case or leaf subtest in the accepted inventory (§3).
type InventoryCase struct {
	ID           string              `json:"id"`
	Suite        string              `json:"suite"`
	Leaf         string              `json:"leaf"`
	ParamID      string              `json:"param_id,omitempty"`
	Purpose      string              `json:"purpose"`
	Profile      string              `json:"profile"`
	PlatformRule PlatformRule        `json:"platform_rule"`
	Commitment   AssuranceDimensions `json:"commitment"`
	ClaimIDs     []string            `json:"claim_ids,omitempty"`
}

// Inventory stores committed obligations per platform/profile (§3).
type Inventory struct {
	SchemaVersion string          `json:"schema_version"`
	Profile       string          `json:"profile"`
	Platform      string          `json:"platform"`
	Cases         []InventoryCase `json:"cases"`
}

// Policy represents `.oath/policy.json` resolved from protected view V (§2, §3).
type Policy struct {
	SchemaVersion          string              `json:"schema_version"`
	ProjectID              string              `json:"project_id"`
	TargetRef              string              `json:"target_ref"`
	Mode                   DeploymentMode      `json:"mode"`
	StrictMode             bool                `json:"strict_mode"`
	TrustEpoch             Counter             `json:"trust_epoch"`
	Salt                   string              `json:"salt"`
	SpecRootPrefixes       []string            `json:"spec_root_prefixes"`
	EvidencePrefixes       []string            `json:"evidence_prefixes"`
	AllowSubmodules        bool                `json:"allow_submodules"`
	AllowLFS               bool                `json:"allow_lfs"`
	AllowMultiAssignment   bool                `json:"allow_multi_assignment"`
	AllowCrossJobImport    bool                `json:"allow_cross_job_import"`
	AllowSelectiveReuse    bool                `json:"allow_selective_reuse"`
	DefaultProfile         string              `json:"default_profile"`
	RequiredProfiles       []string            `json:"required_profiles"`
	RequiredVerifiers      []string            `json:"required_verifiers"`
	HardFloors             AssuranceDimensions `json:"hard_floors"`
	DefaultNewCaseFloor    AssuranceDimensions `json:"default_new_case_floor"`
	AllowedEnvVars         []string            `json:"allowed_env_vars,omitempty"`
	PreDeclaredPlatformMap map[string]PlatformRule `json:"pre_declared_platform_map,omitempty"`
	ControlPatterns        []string            `json:"control_patterns,omitempty"`
	RequiredReviewQuorum   Counter             `json:"required_review_quorum"`
	RequirePersonalSig     bool                `json:"require_personal_sig"`
	MaxInfraRetries        Counter             `json:"max_infra_retries"`
	GlobalWorkerBudget     Counter             `json:"global_worker_budget"`
	AllowSoloMaintainer    bool                `json:"allow_solo_maintainer"`
	Digest                 string              `json:"digest,omitempty"`
}

// CaseOutcomeStatus enumerates normalized per-case execution outcomes.
type CaseOutcomeStatus string

const (
	CasePass       CaseOutcomeStatus = "pass"
	CaseFail       CaseOutcomeStatus = "fail"
	CaseSkip       CaseOutcomeStatus = "skip"
	CaseMissing    CaseOutcomeStatus = "missing"
	CaseDuplicate  CaseOutcomeStatus = "duplicate"
	CaseIncomplete CaseOutcomeStatus = "incomplete"
	CaseXFail      CaseOutcomeStatus = "xfail"
	CaseXPass      CaseOutcomeStatus = "xpass"
	CaseBuildFail  CaseOutcomeStatus = "build_fail"
)

// ObservedCase captures one observed terminal test/subtest event from a qualified adapter.
type ObservedCase struct {
	ID            string            `json:"id"`
	Package       string            `json:"package"`
	Test          string            `json:"test"`
	Leaf          string            `json:"leaf"`
	Purpose       string            `json:"purpose"`
	Status        CaseOutcomeStatus `json:"status"`
	DurationMS    Counter           `json:"duration_ms"`
	TerminalCount Counter           `json:"terminal_count"`
	Platform      string            `json:"platform"`
	Independent   bool              `json:"independent"`
	EventID       string            `json:"event_id,omitempty"`
	Diagnostic    string            `json:"diagnostic,omitempty"`
}

// CaseClaimLink binds an observed terminal case to one or more mapped requirement claims (R32).
type CaseClaimLink struct {
	CaseID    string `json:"case_id"`
	ClaimID   string `json:"claim_id"`
	EventID   string `json:"event_id"`
	Satisfied bool   `json:"satisfied"`
}

// DesignOutcomePayload carries design-specific signed fields (NO candidate tree, NO next_inventory).
type DesignOutcomePayload struct {
	StatementID           string   `json:"statement_id"`
	TargetDigest          string   `json:"target_digest"`
	DomainDigest          string   `json:"domain_digest"`
	TransitiveDeps        []string `json:"transitive_deps"`
	QualificationDigest   string   `json:"qualification_digest"`
	ProofOrModelDigest    string   `json:"proof_or_model_digest,omitempty"`
	ObservedSolverVerdict string   `json:"observed_solver_verdict,omitempty"` // "sat" | "unsat" | "unknown"
}

// ImplOutcomePayload carries implementation-specific signed fields (NO global next_inventory).
type ImplOutcomePayload struct {
	ProducingCommit       string          `json:"producing_commit"`
	CandidateTree         string          `json:"candidate_tree"`
	SourceManifest        SourceManifest  `json:"source_manifest"`
	TestedObjectDigest    string          `json:"tested_object_digest"`
	BuildProvenanceDigest string          `json:"build_provenance_digest,omitempty"`
	EffectiveConfigDigest string          `json:"effective_config_digest"`
	ObservableGitInputs   []string        `json:"observable_git_inputs,omitempty"`
	ExpectedScope         []string        `json:"expected_scope"`
	ObservedCases         []ObservedCase  `json:"observed_cases"`
	CaseClaimLinks        []CaseClaimLink `json:"case_claim_links,omitempty"`
}

// VerifierOutcome is Record 1: shared mandatory signed outcome header for BOTH design and implementation (R36, R45, R46).
type VerifierOutcome struct {
	SchemaVersion            string               `json:"schema_version"`
	ProjectID                string               `json:"project_id"`
	SubjectKind              SubjectKind          `json:"subject_kind"`
	ManifestDigest           string               `json:"manifest_digest"`
	Purpose                  string               `json:"purpose"`
	Group                    string               `json:"group"`
	ObligationRevision       string               `json:"obligation_revision"`
	DependencyManifestDigest string               `json:"dependency_manifest_digest"`
	PolicyDigest             string               `json:"policy_digest"`
	SpecIdentity             string               `json:"spec_identity"`
	TrustEpoch               Counter              `json:"trust_epoch"`
	Salt                     string               `json:"salt"`
	ObservableInputsDigest   string               `json:"observable_inputs_digest"`
	RunID                    string               `json:"run_id"`
	ShardID                  string               `json:"shard_id"`
	VerifierID               string               `json:"verifier_id"`
	VerifierBinaryDigest     string               `json:"verifier_binary_digest"`
	CheckerID                string               `json:"checker_id"`
	CheckerDigest            string               `json:"checker_digest"`
	InvocationDigest         string               `json:"invocation_digest"`
	EnvironmentDigest        string               `json:"environment_digest"`
	Platform                 string               `json:"platform"`
	Profile                  string               `json:"profile"`
	ActualIsolationTier      IsolationTier        `json:"actual_isolation_tier"`
	ActualIsolationProps     IsolationProperties  `json:"actual_isolation_props"`
	TrustDomain              string               `json:"trust_domain"`
	EvidenceKind             string               `json:"evidence_kind"`
	CoverageMode             string               `json:"coverage_mode,omitempty"`
	ToolchainConstraint      string               `json:"toolchain_constraint,omitempty"`
	ProofFormat              string               `json:"proof_format,omitempty"`
	OracleIndependence       string               `json:"oracle_independence"`
	IndependentObserver      bool                 `json:"independent_observer"`
	Complete                 bool                 `json:"complete"`
	Bounds                   Counter              `json:"bounds"`
	Seed                     string               `json:"seed,omitempty"`
	ReplayStatus             string               `json:"replay_status"` // "replayed" | "unreplayed" | "not_applicable"
	ObservedAssumptions      []string             `json:"observed_assumptions,omitempty"`
	PermittedAssumptions     []string             `json:"permitted_assumptions,omitempty"`
	ObservedAxioms           []string             `json:"observed_axioms,omitempty"`
	PermittedAxioms          []string             `json:"permitted_axioms,omitempty"`
	DomainVerdict            DomainVerdict        `json:"domain_verdict"`
	ExecutionError           NullableError        `json:"execution_error"`
	Design                   *DesignOutcomePayload `json:"design,omitempty"`
	Implementation           *ImplOutcomePayload   `json:"implementation,omitempty"`
}

// OpenObligation identifies an unmet obligation in an open GateEvaluation.
type OpenObligation struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	ReasonCode string `json:"reason_code"`
	Detail     string `json:"detail,omitempty"`
}

// OpenDecision identifies a pending human review or exception decision in GateEvaluation.
type OpenDecision struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"` // "meaning" | "prerequisite" | "exception"
	Summary    string `json:"summary"`
	Scope      string `json:"scope,omitempty"`
	ReasonCode string `json:"reason_code"`
}

// DiagnosticFinding is a compact, sanitized, peer-safe diagnostic entry (§1, §5).
type DiagnosticFinding struct {
	ReasonCode     string `json:"reason_code"`
	CaseID         string `json:"case_id,omitempty"`
	Path           string `json:"path,omitempty"`
	Retryable      bool   `json:"retryable"`
	Counterexample string `json:"counterexample,omitempty"`
}

// GateEvaluation is Record 2: open/intermediate/blocked evaluation state (R36, R43, R46).
// Never invents empty next_inventory and never consumes the write-once eligible publication binding.
type GateEvaluation struct {
	SchemaVersion          string              `json:"schema_version"`
	EvalID                 string              `json:"eval_id"`
	ProjectID              string              `json:"project_id"`
	TargetRef              string              `json:"target_ref"`
	BaseCommit             string              `json:"base_commit"`
	CandidateCommit        string              `json:"candidate_commit"`
	CandidateTree          string              `json:"candidate_tree"`
	View                   AuthoritativeView   `json:"view"`
	Status                 GateStatus          `json:"status"`
	ReasonCode             string              `json:"reason_code"`
	Retryable              bool                `json:"retryable"`
	ActivePolicyDigest     string              `json:"active_policy_digest"`
	ExpectedSpecDigest     string              `json:"expected_spec_digest"`
	ActualSpecDigest       string              `json:"actual_spec_digest"`
	ExistingOutcomeDigests []string            `json:"existing_outcome_digests,omitempty"`
	OpenObligations        []OpenObligation    `json:"open_obligations,omitempty"`
	OpenDecisions          []OpenDecision      `json:"open_decisions,omitempty"`
	Findings               []DiagnosticFinding `json:"findings,omitempty"`
	AuditRecordDigest      string              `json:"audit_record_digest,omitempty"`
	EvaluatedAt            time.Time           `json:"evaluated_at"`
}

// AdmissionReceipt is Record 3: signed final gate decision (R36, R37, R45, R46, R50).
// Write-once bound per (project, ref, B, C) STRICTLY when Status == StatusEligible.
type AdmissionReceipt struct {
	SchemaVersion         string             `json:"schema_version"`
	ProjectID             string             `json:"project_id"`
	TargetRef             string             `json:"target_ref"`
	BaseCommit            string             `json:"base_commit"`
	CandidateCommit       string             `json:"candidate_commit"`
	CandidateTree         string             `json:"candidate_tree"`
	SourceManifestDigest  string             `json:"source_manifest_digest"`
	View                  AuthoritativeView  `json:"view"`
	ActivePolicyDigest    string             `json:"active_policy_digest"`
	ProposedPolicyDigest  string             `json:"proposed_policy_digest"`
	ExpectedSpecDigest    string             `json:"expected_spec_digest"`
	ActualSpecDigest      string             `json:"actual_spec_digest"`
	SpecLineageDigest     string             `json:"spec_lineage_digest,omitempty"`
	TrustEpoch            Counter            `json:"trust_epoch"`
	RequiredSigners       []string           `json:"required_signers"`
	AssignmentSnapshot    AssignmentSnapshot `json:"assignment_snapshot"`
	RequiredProfiles      []string           `json:"required_profiles"`
	RequiredVerifiers     []string           `json:"required_verifiers"`
	ExpectedInventory     Inventory          `json:"expected_inventory"`
	ObservedCases         []ObservedCase     `json:"observed_cases"`
	NextInventory         Inventory          `json:"next_inventory"`
	SealedGroupIDs        []string           `json:"sealed_group_ids"`
	SealedRunIDs          []string           `json:"sealed_run_ids"`
	DesignEvidenceDigests []string           `json:"design_evidence_digests,omitempty"`
	ImplEvidenceDigests   []string           `json:"impl_evidence_digests"`
	ApprovalRefs          []string           `json:"approval_refs,omitempty"`
	WaiverRefs            []string           `json:"waiver_refs,omitempty"`
	RevocationCheckDigest string             `json:"revocation_check_digest,omitempty"`
	ExpiresAt             *time.Time         `json:"expires_at,omitempty"`
	Status                GateStatus         `json:"status"`
	IssuedAt              time.Time          `json:"issued_at"`
}

// AssignmentState represents lifecycle states of a protected review assignment (§2).
type AssignmentState string

const (
	AssignmentNone             AssignmentState = "none" // authoritative absence
	AssignmentPending          AssignmentState = "pending"
	AssignmentApproved         AssignmentState = "approved"
	AssignmentWithdrawn        AssignmentState = "withdrawn"
	AssignmentSuperseded       AssignmentState = "superseded"
	AssignmentReturnedToParent AssignmentState = "returned_to_parent"
)

// AssignmentKey uniquely identifies a protected review/change assignment (§2).
type AssignmentKey struct {
	Provider  string `json:"provider"`
	ProjectID string `json:"project_id"`
	TargetRef string `json:"target_ref"`
	ChangeID  string `json:"change_id"`
}

// AssignmentRecord captures one immutable registered revision of a protected spec handoff (R37-R42).
type AssignmentRecord struct {
	Key                  AssignmentKey   `json:"key"`
	Scope                string          `json:"scope"`
	Revision             Counter         `json:"revision"`
	PredecessorRevision  *Counter        `json:"predecessor_revision,omitempty"`
	State                AssignmentState `json:"state"`
	Actor                string          `json:"actor"`
	ActorRole            string          `json:"actor_role"`
	EventID              string          `json:"event_id"`
	ParentSpecDigest     string          `json:"parent_spec_digest"`
	ProposalDigest       string          `json:"proposal_digest,omitempty"`
	CanonicalDeltaDigest string          `json:"canonical_delta_digest,omitempty"`
	EffectiveSpecDigest  string          `json:"effective_spec_digest,omitempty"`
	RenderedRevisionHash string          `json:"rendered_revision_hash,omitempty"`
	AuthorizationProof   string          `json:"authorization_proof,omitempty"`
	SuccessorRevision    *Counter        `json:"successor_revision,omitempty"`
	Revoked              bool            `json:"revoked,omitempty"`
	ExpiresAt            *time.Time      `json:"expires_at,omitempty"`
	RecordedAt           time.Time       `json:"recorded_at"`
}

// AssignmentSnapshot captures the complete contributing assignment state at evaluation time.
type AssignmentSnapshot struct {
	SnapshotID          string             `json:"snapshot_id"`
	AuthoritativeLookup bool               `json:"authoritative_lookup"`
	AuthoritativeAbsent bool               `json:"authoritative_absent"`
	Assignments         []AssignmentRecord `json:"assignments,omitempty"`
}

// Waiver represents a detached, transition-specific signed exception envelope (R47).
type Waiver struct {
	SchemaVersion       string     `json:"schema_version"`
	WaiverID            string     `json:"waiver_id"`
	ProjectID           string     `json:"project_id"`
	TargetRef           string     `json:"target_ref"`
	BaseCommit          string     `json:"base_commit"`
	CandidateCommit     string     `json:"candidate_commit"`
	TreeDigest          string     `json:"tree_digest"`
	DiffDigest          string     `json:"diff_digest"`
	OldPolicyDigest     string     `json:"old_policy_digest"`
	NewPolicyDigest     string     `json:"new_policy_digest"`
	OldSpecDigest       string     `json:"old_spec_digest"`
	NewSpecDigest       string     `json:"new_spec_digest"`
	AffectedCases       []string   `json:"affected_cases,omitempty"`
	AffectedControls    []string   `json:"affected_controls,omitempty"`
	PermittedChange     string     `json:"permitted_change"`
	Reason              string     `json:"reason"`
	SignerID            string     `json:"signer_id"`
	SignerRole          string     `json:"signer_role"`
	PersonalProofRef    string     `json:"personal_proof_ref,omitempty"`
	QuorumSigners       []string   `json:"quorum_signers,omitempty"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	OneUse              bool       `json:"one_use"`
	DistinctFromMeaning bool       `json:"distinct_from_meaning"`
}

// InTotoSubject is a standard in-toto Statement v1 subject entry.
type InTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// InTotoStatement is a standard in-toto Statement v1 payload carried inside DSSE.
type InTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []InTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// DSSESignature represents one signature entry inside a DSSE envelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope is the Dead Simple Signing Envelope container (§5).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // base64 standard encoding
	Signatures  []DSSESignature `json:"signatures"`
}

// AuditRecord stores quarantined raw diagnostics in auditor-only storage (R52).
type AuditRecord struct {
	SchemaVersion   string    `json:"schema_version"`
	AuditID         string    `json:"audit_id"`
	IntegrityDigest string    `json:"integrity_digest"`
	ByteSize        Counter   `json:"byte_size"`
	StoredDigest    string    `json:"stored_digest,omitempty"`
	StoredByteSize  Counter   `json:"stored_byte_size,omitempty"`
	Truncated       bool      `json:"truncated"`
	RetentionPolicy string    `json:"retention_policy"`
	ReasonCode      string    `json:"reason_code"`
	StoredPath      string    `json:"stored_path,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// CLISummary is the single bounded JSON object emitted on stdout with --json (§1).
type CLISummary struct {
	Scope            string              `json:"scope"`
	Mode             DeploymentMode      `json:"mode"`
	Status           GateStatus          `json:"status"`
	Reason           string              `json:"reason,omitempty"`
	CaseID           string              `json:"case_id,omitempty"`
	Retryable        bool                `json:"retryable"`
	BaseCommit       string              `json:"base_commit,omitempty"`
	Candidate        string              `json:"candidate_commit,omitempty"`
	SelectedPackages []string            `json:"selected_packages,omitempty"`
	FullScope        *bool               `json:"full_scope,omitempty"`
	OpenCount        int                 `json:"open_count,omitempty"`
	Findings         []DiagnosticFinding `json:"findings,omitempty"`
	ReceiptHash      string              `json:"receipt_hash,omitempty"`
}
