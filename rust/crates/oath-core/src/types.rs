use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

// Normative schema constants matching pkg/oath/types.go (v3.5.1 Frozen Baseline).
pub const SCHEMA_VERSION_SOURCE_MANIFEST: &str = "oath.source-manifest/v1";
pub const SCHEMA_VERSION_POLICY: &str = "oath.policy/v1";
pub const SCHEMA_VERSION_VERIFIER_OUTCOME: &str = "oath.verifier/v1.2";
pub const SCHEMA_VERSION_GATE_EVALUATION: &str = "oath.eval/v1";
pub const SCHEMA_VERSION_ADMISSION: &str = "oath.admission/v1";
pub const SCHEMA_VERSION_WAIVER: &str = "oath.waiver/v1";

pub const MAX_PEER_WITNESS_BYTES: usize = 4096;

// Allowlisted public reason codes (pkg/oath/errors.go).
pub const REASON_OK: &str = "ok";
pub const REASON_REQUIRED_CASE_MISSING: &str = "required_case_missing";
pub const REASON_REQUIRED_CASE_FAILED: &str = "required_case_failed";
pub const REASON_REQUIRED_CASE_SKIPPED: &str = "required_case_skipped";
pub const REASON_DUPLICATE_TERMINAL_EVENT: &str = "duplicate_terminal_event";
pub const REASON_INCOMPLETE_EXECUTION: &str = "incomplete_execution";
pub const REASON_ZERO_TEST_SUITE: &str = "zero_test_suite";
pub const REASON_BUILD_FAILED: &str = "build_failed";
pub const REASON_ASSURANCE_DOWNGRADE: &str = "assurance_downgrade";
pub const REASON_HARD_FLOOR_VIOLATION: &str = "hard_floor_violation";
pub const REASON_UNCLASSIFIED_CASE: &str = "unclassified_case";
pub const REASON_CONTROL_CHANGE_UNAPPROVED: &str = "control_change_unapproved";
pub const REASON_PROHIBITED_CONTROL_MUTATION: &str = "prohibited_control_mutation";
pub const REASON_ESCAPING_SYMLINK_OR_COLLISION: &str = "escaping_symlink_or_collision";
pub const REASON_ZONE_AMBIGUOUS: &str = "zone_ambiguous";
pub const REASON_MISSING_INDEPENDENT_OBSERVER: &str = "missing_independent_observer";
pub const REASON_UNVERIFIED_ISOLATION: &str = "unverified_isolation";
pub const REASON_INVALID_SIGNATURE_OR_SCHEMA: &str = "invalid_signature_or_schema";
pub const REASON_DUPLICATE_JSON_KEY: &str = "duplicate_json_key";
pub const REASON_MISSING_EXECUTION_ERROR_FIELD: &str = "missing_execution_error_field";
pub const REASON_SALT_MISMATCH: &str = "salt_mismatch";
pub const REASON_OBSERVABLE_INPUTS_MISMATCH: &str = "observable_inputs_mismatch";
pub const REASON_SUBJECT_KIND_MISMATCH: &str = "subject_kind_mismatch";
pub const REASON_SPEC_MISMATCH: &str = "spec_mismatch";
pub const REASON_SPEC_UNAPPROVED_EDIT: &str = "spec_unapproved_edit";
pub const REASON_SPEC_TRACKED_DETACHED_CLASH: &str = "spec_tracked_detached_conflict";
pub const REASON_ASSIGNMENT_MISSING: &str = "assignment_missing";
pub const REASON_ASSIGNMENT_PENDING: &str = "assignment_pending";
pub const REASON_ASSIGNMENT_INVALID: &str = "assignment_invalid";
pub const REASON_MULTI_ASSIGNMENT_UNSUPPORTED: &str = "multi_assignment_unsupported";
pub const REASON_CROSS_JOB_IMPORT_UNSUPPORTED: &str = "cross_job_import_unsupported";
pub const REASON_BASELINE_UNAVAILABLE: &str = "baseline_unavailable";
pub const REASON_MIGRATION_UNSUPPORTED: &str = "migration_unsupported";
pub const REASON_ORACLE_NOT_QUALIFIED: &str = "oracle_not_qualified";
pub const REASON_HEAD_ADVANCED: &str = "head_advanced";
pub const REASON_SPEC_ADVANCED: &str = "spec_advanced";
pub const REASON_ASSIGNMENT_ADVANCED: &str = "assignment_advanced";
pub const REASON_RECEIPT_ALREADY_BOUND: &str = "receipt_already_bound";
pub const REASON_AUTHORITATIVE_CONFLICT: &str = "authoritative_conflict";
pub const REASON_WAIVER_INVALID: &str = "waiver_invalid";
pub const REASON_WAIVER_ALREADY_CONSUMED: &str = "waiver_already_consumed";
pub const REASON_WAIVER_EXPIRED: &str = "waiver_expired";
pub const REASON_WRITER_NOT_QUALIFIED: &str = "writer_not_qualified";
pub const REASON_COMPETING_WRITE_PATH: &str = "competing_write_path";
pub const REASON_INFRA_FAULT: &str = "infra_fault";
pub const REASON_STREAM_TRUNCATED: &str = "stream_truncated";
pub const REASON_CACHE_ISOLATION_VIOLATION: &str = "cache_isolation_violation";
pub const REASON_POLICY_VIOLATION: &str = "policy_violation";

pub fn is_allowlisted_reason_code(code: &str) -> bool {
    matches!(
        code,
        REASON_OK
            | REASON_REQUIRED_CASE_MISSING
            | REASON_REQUIRED_CASE_FAILED
            | REASON_REQUIRED_CASE_SKIPPED
            | REASON_DUPLICATE_TERMINAL_EVENT
            | REASON_INCOMPLETE_EXECUTION
            | REASON_ZERO_TEST_SUITE
            | REASON_BUILD_FAILED
            | REASON_ASSURANCE_DOWNGRADE
            | REASON_HARD_FLOOR_VIOLATION
            | REASON_UNCLASSIFIED_CASE
            | REASON_CONTROL_CHANGE_UNAPPROVED
            | REASON_PROHIBITED_CONTROL_MUTATION
            | REASON_ESCAPING_SYMLINK_OR_COLLISION
            | REASON_ZONE_AMBIGUOUS
            | REASON_MISSING_INDEPENDENT_OBSERVER
            | REASON_UNVERIFIED_ISOLATION
            | REASON_INVALID_SIGNATURE_OR_SCHEMA
            | REASON_DUPLICATE_JSON_KEY
            | REASON_MISSING_EXECUTION_ERROR_FIELD
            | REASON_SALT_MISMATCH
            | REASON_OBSERVABLE_INPUTS_MISMATCH
            | REASON_SUBJECT_KIND_MISMATCH
            | REASON_SPEC_MISMATCH
            | REASON_SPEC_UNAPPROVED_EDIT
            | REASON_SPEC_TRACKED_DETACHED_CLASH
            | REASON_ASSIGNMENT_MISSING
            | REASON_ASSIGNMENT_PENDING
            | REASON_ASSIGNMENT_INVALID
            | REASON_MULTI_ASSIGNMENT_UNSUPPORTED
            | REASON_CROSS_JOB_IMPORT_UNSUPPORTED
            | REASON_BASELINE_UNAVAILABLE
            | REASON_MIGRATION_UNSUPPORTED
            | REASON_ORACLE_NOT_QUALIFIED
            | REASON_HEAD_ADVANCED
            | REASON_SPEC_ADVANCED
            | REASON_ASSIGNMENT_ADVANCED
            | REASON_RECEIPT_ALREADY_BOUND
            | REASON_AUTHORITATIVE_CONFLICT
            | REASON_WAIVER_INVALID
            | REASON_WAIVER_ALREADY_CONSUMED
            | REASON_WAIVER_EXPIRED
            | REASON_WRITER_NOT_QUALIFIED
            | REASON_COMPETING_WRITE_PATH
            | REASON_INFRA_FAULT
            | REASON_STREAM_TRUNCATED
            | REASON_CACHE_ISOLATION_VIOLATION
            | REASON_POLICY_VIOLATION
    )
}

pub fn safe_reason_code(code: &str) -> &'static str {
    match code {
        REASON_OK => REASON_OK,
        REASON_REQUIRED_CASE_MISSING => REASON_REQUIRED_CASE_MISSING,
        REASON_REQUIRED_CASE_FAILED => REASON_REQUIRED_CASE_FAILED,
        REASON_REQUIRED_CASE_SKIPPED => REASON_REQUIRED_CASE_SKIPPED,
        REASON_DUPLICATE_TERMINAL_EVENT => REASON_DUPLICATE_TERMINAL_EVENT,
        REASON_INCOMPLETE_EXECUTION => REASON_INCOMPLETE_EXECUTION,
        REASON_ZERO_TEST_SUITE => REASON_ZERO_TEST_SUITE,
        REASON_BUILD_FAILED => REASON_BUILD_FAILED,
        REASON_ASSURANCE_DOWNGRADE => REASON_ASSURANCE_DOWNGRADE,
        REASON_HARD_FLOOR_VIOLATION => REASON_HARD_FLOOR_VIOLATION,
        REASON_UNCLASSIFIED_CASE => REASON_UNCLASSIFIED_CASE,
        REASON_CONTROL_CHANGE_UNAPPROVED => REASON_CONTROL_CHANGE_UNAPPROVED,
        REASON_PROHIBITED_CONTROL_MUTATION => REASON_PROHIBITED_CONTROL_MUTATION,
        REASON_ESCAPING_SYMLINK_OR_COLLISION => REASON_ESCAPING_SYMLINK_OR_COLLISION,
        REASON_ZONE_AMBIGUOUS => REASON_ZONE_AMBIGUOUS,
        REASON_MISSING_INDEPENDENT_OBSERVER => REASON_MISSING_INDEPENDENT_OBSERVER,
        REASON_UNVERIFIED_ISOLATION => REASON_UNVERIFIED_ISOLATION,
        REASON_INVALID_SIGNATURE_OR_SCHEMA => REASON_INVALID_SIGNATURE_OR_SCHEMA,
        REASON_DUPLICATE_JSON_KEY => REASON_DUPLICATE_JSON_KEY,
        REASON_MISSING_EXECUTION_ERROR_FIELD => REASON_MISSING_EXECUTION_ERROR_FIELD,
        REASON_SALT_MISMATCH => REASON_SALT_MISMATCH,
        REASON_OBSERVABLE_INPUTS_MISMATCH => REASON_OBSERVABLE_INPUTS_MISMATCH,
        REASON_SUBJECT_KIND_MISMATCH => REASON_SUBJECT_KIND_MISMATCH,
        REASON_SPEC_MISMATCH => REASON_SPEC_MISMATCH,
        REASON_SPEC_UNAPPROVED_EDIT => REASON_SPEC_UNAPPROVED_EDIT,
        REASON_SPEC_TRACKED_DETACHED_CLASH => REASON_SPEC_TRACKED_DETACHED_CLASH,
        REASON_ASSIGNMENT_MISSING => REASON_ASSIGNMENT_MISSING,
        REASON_ASSIGNMENT_PENDING => REASON_ASSIGNMENT_PENDING,
        REASON_ASSIGNMENT_INVALID => REASON_ASSIGNMENT_INVALID,
        REASON_MULTI_ASSIGNMENT_UNSUPPORTED => REASON_MULTI_ASSIGNMENT_UNSUPPORTED,
        REASON_CROSS_JOB_IMPORT_UNSUPPORTED => REASON_CROSS_JOB_IMPORT_UNSUPPORTED,
        REASON_BASELINE_UNAVAILABLE => REASON_BASELINE_UNAVAILABLE,
        REASON_MIGRATION_UNSUPPORTED => REASON_MIGRATION_UNSUPPORTED,
        REASON_ORACLE_NOT_QUALIFIED => REASON_ORACLE_NOT_QUALIFIED,
        REASON_HEAD_ADVANCED => REASON_HEAD_ADVANCED,
        REASON_SPEC_ADVANCED => REASON_SPEC_ADVANCED,
        REASON_ASSIGNMENT_ADVANCED => REASON_ASSIGNMENT_ADVANCED,
        REASON_RECEIPT_ALREADY_BOUND => REASON_RECEIPT_ALREADY_BOUND,
        REASON_AUTHORITATIVE_CONFLICT => REASON_AUTHORITATIVE_CONFLICT,
        REASON_WAIVER_INVALID => REASON_WAIVER_INVALID,
        REASON_WAIVER_ALREADY_CONSUMED => REASON_WAIVER_ALREADY_CONSUMED,
        REASON_WAIVER_EXPIRED => REASON_WAIVER_EXPIRED,
        REASON_WRITER_NOT_QUALIFIED => REASON_WRITER_NOT_QUALIFIED,
        REASON_COMPETING_WRITE_PATH => REASON_COMPETING_WRITE_PATH,
        REASON_INFRA_FAULT => REASON_INFRA_FAULT,
        REASON_STREAM_TRUNCATED => REASON_STREAM_TRUNCATED,
        REASON_CACHE_ISOLATION_VIOLATION => REASON_CACHE_ISOLATION_VIOLATION,
        _ => REASON_POLICY_VIOLATION,
    }
}

/// Normative CLI exit codes (§1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Success = 0,
    Failed = 1,
    Incomplete = 2,
    ReviewRequired = 3,
    Stale = 4,
    PolicyViolation = 5,
}

impl ExitCode {
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Normative gate evaluation states (§5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStatus {
    Eligible,
    Landed,
    Failed,
    ReviewRequired,
    Inconclusive,
    Stale,
    PolicyViolation,
}

impl GateStatus {
    pub fn exit_code(self) -> ExitCode {
        match self {
            GateStatus::Eligible | GateStatus::Landed => ExitCode::Success,
            GateStatus::Failed => ExitCode::Failed,
            GateStatus::Inconclusive => ExitCode::Incomplete,
            GateStatus::ReviewRequired => ExitCode::ReviewRequired,
            GateStatus::Stale => ExitCode::Stale,
            GateStatus::PolicyViolation => ExitCode::PolicyViolation,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GateStatus::Eligible => "eligible",
            GateStatus::Landed => "landed",
            GateStatus::Failed => "failed",
            GateStatus::ReviewRequired => "review_required",
            GateStatus::Inconclusive => "inconclusive",
            GateStatus::Stale => "stale",
            GateStatus::PolicyViolation => "policy_violation",
        }
    }
}

impl fmt::Display for GateStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deployment operating modes (§2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeploymentMode {
    #[serde(rename = "A")]
    Local,
    #[serde(rename = "B1")]
    Observe,
    #[serde(rename = "B2")]
    Enforced,
    #[serde(rename = "C")]
    Dedicated,
}

impl DeploymentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DeploymentMode::Local => "A",
            DeploymentMode::Observe => "B1",
            DeploymentMode::Enforced => "B2",
            DeploymentMode::Dedicated => "C",
        }
    }
}

/// Repository zones (§2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Zone {
    Ambiguous,
    CodeRoot,
    Evidence,
    SpecRoot,
}

impl Zone {
    pub fn as_str(self) -> &'static str {
        match self {
            Zone::SpecRoot => "spec_root",
            Zone::CodeRoot => "code_root",
            Zone::Evidence => "evidence",
            Zone::Ambiguous => "ambiguous",
        }
    }
}

/// Diff change classifications (§3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeClass {
    Ordinary,
    PreAuthorized,
    ReviewRequired,
    PolicyViolation,
    Inconclusive,
}

impl ChangeClass {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeClass::Ordinary => "ordinary",
            ChangeClass::PreAuthorized => "pre_authorized",
            ChangeClass::ReviewRequired => "review_required",
            ChangeClass::PolicyViolation => "policy_violation",
            ChangeClass::Inconclusive => "inconclusive",
        }
    }
}

/// 64-bit unsigned counter encoded strictly as a JSON decimal string (§2, §5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Counter(pub u64);

impl Serialize for Counter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Counter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw.is_empty() {
            return Err(serde::de::Error::custom("counter string must not be empty"));
        }
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(serde::de::Error::custom(format!(
                "counter must contain ASCII digits only, got {raw:?}"
            )));
        }
        if raw.len() > 1 && raw.starts_with('0') {
            return Err(serde::de::Error::custom(format!(
                "counter must not have leading zeros, got {raw:?}"
            )));
        }
        let val = raw
            .parse::<u64>()
            .map_err(|e| serde::de::Error::custom(format!("counter uint64 overflow: {e}")))?;
        Ok(Counter(val))
    }
}

/// One entry in the canonical source manifest (§5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceManifestEntry {
    pub path_base64: String,
    pub git_mode: String,
    pub object_type: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub submodule_oid: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lfs_pointer: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Canonical, byte-exact inventory of a Git tree/commit (§5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceManifest {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit_oid: String,
    pub tree_oid: String,
    pub entries: Vec<SourceManifestEntry>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
}

fn opt_vec_is_empty<T>(v: &Option<Vec<T>>) -> bool {
    v.as_ref().is_none_or(|vec| vec.is_empty())
}

fn opt_map_is_empty<K, V>(v: &Option<BTreeMap<K, V>>) -> bool {
    v.as_ref().is_none_or(|m| m.is_empty())
}

/// Pre-declared platform applicability rule (R21).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformRule {
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub required_platforms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub excluded_platforms: Option<Vec<String>>,
}

/// Non-compensable assurance commitment dimensions (R07).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssuranceDimensions {
    #[serde(default)]
    pub min_isolation_tier: i32,
    #[serde(default)]
    pub require_verified_tier2: bool,
    #[serde(default)]
    pub oracle_independence: String,
    #[serde(default)]
    pub evidence_kind: String,
    #[serde(default)]
    pub coverage_mode: String,
    #[serde(default)]
    pub min_bound: Counter,
    #[serde(default)]
    pub replay_required: bool,
    #[serde(default)]
    pub allowed_assumptions: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_axioms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub qualified_checkers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub toolchain_constraint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proof_format: String,
    #[serde(default)]
    pub provenance_required: bool,
    #[serde(default)]
    pub freshness_required: bool,
    #[serde(default)]
    pub raw_digests_required: bool,
}

/// `.oath/policy.json` resolved from protected base commit `B` (§2, §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub strict_mode: bool,
    #[serde(default)]
    pub trust_epoch: Counter,
    #[serde(default)]
    pub salt: String,
    #[serde(default)]
    pub spec_root_prefixes: Option<Vec<String>>,
    #[serde(default)]
    pub evidence_prefixes: Option<Vec<String>>,
    #[serde(default)]
    pub allow_submodules: bool,
    #[serde(default)]
    pub allow_lfs: bool,
    #[serde(default)]
    pub allow_multi_assignment: bool,
    #[serde(default)]
    pub allow_cross_job_import: bool,
    #[serde(default)]
    pub allow_selective_reuse: bool,
    #[serde(default)]
    pub default_profile: String,
    #[serde(default)]
    pub required_profiles: Option<Vec<String>>,
    #[serde(default)]
    pub required_verifiers: Option<Vec<String>>,
    #[serde(default)]
    pub hard_floors: AssuranceDimensions,
    #[serde(default)]
    pub default_new_case_floor: AssuranceDimensions,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub allowed_env_vars: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_map_is_empty")]
    pub pre_declared_platform_map: Option<BTreeMap<String, PlatformRule>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub control_patterns: Option<Vec<String>>,
    #[serde(default)]
    pub required_review_quorum: Counter,
    #[serde(default)]
    pub require_personal_sig: bool,
    #[serde(default)]
    pub max_infra_retries: Counter,
    #[serde(default)]
    pub global_worker_budget: Counter,
    #[serde(default)]
    pub allow_solo_maintainer: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
}

/// Compact, sanitized, peer-safe diagnostic finding (§1, §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub case_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub counterexample: String,
}

/// Pending human review or exception decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDecision {
    pub id: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    pub reason_code: String,
}

/// Pre-flight diff classification result over `B -> T` (§3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffClassificationResult {
    pub class: ChangeClass,
    pub diff_digest: String,
    pub touched_zones: Option<Vec<Zone>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_paths_touched: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_paths_touched: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prohibited_findings: Option<Vec<DiagnosticFinding>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_reasons: Option<Vec<OpenDecision>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_collisions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escaping_symlinks: Option<Vec<String>>,
}

/// Single bounded JSON object emitted on stdout with `--json` (§1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CLISummary {
    pub scope: String,
    pub mode: DeploymentMode,
    pub status: GateStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub case_id: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_commit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub candidate_commit: String,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub selected_packages: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_scope: Option<bool>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub open_count: usize,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub findings: Option<Vec<DiagnosticFinding>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub receipt_hash: String,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Structured Oath error carrying normative GateStatus and allowlisted reason code.
#[derive(Debug, Error)]
pub enum OathError {
    #[error("{status} ({reason_code}): {message}")]
    Gate {
        status: GateStatus,
        reason_code: &'static str,
        message: String,
        retryable: bool,
    },

    #[error("git error: {0}")]
    Git(#[from] git_core::GitError),
}

impl OathError {
    pub fn gate(
        status: GateStatus,
        reason_code: &str,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        Self::Gate {
            status,
            reason_code: safe_reason_code(reason_code),
            message: message.into(),
            retryable,
        }
    }

    pub fn gate_details(&self, fallback_status: GateStatus, fallback_reason: &'static str) -> (GateStatus, &'static str, bool) {
        match self {
            OathError::Gate {
                status,
                reason_code,
                retryable,
                ..
            } => (*status, *reason_code, *retryable),
            OathError::Git(git_core::GitError::DuplicatePath(_)) => (
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                false,
            ),
            OathError::Git(git_core::GitError::PathViolation(_)) => (
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                false,
            ),
            OathError::Git(_) => (fallback_status, fallback_reason, false),
        }
    }
}
