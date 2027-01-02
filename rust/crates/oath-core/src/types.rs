use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

// Normative schema & predicate constants matching pkg/oath/types.go (v3.5.1 Frozen Baseline).
pub const DSSE_PAYLOAD_TYPE_IN_TOTO: &str = "application/vnd.in-toto+json";
pub const IN_TOTO_STATEMENT_TYPE_V1: &str = "https://in-toto.io/Statement/v1";

pub const PREDICATE_TYPE_VERIFIER_OUTCOME: &str = "https://oath.dev/verifier/v1.2";
pub const PREDICATE_TYPE_GATE_EVALUATION: &str = "https://oath.dev/eval/v1";
pub const PREDICATE_TYPE_ADMISSION: &str = "https://oath.dev/admission/v1";
pub const PREDICATE_TYPE_WAIVER: &str = "https://oath.dev/waiver/v1";
pub const PREDICATE_TYPE_SPEC_CHANGE: &str = "https://oath.dev/spec-change/v1";
pub const PREDICATE_TYPE_PROVENANCE: &str = "https://oath.dev/provenance/v1";

pub const SCHEMA_VERSION_SOURCE_MANIFEST: &str = "oath.source-manifest/v1";
pub const SCHEMA_VERSION_POLICY: &str = "oath.policy/v1";
pub const SCHEMA_VERSION_VERIFIER_OUTCOME: &str = "oath.verifier/v1.2";
pub const SCHEMA_VERSION_GATE_EVALUATION: &str = "oath.eval/v1";
pub const SCHEMA_VERSION_ADMISSION: &str = "oath.admission/v1";
pub const SCHEMA_VERSION_WAIVER: &str = "oath.waiver/v1";

pub const SSHSIG_NAMESPACE_VERIFIER: &str = "oath-verifier-v1";
pub const SSHSIG_NAMESPACE_ADMISSION: &str = "oath-admission-v1";
pub const SSHSIG_NAMESPACE_WAIVER: &str = "oath-waiver-v1";
pub const SSHSIG_NAMESPACE_APPROVAL: &str = "oath-approval-v1";
pub const SSHSIG_NAMESPACE_SPEC: &str = "oath-spec-v1";
pub const SSHSIG_NAMESPACE_PROVENANCE: &str = "oath-provenance-v1";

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

impl PlatformRule {
    /// Reports whether a case is required to execute on `target_platform` (e.g. `"linux/amd64"`).
    pub fn applies_to(&self, target_platform: &str) -> bool {
        if let Some(excluded) = &self.excluded_platforms
            && excluded.iter().any(|ex| ex == target_platform)
        {
            return false;
        }
        match &self.required_platforms {
            None => true,
            Some(req) if req.is_empty() => true,
            Some(req) => req.iter().any(|r| r == target_platform || r == "*"),
        }
    }
}

/// Verified isolation tier (§2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IsolationTier {
    #[default]
    Tier0 = 0,
    Tier1 = 1,
    Tier2 = 2,
    Tier3 = 3,
}

impl Serialize for IsolationTier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(*self as i32)
    }
}

impl<'de> Deserialize<'de> for IsolationTier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match i32::deserialize(deserializer)? {
            0 => Ok(IsolationTier::Tier0),
            1 => Ok(IsolationTier::Tier1),
            2 => Ok(IsolationTier::Tier2),
            3 => Ok(IsolationTier::Tier3),
            other => Err(serde::de::Error::custom(format!(
                "invalid isolation tier {other}"
            ))),
        }
    }
}

/// Actual verified properties required for Tier 2/3 (§2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationProperties {
    #[serde(default)]
    pub ephemeral_sandbox: bool,
    #[serde(default)]
    pub read_only_inputs: bool,
    #[serde(default)]
    pub private_writable_outputs: bool,
    #[serde(default)]
    pub clean_home_tmp: bool,
    #[serde(default)]
    pub network_denied: bool,
    #[serde(default)]
    pub resource_limits_enforced: bool,
    #[serde(default)]
    pub external_supervisor: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub held_out_controller: bool,
}

impl IsolationProperties {
    pub fn verified_tier2(&self) -> bool {
        self.ephemeral_sandbox
            && self.read_only_inputs
            && self.private_writable_outputs
            && self.clean_home_tmp
            && self.network_denied
            && self.resource_limits_enforced
            && self.external_supervisor
    }

    pub fn verified_tier3(&self) -> bool {
        self.verified_tier2() && self.held_out_controller
    }
}

/// Explicit nullable `execution_error` field where absence is INVALID and NEVER treated as `null` (R36, R46).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NullableError {
    pub present: bool,
    pub value: Option<String>,
}

impl NullableError {
    pub fn null() -> Self {
        Self {
            present: true,
            value: None,
        }
    }

    pub fn some(code: impl Into<String>) -> Self {
        Self {
            present: true,
            value: Some(code.into()),
        }
    }

    pub fn absent() -> Self {
        Self {
            present: false,
            value: None,
        }
    }

    pub fn is_explicit_null(&self) -> bool {
        self.present && self.value.is_none()
    }
}

impl Serialize for NullableError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.present {
            return Err(serde::ser::Error::custom(
                "cannot marshal absent execution_error; use NullableError::null() or NullableError::some()",
            ));
        }
        match &self.value {
            None => serializer.serialize_none(),
            Some(s) => {
                if s.is_empty() {
                    return Err(serde::ser::Error::custom(
                        "execution_error string must not be empty; use explicit null",
                    ));
                }
                serializer.serialize_str(s)
            }
        }
    }
}

impl<'de> Deserialize<'de> for NullableError {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        if let Some(ref s) = opt
            && s.is_empty()
        {
            return Err(serde::de::Error::custom(
                "execution_error string must not be empty; use explicit null for no error",
            ));
        }
        Ok(Self {
            present: true,
            value: opt,
        })
    }
}

/// Distinguishes reusable design outcomes from candidate-bound implementation outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    Design,
    Implementation,
}

impl SubjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SubjectKind::Design => "design",
            SubjectKind::Implementation => "implementation",
        }
    }
}

/// Verifier domain verdicts (§5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainVerdict {
    Pass,
    Fail,
    Unknown,
    Timeout,
}

impl DomainVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            DomainVerdict::Pass => "pass",
            DomainVerdict::Fail => "fail",
            DomainVerdict::Unknown => "unknown",
            DomainVerdict::Timeout => "timeout",
        }
    }
}

/// Single consistent protected view V (§2, §6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeView {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub base_commit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ledger_commit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub regression_set_revision: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub regression_set_digest: String,
    #[serde(default)]
    pub view_digest: String,
}

/// One committed case or leaf subtest in the accepted inventory (§3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryCase {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub suite: String,
    #[serde(default)]
    pub leaf: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub param_id: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub platform_rule: PlatformRule,
    #[serde(default)]
    pub commitment: AssuranceDimensions,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub claim_ids: Option<Vec<String>>,
}

/// Committed obligations per platform/profile (§3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub cases: Vec<InventoryCase>,
}

/// Normalized per-case execution outcome statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseOutcomeStatus {
    Pass,
    Fail,
    Skip,
    Missing,
    Duplicate,
    Incomplete,
    Xfail,
    Xpass,
    BuildFail,
}

/// One observed terminal test/subtest event from a qualified adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedCase {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub test: String,
    #[serde(default)]
    pub leaf: String,
    #[serde(default)]
    pub purpose: String,
    pub status: CaseOutcomeStatus,
    #[serde(default)]
    pub duration_ms: Counter,
    #[serde(default)]
    pub terminal_count: Counter,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub independent: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub diagnostic: String,
}

/// Binds an observed terminal case to mapped requirement claims (R32).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseClaimLink {
    pub case_id: String,
    pub claim_id: String,
    pub event_id: String,
    pub satisfied: bool,
}

/// Design-specific signed outcome payload (NO candidate tree, NO next_inventory).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesignOutcomePayload {
    #[serde(default)]
    pub statement_id: String,
    #[serde(default)]
    pub target_digest: String,
    #[serde(default)]
    pub domain_digest: String,
    #[serde(default)]
    pub transitive_deps: Option<Vec<String>>,
    #[serde(default)]
    pub qualification_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proof_or_model_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub observed_solver_verdict: String,
}

/// Implementation-specific signed outcome payload (NO global next_inventory).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplOutcomePayload {
    #[serde(default)]
    pub producing_commit: String,
    #[serde(default)]
    pub candidate_tree: String,
    pub source_manifest: SourceManifest,
    #[serde(default)]
    pub tested_object_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub build_provenance_digest: String,
    #[serde(default)]
    pub effective_config_digest: String,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub observable_git_inputs: Option<Vec<String>>,
    #[serde(default)]
    pub expected_scope: Option<Vec<String>>,
    #[serde(default)]
    pub observed_cases: Option<Vec<ObservedCase>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub case_claim_links: Option<Vec<CaseClaimLink>>,
}

/// Record 1: shared mandatory signed outcome header for BOTH design and implementation (R36, R45, R46).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierOutcome {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub project_id: String,
    pub subject_kind: SubjectKind,
    #[serde(default)]
    pub manifest_digest: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub obligation_revision: String,
    #[serde(default)]
    pub dependency_manifest_digest: String,
    #[serde(default)]
    pub policy_digest: String,
    #[serde(default)]
    pub spec_identity: String,
    #[serde(default)]
    pub trust_epoch: Counter,
    #[serde(default)]
    pub salt: String,
    #[serde(default)]
    pub observable_inputs_digest: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub shard_id: String,
    #[serde(default)]
    pub verifier_id: String,
    #[serde(default)]
    pub verifier_binary_digest: String,
    #[serde(default)]
    pub checker_id: String,
    #[serde(default)]
    pub checker_digest: String,
    #[serde(default)]
    pub invocation_digest: String,
    #[serde(default)]
    pub environment_digest: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub actual_isolation_tier: IsolationTier,
    #[serde(default)]
    pub actual_isolation_props: IsolationProperties,
    #[serde(default)]
    pub trust_domain: String,
    #[serde(default)]
    pub evidence_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coverage_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub toolchain_constraint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proof_format: String,
    #[serde(default)]
    pub oracle_independence: String,
    #[serde(default)]
    pub independent_observer: bool,
    #[serde(default)]
    pub complete: bool,
    #[serde(default)]
    pub bounds: Counter,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub seed: String,
    #[serde(default)]
    pub replay_status: String,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub observed_assumptions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub permitted_assumptions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub observed_axioms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub permitted_axioms: Option<Vec<String>>,
    pub domain_verdict: DomainVerdict,
    #[serde(default = "NullableError::absent")]
    pub execution_error: NullableError,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub design: Option<DesignOutcomePayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implementation: Option<ImplOutcomePayload>,
}

/// Unmet obligation in an open GateEvaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenObligation {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Record 2: open/intermediate/blocked evaluation state (R36, R43, R46).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateEvaluation {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub eval_id: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub base_commit: String,
    #[serde(default)]
    pub candidate_commit: String,
    #[serde(default)]
    pub candidate_tree: String,
    #[serde(default)]
    pub view: AuthoritativeView,
    pub status: GateStatus,
    #[serde(default)]
    pub reason_code: String,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub active_policy_digest: String,
    #[serde(default)]
    pub expected_spec_digest: String,
    #[serde(default)]
    pub actual_spec_digest: String,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub existing_outcome_digests: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub open_obligations: Option<Vec<OpenObligation>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub open_decisions: Option<Vec<OpenDecision>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub findings: Option<Vec<DiagnosticFinding>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub audit_record_digest: String,
    #[serde(with = "rfc3339_nano")]
    pub evaluated_at: DateTime<Utc>,
}

/// Lifecycle states of a protected review assignment (§2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentState {
    #[default]
    None,
    Pending,
    Approved,
    Withdrawn,
    Superseded,
    ReturnedToParent,
}

/// Uniquely identifies a protected review/change assignment (§2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentKey {
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub change_id: String,
}

/// One immutable registered revision of a protected spec handoff (R37-R42).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentRecord {
    pub key: AssignmentKey,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub revision: Counter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_revision: Option<Counter>,
    pub state: AssignmentState,
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub actor_role: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub parent_spec_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proposal_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub canonical_delta_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub effective_spec_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rendered_revision_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub authorization_proof: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_revision: Option<Counter>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "rfc3339_nano_opt")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(with = "rfc3339_nano")]
    pub recorded_at: DateTime<Utc>,
}

/// Complete contributing assignment state at evaluation time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentSnapshot {
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub authoritative_lookup: bool,
    #[serde(default)]
    pub authoritative_absent: bool,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub assignments: Option<Vec<AssignmentRecord>>,
}

/// Record 3: signed final gate decision (R36, R37, R45, R46, R50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionReceipt {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub base_commit: String,
    #[serde(default)]
    pub candidate_commit: String,
    #[serde(default)]
    pub candidate_tree: String,
    #[serde(default)]
    pub source_manifest_digest: String,
    pub view: AuthoritativeView,
    #[serde(default)]
    pub active_policy_digest: String,
    #[serde(default)]
    pub proposed_policy_digest: String,
    #[serde(default)]
    pub expected_spec_digest: String,
    #[serde(default)]
    pub actual_spec_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spec_lineage_digest: String,
    #[serde(default)]
    pub trust_epoch: Counter,
    #[serde(default)]
    pub required_signers: Option<Vec<String>>,
    pub assignment_snapshot: AssignmentSnapshot,
    #[serde(default)]
    pub required_profiles: Option<Vec<String>>,
    #[serde(default)]
    pub required_verifiers: Option<Vec<String>>,
    pub expected_inventory: Inventory,
    #[serde(default)]
    pub observed_cases: Option<Vec<ObservedCase>>,
    pub next_inventory: Inventory,
    #[serde(default)]
    pub sealed_group_ids: Option<Vec<String>>,
    #[serde(default)]
    pub sealed_run_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub design_evidence_digests: Option<Vec<String>>,
    #[serde(default)]
    pub impl_evidence_digests: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub approval_refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub waiver_refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revocation_check_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "rfc3339_nano_opt")]
    pub expires_at: Option<DateTime<Utc>>,
    pub status: GateStatus,
    #[serde(with = "rfc3339_nano")]
    pub issued_at: DateTime<Utc>,
}

/// Detached, transition-specific signed exception envelope (R47).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub waiver_id: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub base_commit: String,
    #[serde(default)]
    pub candidate_commit: String,
    #[serde(default)]
    pub tree_digest: String,
    #[serde(default)]
    pub diff_digest: String,
    #[serde(default)]
    pub old_policy_digest: String,
    #[serde(default)]
    pub new_policy_digest: String,
    #[serde(default)]
    pub old_spec_digest: String,
    #[serde(default)]
    pub new_spec_digest: String,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub affected_cases: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub affected_controls: Option<Vec<String>>,
    #[serde(default)]
    pub permitted_change: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub signer_id: String,
    #[serde(default)]
    pub signer_role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub personal_proof_ref: String,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub quorum_signers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "rfc3339_nano_opt")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub one_use: bool,
    #[serde(default)]
    pub distinct_from_meaning: bool,
}

/// Formats a UTC `DateTime` identically to Go's `time.RFC3339Nano` (trims ALL trailing
/// fractional-second zeros and omits the decimal point when subsec nanos == 0).
pub fn format_go_rfc3339_nano(dt: &DateTime<Utc>) -> String {
    let base = dt.format("%Y-%m-%dT%H:%M:%S");
    let nanos = dt.timestamp_subsec_nanos() % 1_000_000_000;
    if nanos == 0 {
        format!("{base}Z")
    } else {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        format!("{base}.{trimmed}Z")
    }
}

/// Serde adapter matching Go's `time.Time` (`time.RFC3339Nano` with all trailing zeros trimmed).
pub mod rfc3339_nano {
    use super::format_go_rfc3339_nano;
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(dt: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format_go_rfc3339_nano(dt))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<DateTime<Utc>, D::Error> {
        DateTime::<Utc>::deserialize(deserializer)
    }
}

/// Serde adapter for `Option<DateTime<Utc>>` matching Go's `*time.Time` (`time.RFC3339Nano`).
pub mod rfc3339_nano_opt {
    use super::format_go_rfc3339_nano;
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        dt: &Option<DateTime<Utc>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match dt {
            Some(v) => serializer.serialize_str(&format_go_rfc3339_nano(v)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<DateTime<Utc>>, D::Error> {
        Option::<DateTime<Utc>>::deserialize(deserializer)
    }
}

/// Standard in-toto Statement v1 subject entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// Standard in-toto Statement v1 payload carried inside DSSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: Box<serde_json::value::RawValue>,
}

impl PartialEq for InTotoStatement {
    fn eq(&self, other: &Self) -> bool {
        self.statement_type == other.statement_type
            && self.subject == other.subject
            && self.predicate_type == other.predicate_type
            && self.predicate.get() == other.predicate.get()
    }
}

impl Eq for InTotoStatement {}

/// One signature entry inside a DSSE envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DSSESignature {
    pub keyid: String,
    pub sig: String,
}

/// Dead Simple Signing Envelope container (§5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DSSEEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DSSESignature>,
}

/// Quarantined raw diagnostics stored in auditor-only storage (R52).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub audit_id: String,
    #[serde(default)]
    pub integrity_digest: String,
    #[serde(default)]
    pub byte_size: Counter,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stored_digest: String,
    #[serde(default, skip_serializing_if = "is_zero_counter")]
    pub stored_byte_size: Counter,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub retention_policy: String,
    #[serde(default)]
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stored_path: String,
    #[serde(with = "rfc3339_nano")]
    pub created_at: DateTime<Utc>,
}

fn is_zero_counter(c: &Counter) -> bool {
    c.0 == 0
}

/// Authenticated SSHSIG signer loaded from `.oath/allowed_signers`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerIdentity {
    pub principal: String,
    pub role: String,
    pub public_key: String,
    pub key_id: String,
    pub revoked: bool,
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_after: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_before: Option<DateTime<Utc>>,
}

/// Positive and negative controls for mandatory oracle qualification (R02, R18, R24).
/// Matches Go's untagged `pkg/oath.OracleControl` struct (exact PascalCase keys, no omitempty).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleControl {
    #[serde(rename = "OracleID", default)]
    pub oracle_id: String,
    #[serde(rename = "GoodWitnessPassed", default)]
    pub good_witness_passed: bool,
    #[serde(rename = "GoodWitnessError", default)]
    pub good_witness_error: String,
    #[serde(rename = "BadVariantPassed", default)]
    pub bad_variant_passed: bool,
    #[serde(rename = "BadVariantFailReason", default)]
    pub bad_variant_fail_reason: String,
    #[serde(rename = "ExpectedFailReason", default)]
    pub expected_fail_reason: String,
    #[serde(rename = "BadVariantError", default)]
    pub bad_variant_error: String,
    #[serde(rename = "PremisesSatisfiable", default)]
    pub premises_satisfiable: bool,
    #[serde(rename = "EmptyDomainApproved", default)]
    pub empty_domain_approved: bool,
    #[serde(rename = "ExposedToAgent", default)]
    pub exposed_to_agent: bool,
    #[serde(rename = "IsHeldOut", default)]
    pub is_held_out: bool,
}

/// Target repository and publisher capability characterization (Phase 0, R49).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityProbe {
    pub git_version: String,
    pub git_meets_minimum: bool,
    pub target_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_commit: String,
    pub supports_merge_tree: bool,
    pub supports_atomic_push: bool,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub competing_write_paths: Option<Vec<String>>,
    pub sole_parent_enforceable: bool,
    pub recommended_mode: DeploymentMode,
    #[serde(default, skip_serializing_if = "opt_vec_is_empty")]
    pub blockers: Option<Vec<String>>,
}

/// Write-once eligible publication slot key (§5, §6).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReceiptBindingKey {
    pub project_id: String,
    pub target_ref: String,
    pub base_commit: String,
    pub candidate_commit: String,
}

/// 3-path profile enrollment modes (R13, R14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentMode {
    ExecutableOnB,
    GenuinelyNewArea,
    IncompatibleMigration,
}

/// Inputs for 3-path profile enrollment validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrollmentRequest {
    pub profile: String,
    pub root_manifest_absent_on_b: bool,
    pub has_predecessor_or_history: bool,
    pub has_inherited_obligations: bool,
    pub baseline_lost: bool,
    pub technical_impossibility: bool,
    pub impossibility_evidence: String,
    pub baseline_ran_on_b: bool,
    pub baseline_timed_out: bool,
    pub independent_inventory: Option<Inventory>,
    pub candidate_derived_list: bool,
    pub migration_mapped_and_auth: bool,
}

/// Inputs for 3-step non-demoting inventory reconciliation (§3, R07, R08, R21).
#[derive(Debug, Clone, Default)]
pub struct InventoryReconcileInput {
    pub policy: Option<Policy>,
    pub target_platform: String,
    pub accepted_inventory: Inventory,
    pub signed_requirements: Inventory,
    pub authorized_renames: BTreeMap<String, String>,
    pub authorized_retires: BTreeMap<String, bool>,
    pub approved_additions: Vec<InventoryCase>,
    pub observed_cases: Vec<ObservedCase>,
    pub observed_by_candidate: bool,
}

/// Outputs of 3-step inventory reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventoryReconcileResult {
    pub expected_inventory: Inventory,
    pub next_inventory: Inventory,
    pub missing_cases: Vec<String>,
    pub failed_cases: Vec<String>,
    pub skipped_cases: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub incomplete_cases: Vec<String>,
    pub unclassified_cases: Vec<String>,
    pub downgrade_reasons: Vec<DiagnosticFinding>,
    pub passed: bool,
}

/// One independent-observer execution specification (`oath-runner`).
#[derive(Debug, Clone, Default)]
pub struct RunSpec {
    pub project_id: String,
    pub run_id: String,
    pub shard_id: String,
    pub work_dir: String,
    pub command: String,
    pub args: Vec<String>,
    pub allowed_env: BTreeMap<String, String>,
    pub platform: String,
    pub profile: String,
    pub purpose: String,
    pub group: String,
    pub trust_domain: String,
    pub isolation_tier: IsolationTier,
    pub isolation_props: IsolationProperties,
    pub no_cache: bool,
    pub build_cache_dir: String,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    pub expected_packages: Vec<String>,
    pub expected_scope: Vec<String>,
    pub pre_declared_platforms: BTreeMap<String, PlatformRule>,
    pub claim_mappings: BTreeMap<String, Vec<String>>,
}

/// Independent observer's verified execution result.
#[derive(Debug, Clone)]
pub struct RunResult {
    pub run_id: String,
    pub exit_code: i32,
    pub timed_out: bool,
    pub stream_truncated: bool,
    pub stream_closed_cleanly: bool,
    pub infra_fault: bool,
    pub infra_fault_reason: String,
    pub environment_digest: String,
    pub invocation_digest: String,
    pub command_digest: String,
    pub raw_stdout: Vec<u8>,
    pub raw_stderr: Vec<u8>,
    pub observed_cases: Vec<ObservedCase>,
    pub case_claim_links: Vec<CaseClaimLink>,
    pub unmapped_claims: Vec<String>,
    pub execution_error: NullableError,
    pub domain_verdict: DomainVerdict,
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
