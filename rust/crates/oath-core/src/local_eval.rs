//! Combined local verification and acceptance API for Oathbound v7.0 (§6, §8)
//! and Implementation Companion Rev 5.0 (§3, §5 PR 8).
//!
//! This module lives purely inside `oath-core` with zero dependency on `oath-gate`,
//! `oath-verifier`, `oath-publish`, `oath-cli`, or any signing keys.
//! Every receipt produced here has `publication_authority == false`.

use crate::inventory::reconcile_inventory;
use crate::jcs::canonical_json_and_sha256;
use crate::policy::{ChangeClassificationReport, PolicyLoadStatus};
use crate::sanitize::sanitize_peer_finding;
use crate::types::{
    rfc3339_nano, rfc3339_nano_opt, safe_reason_code, CaseClaimLink, CaseOutcomeStatus,
    ChangeClass, DiagnosticFinding, ExitCode, GateStatus, Inventory, InventoryCase,
    InventoryReconcileInput, InventoryReconcileResult, NullableError, OathError, ObservedCase,
    REASON_ASSIGNMENT_ADVANCED, REASON_ASSIGNMENT_MISSING, REASON_ASSURANCE_DOWNGRADE,
    REASON_BASELINE_UNAVAILABLE, REASON_CONTROL_CHANGE_UNAPPROVED,
    REASON_DUPLICATE_TERMINAL_EVENT, REASON_HARD_FLOOR_VIOLATION, REASON_HEAD_ADVANCED,
    REASON_INCOMPLETE_EXECUTION, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_MISSING_EXECUTION_ERROR_FIELD, REASON_MISSING_INDEPENDENT_OBSERVER,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_OK, REASON_ORACLE_NOT_QUALIFIED,
    REASON_POLICY_VIOLATION, REASON_PROHIBITED_CONTROL_MUTATION, REASON_REQUIRED_CASE_FAILED,
    REASON_REQUIRED_CASE_MISSING, REASON_REQUIRED_CASE_SKIPPED, REASON_SPEC_ADVANCED,
    REASON_SPEC_UNAPPROVED_EDIT, REASON_UNCLASSIFIED_CASE, REASON_WAIVER_EXPIRED,
    REASON_WAIVER_INVALID, REASON_WRITER_NOT_QUALIFIED, REASON_ZONE_AMBIGUOUS,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA_VERSION_LOCAL_DECISION: &str = "oath.local-decision/v1";
pub const SCHEMA_VERSION_LOCAL_ACCEPTANCE: &str = "oath.local-acceptance/v1";

/// Exact candidate/baseline identity binding a local evaluation and its observations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSubject {
    pub repo_id: String,
    pub target_ref: String,
    pub base_commit: String,
    pub candidate_commit: String,
    pub candidate_tree: String,
    pub source_manifest_digest: String,
    pub selection_digest: String,
    pub policy_digest: String,
    pub requirements_revision: u64,
}

impl LocalSubject {
    /// Verifies an observation's exact five-tuple binding against this subject.
    /// Rejects observations produced for a different commit even when `candidate_tree` matches.
    fn check_binding(
        &self,
        base_commit: &str,
        candidate_commit: &str,
        candidate_tree: &str,
        source_manifest_digest: &str,
        policy_digest: &str,
    ) -> Result<(), (&'static str, String)> {
        if self.base_commit.is_empty() || base_commit.is_empty() || base_commit != self.base_commit {
            return Err((
                REASON_HEAD_ADVANCED,
                format!(
                    "base_commit mismatch: expected {:?}, got {:?}",
                    self.base_commit, base_commit
                ),
            ));
        }
        if self.candidate_commit.is_empty()
            || candidate_commit.is_empty()
            || candidate_commit != self.candidate_commit
        {
            return Err((
                REASON_HEAD_ADVANCED,
                format!(
                    "candidate_commit mismatch: expected {:?}, got {:?} (tree match does not substitute)",
                    self.candidate_commit, candidate_commit
                ),
            ));
        }
        if self.candidate_tree.is_empty()
            || candidate_tree.is_empty()
            || candidate_tree != self.candidate_tree
        {
            return Err((
                REASON_OBSERVABLE_INPUTS_MISMATCH,
                format!(
                    "candidate_tree mismatch: expected {:?}, got {:?}",
                    self.candidate_tree, candidate_tree
                ),
            ));
        }
        if self.source_manifest_digest.is_empty()
            || source_manifest_digest.is_empty()
            || source_manifest_digest != self.source_manifest_digest
        {
            return Err((
                REASON_OBSERVABLE_INPUTS_MISMATCH,
                format!(
                    "source_manifest_digest mismatch: expected {:?}, got {:?}",
                    self.source_manifest_digest, source_manifest_digest
                ),
            ));
        }
        if self.policy_digest.is_empty()
            || policy_digest.is_empty()
            || policy_digest != self.policy_digest
        {
            return Err((
                REASON_SPEC_ADVANCED,
                format!(
                    "policy_digest mismatch: expected {:?}, got {:?}",
                    self.policy_digest, policy_digest
                ),
            ));
        }
        Ok(())
    }
}

/// Origin classification for behavioral and structural observations.
/// ONLY `RegisteredQualified` may satisfy mandatory obligations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationOrigin {
    RegisteredQualified,
    EditorAdvisory,
    UnregisteredExternal,
    CandidateSelfReport,
}

impl ObservationOrigin {
    pub fn is_qualified(self) -> bool {
        matches!(self, Self::RegisteredQualified)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegisteredQualified => "registered_qualified",
            Self::EditorAdvisory => "editor_advisory",
            Self::UnregisteredExternal => "unregistered_external",
            Self::CandidateSelfReport => "candidate_self_report",
        }
    }
}

/// Exact integer complexity/structural metric delta for ratchet enforcement (§6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuralMetricDelta {
    pub finding_id: String,
    pub rule_id: String,
    pub symbol_or_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_value: Option<i64>,
    pub candidate_value: i64,
    pub limit: i64,
    pub is_new_symbol: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absolute_cap: Option<i64>,
    #[serde(default)]
    pub waived_by_authority: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "rfc3339_nano_opt"
    )]
    pub waiver_expires_at: Option<DateTime<Utc>>,
}

/// Detector coverage entry detecting silent coverage loss (e.g. `Box -> Arc` exclusion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectorCoverageEntry {
    pub detector_id: String,
    pub path: String,
    pub protected_aspect: String,
    pub baseline_covered: bool,
    pub candidate_covered: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureViolationKind {
    ForbiddenEdge,
    NewCycle,
    VisibilityViolation,
}

impl ArchitectureViolationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ForbiddenEdge => "forbidden_edge",
            Self::NewCycle => "new_cycle",
            Self::VisibilityViolation => "visibility_violation",
        }
    }
}

/// Architecture / module-boundary violation emitted by a structural analyzer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureEdgeViolation {
    pub rule_id: String,
    pub from_unit: String,
    pub to_unit: String,
    pub kind: ArchitectureViolationKind,
    pub detail: String,
}

/// Structural observation (e.g. ComplexityGuard, ModuleBoundaries) bound to a `LocalSubject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuralObservation {
    pub base_commit: String,
    pub candidate_commit: String,
    pub candidate_tree: String,
    pub source_manifest_digest: String,
    pub policy_digest: String,
    pub observer_id: String,
    pub analyzer_digest: String,
    pub origin: ObservationOrigin,
    pub rule_ids_covered: Vec<String>,
    pub complete: bool,
    pub head_passes_policy: bool,
    pub require_head_policy_pass: bool,
    #[serde(default)]
    pub metric_deltas: Vec<StructuralMetricDelta>,
    #[serde(default)]
    pub coverage_entries: Vec<DetectorCoverageEntry>,
    #[serde(default)]
    pub architecture_violations: Vec<ArchitectureEdgeViolation>,
    #[serde(default)]
    pub claim_links: Vec<CaseClaimLink>,
    #[serde(default = "NullableError::absent")]
    pub execution_error: NullableError,
}

/// Behavioral test/verification observation bound to a `LocalSubject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehavioralObservation {
    pub base_commit: String,
    pub candidate_commit: String,
    pub candidate_tree: String,
    pub source_manifest_digest: String,
    pub policy_digest: String,
    pub observer_id: String,
    pub adapter_id: String,
    pub origin: ObservationOrigin,
    pub complete: bool,
    #[serde(default = "NullableError::absent")]
    pub execution_error: NullableError,
    #[serde(default)]
    pub observed_cases: Vec<ObservedCase>,
    #[serde(default)]
    pub case_claim_links: Vec<CaseClaimLink>,
    #[serde(default)]
    pub scope_summary: String,
}

/// Required protected review binding a review ID to a specific revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequirement {
    pub review_id: String,
    pub scope: String,
    pub required_revision: u64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Approved,
    Pending,
    Rejected,
    Withdrawn,
    Superseded,
}

/// Recorded human/authority review disposition bound to exact `(candidate_commit, policy_digest, revision)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewDisposition {
    pub review_id: String,
    pub state: ReviewState,
    pub reviewer: String,
    pub candidate_commit: String,
    pub policy_digest: String,
    pub revision: u64,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralRuleKind {
    ComplexityRatchet,
    ModuleBoundaries,
    Custom,
}

/// Mandatory structural verification rule required by the active policy/profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredStructuralRule {
    pub rule_id: String,
    pub kind: StructuralRuleKind,
    #[serde(default)]
    pub required_aspects: Vec<String>,
    #[serde(default)]
    pub require_raw_head_pass: bool,
}

/// Full input to [`evaluate_local`].
#[derive(Debug, Clone)]
pub struct LocalEvalInput {
    pub subject: LocalSubject,
    pub policy_status: PolicyLoadStatus,
    pub classification: ChangeClassificationReport,
    pub accepted_inventory: Inventory,
    pub signed_requirements: Inventory,
    pub authorized_renames: BTreeMap<String, String>,
    pub authorized_retires: BTreeMap<String, bool>,
    pub approved_additions: Vec<InventoryCase>,
    pub target_platform: String,
    pub required_structural_rules: Vec<RequiredStructuralRule>,
    pub required_reviews: Vec<ReviewRequirement>,
    pub behavioral_observations: Vec<BehavioralObservation>,
    pub structural_observations: Vec<StructuralObservation>,
    pub review_dispositions: Vec<ReviewDisposition>,
    /// Advisory findings are preserved separately and NEVER influence the decision verdict.
    pub advisory_findings: Vec<DiagnosticFinding>,
    pub live_base_commit: Option<String>,
    pub live_selection_digest: Option<String>,
    pub live_policy_digest: Option<String>,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationKind {
    Classification,
    BehavioralCase,
    StructuralRule,
    StructuralCoverage,
    ArchitectureRule,
    Review,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationStatus {
    Passed,
    Failed,
    Unresolved,
    ReviewRequired,
    Stale,
    PolicyViolation,
}

/// Outcome of evaluating a single obligation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationDisposition {
    pub id: String,
    pub kind: ObligationKind,
    pub status: ObligationStatus,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observer_id: Option<String>,
}

/// Overall decision status for [`evaluate_local`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalDecisionStatus {
    Verified,
    Failed,
    Unresolved,
    ReviewRequired,
    Stale,
    PolicyViolation,
}

impl LocalDecisionStatus {
    pub fn exit_code(self) -> ExitCode {
        match self {
            Self::Verified => ExitCode::Success,
            Self::Failed => ExitCode::Failed,
            Self::Unresolved => ExitCode::Incomplete,
            Self::ReviewRequired => ExitCode::ReviewRequired,
            Self::Stale => ExitCode::Stale,
            Self::PolicyViolation => ExitCode::PolicyViolation,
        }
    }

    pub fn gate_status(self) -> GateStatus {
        match self {
            Self::Verified => GateStatus::Eligible,
            Self::Failed => GateStatus::Failed,
            Self::Unresolved => GateStatus::Inconclusive,
            Self::ReviewRequired => GateStatus::ReviewRequired,
            Self::Stale => GateStatus::Stale,
            Self::PolicyViolation => GateStatus::PolicyViolation,
        }
    }

    fn from_obligation(status: ObligationStatus) -> Self {
        match status {
            ObligationStatus::Passed => Self::Verified,
            ObligationStatus::Failed => Self::Failed,
            ObligationStatus::Unresolved => Self::Unresolved,
            ObligationStatus::ReviewRequired => Self::ReviewRequired,
            ObligationStatus::Stale => Self::Stale,
            ObligationStatus::PolicyViolation => Self::PolicyViolation,
        }
    }

    fn severity_rank(self) -> u8 {
        match self {
            Self::Verified => 0,
            Self::ReviewRequired => 1,
            Self::Unresolved => 2,
            Self::Failed => 3,
            Self::Stale => 4,
            Self::PolicyViolation => 5,
        }
    }
}

/// Serde adapter for `Option<InventoryReconcileResult>` without modifying `types.rs`.
mod serde_inventory_result_opt {
    use crate::types::{DiagnosticFinding, Inventory, InventoryReconcileResult};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        expected_inventory: Inventory,
        next_inventory: Inventory,
        missing_cases: Vec<String>,
        failed_cases: Vec<String>,
        skipped_cases: Vec<String>,
        duplicate_cases: Vec<String>,
        incomplete_cases: Vec<String>,
        unclassified_cases: Vec<String>,
        downgrade_reasons: Vec<DiagnosticFinding>,
        passed: bool,
    }

    pub fn serialize<S: Serializer>(
        val: &Option<InventoryReconcileResult>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match val {
            None => serializer.serialize_none(),
            Some(r) => Wire {
                expected_inventory: r.expected_inventory.clone(),
                next_inventory: r.next_inventory.clone(),
                missing_cases: r.missing_cases.clone(),
                failed_cases: r.failed_cases.clone(),
                skipped_cases: r.skipped_cases.clone(),
                duplicate_cases: r.duplicate_cases.clone(),
                incomplete_cases: r.incomplete_cases.clone(),
                unclassified_cases: r.unclassified_cases.clone(),
                downgrade_reasons: r.downgrade_reasons.clone(),
                passed: r.passed,
            }
            .serialize(serializer),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<InventoryReconcileResult>, D::Error> {
        let opt = Option::<Wire>::deserialize(deserializer)?;
        Ok(opt.map(|w| InventoryReconcileResult {
            expected_inventory: w.expected_inventory,
            next_inventory: w.next_inventory,
            missing_cases: w.missing_cases,
            failed_cases: w.failed_cases,
            skipped_cases: w.skipped_cases,
            duplicate_cases: w.duplicate_cases,
            incomplete_cases: w.incomplete_cases,
            unclassified_cases: w.unclassified_cases,
            downgrade_reasons: w.downgrade_reasons,
            passed: w.passed,
        }))
    }
}

/// Serde adapter for `ExitCode` as its normative integer value.
mod serde_exit_code {
    use crate::types::ExitCode;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(code: &ExitCode, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i32(code.as_i32())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ExitCode, D::Error> {
        match i32::deserialize(deserializer)? {
            0 => Ok(ExitCode::Success),
            1 => Ok(ExitCode::Failed),
            2 => Ok(ExitCode::Incomplete),
            3 => Ok(ExitCode::ReviewRequired),
            4 => Ok(ExitCode::Stale),
            5 => Ok(ExitCode::PolicyViolation),
            other => Err(serde::de::Error::custom(format!(
                "invalid ExitCode value {other}"
            ))),
        }
    }
}

/// Complete combined local evaluation decision (`publication_authority` is ALWAYS `false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDecision {
    pub schema_version: String,
    pub subject: LocalSubject,
    pub status: LocalDecisionStatus,
    pub verified: bool,
    #[serde(with = "serde_exit_code")]
    pub exit_code: ExitCode,
    pub reason_code: String,
    pub dispositions: Vec<ObligationDisposition>,
    #[serde(with = "serde_inventory_result_opt")]
    pub inventory_result: Option<InventoryReconcileResult>,
    pub findings: Vec<DiagnosticFinding>,
    /// Advisory findings are strictly separated from `findings` and `dispositions`.
    pub advisory_findings: Vec<DiagnosticFinding>,
    pub decision_digest: String,
    #[serde(with = "rfc3339_nano")]
    pub evaluated_at: DateTime<Utc>,
    pub publication_authority: bool,
}

/// Authority context required to record a local acceptance via [`accept_locally`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAcceptanceAuthority {
    pub actor: String,
    pub selection_digest: String,
    pub expected_revision: u64,
    pub actual_revision: u64,
    pub base_commit: String,
    pub candidate_commit: String,
    pub policy_digest: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "rfc3339_nano_opt"
    )]
    pub expires_at: Option<DateTime<Utc>>,
    pub explicitly_authorized: bool,
    #[serde(with = "rfc3339_nano")]
    pub now: DateTime<Utc>,
}

/// Local-only acceptance receipt (`publication_authority` is ALWAYS `false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAcceptanceReceipt {
    pub schema_version: String,
    pub decision_digest: String,
    pub subject: LocalSubject,
    pub accepted_by: String,
    pub revision: u64,
    #[serde(with = "rfc3339_nano")]
    pub accepted_at: DateTime<Utc>,
    pub publication_authority: bool,
    pub receipt_digest: String,
}

/// Computes the canonical RFC 8785 JCS SHA-256 digest of a [`LocalDecision`]
/// (with `decision_digest` cleared during hashing).
pub fn compute_local_decision_digest(decision: &LocalDecision) -> Result<String, OathError> {
    let mut copy = decision.clone();
    copy.decision_digest.clear();
    let (_, digest) = canonical_json_and_sha256(&copy)?;
    Ok(digest)
}

/// Computes the canonical RFC 8785 JCS SHA-256 digest of a [`LocalAcceptanceReceipt`]
/// (with `receipt_digest` cleared during hashing).
pub fn compute_local_acceptance_digest(
    receipt: &LocalAcceptanceReceipt,
) -> Result<String, OathError> {
    let mut copy = receipt.clone();
    copy.receipt_digest.clear();
    let (_, digest) = canonical_json_and_sha256(&copy)?;
    Ok(digest)
}

fn evaluate_metric_delta(
    delta: &StructuralMetricDelta,
    observer_id: &str,
    now: DateTime<Utc>,
) -> ObligationDisposition {
    let id = format!("{}::{}", delta.rule_id, delta.finding_id);
    let observer = Some(observer_id.to_string());

    if delta.waived_by_authority {
        return match delta.waiver_expires_at {
            Some(exp) if exp <= now => ObligationDisposition {
                id,
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Failed,
                reason_code: REASON_WAIVER_EXPIRED.to_string(),
                detail: format!(
                    "expired waiver for {} ({}) expired at {}",
                    delta.symbol_or_path, delta.finding_id, exp
                ),
                observer_id: observer,
            },
            Some(exp) => ObligationDisposition {
                id,
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Passed,
                reason_code: REASON_OK.to_string(),
                detail: format!(
                    "waived_by_authority for {} ({}) until {}",
                    delta.symbol_or_path, delta.finding_id, exp
                ),
                observer_id: observer,
            },
            None => ObligationDisposition {
                id,
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Failed,
                reason_code: REASON_WAIVER_INVALID.to_string(),
                detail: format!(
                    "waiver for {} ({}) missing required expiration timestamp",
                    delta.symbol_or_path, delta.finding_id
                ),
                observer_id: observer,
            },
        };
    }

    if let Some(cap) = delta.absolute_cap
        && delta.candidate_value > cap
    {
        return ObligationDisposition {
            id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Failed,
            reason_code: REASON_HARD_FLOOR_VIOLATION.to_string(),
            detail: format!(
                "absolute cap exceeded on {}: candidate={} > cap={cap}",
                delta.symbol_or_path, delta.candidate_value
            ),
            observer_id: observer,
        };
    }

    if delta.is_new_symbol || delta.baseline_value.is_none() {
        return if delta.candidate_value > delta.limit {
            ObligationDisposition {
                id,
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Failed,
                reason_code: REASON_HARD_FLOOR_VIOLATION.to_string(),
                detail: format!(
                    "new symbol {} exceeds limit: candidate={} > limit={}",
                    delta.symbol_or_path, delta.candidate_value, delta.limit
                ),
                observer_id: observer,
            }
        } else {
            ObligationDisposition {
                id,
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Passed,
                reason_code: REASON_OK.to_string(),
                detail: format!(
                    "new symbol {} within limit: candidate={} <= limit={}",
                    delta.symbol_or_path, delta.candidate_value, delta.limit
                ),
                observer_id: observer,
            }
        };
    }

    let baseline = delta.baseline_value.unwrap_or(0);
    if baseline <= delta.limit {
        if delta.candidate_value > delta.limit {
            ObligationDisposition {
                id,
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Failed,
                reason_code: REASON_HARD_FLOOR_VIOLATION.to_string(),
                detail: format!(
                    "ratchet regression on {}: {} -> {} crossed limit {}",
                    delta.symbol_or_path, baseline, delta.candidate_value, delta.limit
                ),
                observer_id: observer,
            }
        } else {
            ObligationDisposition {
                id,
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Passed,
                reason_code: REASON_OK.to_string(),
                detail: format!(
                    "within limit on {}: {} -> {} (limit {})",
                    delta.symbol_or_path, baseline, delta.candidate_value, delta.limit
                ),
                observer_id: observer,
            }
        }
    } else if delta.candidate_value > baseline {
        ObligationDisposition {
            id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Failed,
            reason_code: REASON_HARD_FLOOR_VIOLATION.to_string(),
            detail: format!(
                "debt regression on {} (stable finding {}): {} -> {} (limit {})",
                delta.symbol_or_path,
                delta.finding_id,
                baseline,
                delta.candidate_value,
                delta.limit
            ),
            observer_id: observer,
        }
    } else if delta.candidate_value < baseline {
        ObligationDisposition {
            id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Passed,
            reason_code: REASON_OK.to_string(),
            detail: format!(
                "remaining_debt reduced on {}: {} -> {} (limit {})",
                delta.symbol_or_path, baseline, delta.candidate_value, delta.limit
            ),
            observer_id: observer,
        }
    } else {
        ObligationDisposition {
            id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Passed,
            reason_code: REASON_OK.to_string(),
            detail: format!(
                "existing_debt unchanged on {}: {} -> {} (limit {})",
                delta.symbol_or_path, baseline, delta.candidate_value, delta.limit
            ),
            observer_id: observer,
        }
    }
}

/// Validates a single [`StructuralObservation`] against `subject`, `required_rules`, and `now`.
///
/// Rejects wrong-subject observations (even with identical `candidate_tree`), unqualified
/// origins (`EditorAdvisory`, `UnregisteredExternal`, `CandidateSelfReport`), missing
/// `execution_error`, incomplete runs, ratchet/stable-ID regressions, expired or unbounded
/// waivers, detector coverage loss (`Box -> Arc`), and forbidden dependency edges/cycles.
pub fn validate_structural_observation(
    subject: &LocalSubject,
    obs: &StructuralObservation,
    required_rules: &[RequiredStructuralRule],
    now: DateTime<Utc>,
) -> Vec<ObligationDisposition> {
    let obs_id = if obs.observer_id.trim().is_empty() {
        "structural::<unknown>".to_string()
    } else {
        format!("structural::{}", obs.observer_id)
    };
    let observer_opt = if obs.observer_id.trim().is_empty() {
        None
    } else {
        Some(obs.observer_id.clone())
    };

    if let Err((reason, detail)) = subject.check_binding(
        &obs.base_commit,
        &obs.candidate_commit,
        &obs.candidate_tree,
        &obs.source_manifest_digest,
        &obs.policy_digest,
    ) {
        return vec![ObligationDisposition {
            id: obs_id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Stale,
            reason_code: reason.to_string(),
            detail,
            observer_id: observer_opt,
        }];
    }

    if !obs.origin.is_qualified() {
        return vec![ObligationDisposition {
            id: obs_id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::PolicyViolation,
            reason_code: REASON_ORACLE_NOT_QUALIFIED.to_string(),
            detail: format!(
                "unqualified structural observation origin {:?} rejected for mandatory evaluation",
                obs.origin.as_str()
            ),
            observer_id: observer_opt,
        }];
    }

    if obs.observer_id.trim().is_empty() {
        return vec![ObligationDisposition {
            id: obs_id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::PolicyViolation,
            reason_code: REASON_MISSING_INDEPENDENT_OBSERVER.to_string(),
            detail: "structural observation missing observer_id".to_string(),
            observer_id: None,
        }];
    }

    if !obs.execution_error.present {
        return vec![ObligationDisposition {
            id: obs_id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::PolicyViolation,
            reason_code: REASON_MISSING_EXECUTION_ERROR_FIELD.to_string(),
            detail: "structural observation missing explicit execution_error field".to_string(),
            observer_id: observer_opt,
        }];
    }

    if let Some(ref err) = obs.execution_error.value {
        return vec![ObligationDisposition {
            id: obs_id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Unresolved,
            reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
            detail: format!("structural observer execution_error: {err}"),
            observer_id: observer_opt,
        }];
    }

    let mut out = Vec::new();

    if !obs.complete {
        out.push(ObligationDisposition {
            id: obs_id.clone(),
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Unresolved,
            reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
            detail: "structural observation marked incomplete".to_string(),
            observer_id: observer_opt.clone(),
        });
    }

    let require_head_pass = obs.require_head_policy_pass
        || required_rules.iter().any(|r| {
            r.require_raw_head_pass && obs.rule_ids_covered.iter().any(|c| c == &r.rule_id)
        });
    if require_head_pass && !obs.head_passes_policy {
        out.push(ObligationDisposition {
            id: format!("{obs_id}::head_policy"),
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Failed,
            reason_code: REASON_HARD_FLOOR_VIOLATION.to_string(),
            detail: "head_passes_policy is false when raw head policy pass is required".to_string(),
            observer_id: observer_opt.clone(),
        });
    }

    for delta in &obs.metric_deltas {
        out.push(evaluate_metric_delta(delta, &obs.observer_id, now));
    }

    for cov in &obs.coverage_entries {
        let cov_id = format!(
            "coverage::{}::{}::{}",
            cov.detector_id, cov.path, cov.protected_aspect
        );
        if cov.baseline_covered && !cov.candidate_covered {
            out.push(ObligationDisposition {
                id: cov_id,
                kind: ObligationKind::StructuralCoverage,
                status: ObligationStatus::Unresolved,
                reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                detail: format!(
                    "coverage_loss: detector {} lost coverage on {} ({}): {}",
                    cov.detector_id, cov.path, cov.protected_aspect, cov.reason
                ),
                observer_id: observer_opt.clone(),
            });
        } else if cov.candidate_covered {
            out.push(ObligationDisposition {
                id: cov_id,
                kind: ObligationKind::StructuralCoverage,
                status: ObligationStatus::Passed,
                reason_code: REASON_OK.to_string(),
                detail: format!(
                    "detector {} covers {} ({})",
                    cov.detector_id, cov.path, cov.protected_aspect
                ),
                observer_id: observer_opt.clone(),
            });
        }
    }

    for viol in &obs.architecture_violations {
        out.push(ObligationDisposition {
            id: format!("{}::{}->{}", viol.rule_id, viol.from_unit, viol.to_unit),
            kind: ObligationKind::ArchitectureRule,
            status: ObligationStatus::Failed,
            reason_code: REASON_HARD_FLOOR_VIOLATION.to_string(),
            detail: format!(
                "{}: {} -> {} ({})",
                viol.kind.as_str(),
                viol.from_unit,
                viol.to_unit,
                viol.detail
            ),
            observer_id: observer_opt.clone(),
        });
    }

    let obs_has_global_issue = !obs.complete || (require_head_pass && !obs.head_passes_policy);
    if !obs_has_global_issue {
        for rule_id in &obs.rule_ids_covered {
            let prefix = format!("{rule_id}::");
            let has_rule_disp = out
                .iter()
                .any(|d| d.id == *rule_id || d.id.starts_with(&prefix));
            if !has_rule_disp {
                out.push(ObligationDisposition {
                    id: rule_id.clone(),
                    kind: ObligationKind::StructuralRule,
                    status: ObligationStatus::Passed,
                    reason_code: REASON_OK.to_string(),
                    detail: format!("structural rule {rule_id} passed"),
                    observer_id: observer_opt.clone(),
                });
            }
        }
    }

    if out.is_empty() {
        out.push(ObligationDisposition {
            id: obs_id,
            kind: ObligationKind::StructuralRule,
            status: ObligationStatus::Passed,
            reason_code: REASON_OK.to_string(),
            detail: "structural observation passed".to_string(),
            observer_id: observer_opt,
        });
    }

    out
}

fn is_qualified_usable_structural(subject: &LocalSubject, obs: &StructuralObservation) -> bool {
    obs.origin.is_qualified()
        && !obs.observer_id.trim().is_empty()
        && obs.execution_error.is_explicit_null()
        && obs.complete
        && subject
            .check_binding(
                &obs.base_commit,
                &obs.candidate_commit,
                &obs.candidate_tree,
                &obs.source_manifest_digest,
                &obs.policy_digest,
            )
            .is_ok()
}

fn evaluate_reviews(
    subject: &LocalSubject,
    requirements: &[ReviewRequirement],
    dispositions: &[ReviewDisposition],
) -> (Vec<ObligationDisposition>, bool) {
    let mut out = Vec::with_capacity(requirements.len());
    let mut all_passed = !requirements.is_empty();

    for req in requirements {
        let mut saw_stale = false;
        let mut matched: Vec<&ReviewDisposition> = Vec::new();
        for d in dispositions {
            if d.review_id != req.review_id {
                continue;
            }
            if d.candidate_commit != subject.candidate_commit
                || d.policy_digest != subject.policy_digest
                || d.revision != req.required_revision
            {
                saw_stale = true;
                continue;
            }
            matched.push(d);
        }

        let disp = if let Some(rej) = matched.iter().find(|d| d.state == ReviewState::Rejected) {
            all_passed = false;
            ObligationDisposition {
                id: req.review_id.clone(),
                kind: ObligationKind::Review,
                status: ObligationStatus::Failed,
                reason_code: REASON_CONTROL_CHANGE_UNAPPROVED.to_string(),
                detail: format!(
                    "review rejected by {:?} for scope {:?}: {}",
                    rej.reviewer, req.scope, rej.detail
                ),
                observer_id: (!rej.reviewer.is_empty()).then(|| rej.reviewer.clone()),
            }
        } else if let Some(app) = matched
            .iter()
            .find(|d| d.state == ReviewState::Approved && !d.reviewer.trim().is_empty())
        {
            ObligationDisposition {
                id: req.review_id.clone(),
                kind: ObligationKind::Review,
                status: ObligationStatus::Passed,
                reason_code: REASON_OK.to_string(),
                detail: format!(
                    "review approved by {:?} at revision {}",
                    app.reviewer, app.revision
                ),
                observer_id: Some(app.reviewer.clone()),
            }
        } else if matched.iter().any(|d| d.state == ReviewState::Pending) {
            all_passed = false;
            ObligationDisposition {
                id: req.review_id.clone(),
                kind: ObligationKind::Review,
                status: ObligationStatus::ReviewRequired,
                reason_code: REASON_CONTROL_CHANGE_UNAPPROVED.to_string(),
                detail: format!(
                    "review pending for scope {:?} at revision {}",
                    req.scope, req.required_revision
                ),
                observer_id: None,
            }
        } else if saw_stale {
            all_passed = false;
            ObligationDisposition {
                id: req.review_id.clone(),
                kind: ObligationKind::Review,
                status: ObligationStatus::Stale,
                reason_code: REASON_ASSIGNMENT_ADVANCED.to_string(),
                detail: format!(
                    "only stale review dispositions present for {:?} (candidate/policy/revision mismatch)",
                    req.review_id
                ),
                observer_id: None,
            }
        } else {
            all_passed = false;
            ObligationDisposition {
                id: req.review_id.clone(),
                kind: ObligationKind::Review,
                status: ObligationStatus::ReviewRequired,
                reason_code: REASON_ASSIGNMENT_MISSING.to_string(),
                detail: format!(
                    "missing required review {:?} for scope {:?} at revision {}",
                    req.review_id, req.scope, req.required_revision
                ),
                observer_id: None,
            }
        };
        out.push(disp);
    }

    (out, all_passed)
}

fn finding_from_disposition(d: &ObligationDisposition) -> DiagnosticFinding {
    let raw = DiagnosticFinding {
        reason_code: safe_reason_code(&d.reason_code).to_string(),
        case_id: d.id.clone(),
        path: String::new(),
        retryable: false,
        counterexample: d.detail.clone(),
    };
    let hidden = matches!(d.status, ObligationStatus::PolicyViolation);
    sanitize_peer_finding(&raw, hidden)
}

/// Evaluates all local obligations without short-circuiting so every disposition
/// (behavioral, structural, coverage, architecture, classification, review, freshness)
/// is preserved in [`LocalDecision::dispositions`].
///
/// Missing, unreadable, or malformed base policy NEVER passes with empty obligations.
/// Advisory findings are strictly separated from decision logic and stored only in
/// [`LocalDecision::advisory_findings`].
pub fn evaluate_local(input: &LocalEvalInput) -> LocalDecision {
    let mut dispositions: Vec<ObligationDisposition> = Vec::new();
    let mut findings: Vec<DiagnosticFinding> = Vec::new();

    // 1. Freshness checks against live repository / selection / policy state.
    if let Some(ref live_base) = input.live_base_commit
        && live_base != &input.subject.base_commit
    {
        dispositions.push(ObligationDisposition {
            id: "freshness::base_commit".to_string(),
            kind: ObligationKind::Classification,
            status: ObligationStatus::Stale,
            reason_code: REASON_HEAD_ADVANCED.to_string(),
            detail: format!(
                "base_commit advanced: subject={:?}, live={:?}",
                input.subject.base_commit, live_base
            ),
            observer_id: None,
        });
    }
    if let Some(ref live_sel) = input.live_selection_digest
        && live_sel != &input.subject.selection_digest
    {
        dispositions.push(ObligationDisposition {
            id: "freshness::selection_digest".to_string(),
            kind: ObligationKind::Classification,
            status: ObligationStatus::Stale,
            reason_code: REASON_OBSERVABLE_INPUTS_MISMATCH.to_string(),
            detail: format!(
                "selection_digest drifted: subject={:?}, live={:?}",
                input.subject.selection_digest, live_sel
            ),
            observer_id: None,
        });
    }
    if let Some(ref live_pol) = input.live_policy_digest
        && live_pol != &input.subject.policy_digest
    {
        dispositions.push(ObligationDisposition {
            id: "freshness::policy_digest".to_string(),
            kind: ObligationKind::Classification,
            status: ObligationStatus::Stale,
            reason_code: REASON_SPEC_ADVANCED.to_string(),
            detail: format!(
                "policy_digest drifted: subject={:?}, live={:?}",
                input.subject.policy_digest, live_pol
            ),
            observer_id: None,
        });
    }

    // 2. Policy load status — fail closed on Absent / Unreadable / Malformed.
    let loaded_policy = match &input.policy_status {
        PolicyLoadStatus::Loaded(pol) => {
            if !pol.digest.is_empty()
                && !input.subject.policy_digest.is_empty()
                && pol.digest != input.subject.policy_digest
            {
                dispositions.push(ObligationDisposition {
                    id: "policy::digest".to_string(),
                    kind: ObligationKind::Classification,
                    status: ObligationStatus::Stale,
                    reason_code: REASON_SPEC_ADVANCED.to_string(),
                    detail: format!(
                        "loaded policy digest {:?} does not match subject policy_digest {:?}",
                        pol.digest, input.subject.policy_digest
                    ),
                    observer_id: None,
                });
            }
            Some(pol.as_ref().clone())
        }
        PolicyLoadStatus::Absent => {
            dispositions.push(ObligationDisposition {
                id: "policy".to_string(),
                kind: ObligationKind::Classification,
                status: ObligationStatus::Unresolved,
                reason_code: REASON_BASELINE_UNAVAILABLE.to_string(),
                detail: "base .oath/policy.json is absent; failing closed".to_string(),
                observer_id: None,
            });
            None
        }
        PolicyLoadStatus::Unreadable(msg) => {
            dispositions.push(ObligationDisposition {
                id: "policy".to_string(),
                kind: ObligationKind::Classification,
                status: ObligationStatus::Unresolved,
                reason_code: REASON_BASELINE_UNAVAILABLE.to_string(),
                detail: format!("base .oath/policy.json unreadable: {msg}"),
                observer_id: None,
            });
            None
        }
        PolicyLoadStatus::Malformed(msg) => {
            dispositions.push(ObligationDisposition {
                id: "policy".to_string(),
                kind: ObligationKind::Classification,
                status: ObligationStatus::PolicyViolation,
                reason_code: REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string(),
                detail: format!("base .oath/policy.json malformed: {msg}"),
                observer_id: None,
            });
            None
        }
    };

    // 3. Reviews (evaluated before classification so approved reviews can satisfy ReviewRequired).
    let (review_dispositions, all_reviews_passed) = evaluate_reviews(
        &input.subject,
        &input.required_reviews,
        &input.review_dispositions,
    );
    dispositions.extend(review_dispositions);

    // 4. Diff classification check.
    match input.classification.classification.class {
        ChangeClass::PolicyViolation => {
            let reason = input
                .classification
                .classification
                .prohibited_findings
                .as_ref()
                .and_then(|v| v.first())
                .map(|f| safe_reason_code(&f.reason_code))
                .unwrap_or(REASON_PROHIBITED_CONTROL_MUTATION);
            dispositions.push(ObligationDisposition {
                id: "classification".to_string(),
                kind: ObligationKind::Classification,
                status: ObligationStatus::PolicyViolation,
                reason_code: reason.to_string(),
                detail: "prohibited change detected by classification".to_string(),
                observer_id: None,
            });
            if let Some(ref pf) = input.classification.classification.prohibited_findings {
                for f in pf {
                    findings.push(sanitize_peer_finding(f, true));
                }
            }
        }
        ChangeClass::Inconclusive => {
            let reason = if input.classification.reason.is_empty() {
                REASON_ZONE_AMBIGUOUS
            } else {
                safe_reason_code(&input.classification.reason)
            };
            dispositions.push(ObligationDisposition {
                id: "classification".to_string(),
                kind: ObligationKind::Classification,
                status: ObligationStatus::Unresolved,
                reason_code: reason.to_string(),
                detail: "change classification inconclusive".to_string(),
                observer_id: None,
            });
        }
        ChangeClass::ReviewRequired => {
            if all_reviews_passed {
                dispositions.push(ObligationDisposition {
                    id: "classification".to_string(),
                    kind: ObligationKind::Classification,
                    status: ObligationStatus::Passed,
                    reason_code: REASON_OK.to_string(),
                    detail: "review-required change satisfied by approved required review(s)"
                        .to_string(),
                    observer_id: None,
                });
            } else {
                let reason = if input
                    .classification
                    .classification
                    .spec_paths_touched
                    .as_ref()
                    .is_some_and(|v| !v.is_empty())
                {
                    REASON_SPEC_UNAPPROVED_EDIT
                } else {
                    REASON_CONTROL_CHANGE_UNAPPROVED
                };
                dispositions.push(ObligationDisposition {
                    id: "classification".to_string(),
                    kind: ObligationKind::Classification,
                    status: ObligationStatus::ReviewRequired,
                    reason_code: reason.to_string(),
                    detail: "change requires approved review matching candidate/policy/revision"
                        .to_string(),
                    observer_id: None,
                });
            }
        }
        ChangeClass::Ordinary | ChangeClass::PreAuthorized => {
            dispositions.push(ObligationDisposition {
                id: "classification".to_string(),
                kind: ObligationKind::Classification,
                status: ObligationStatus::Passed,
                reason_code: REASON_OK.to_string(),
                detail: "change classification passed".to_string(),
                observer_id: None,
            });
        }
    }

    // 5. Behavioral observations — accept ONLY qualified, subject-bound, complete, error-free runs.
    let mut qualified_cases: Vec<ObservedCase> = Vec::new();
    for obs in &input.behavioral_observations {
        let obs_label = if obs.observer_id.trim().is_empty() {
            "behavioral::<unknown>".to_string()
        } else {
            format!("behavioral::{}", obs.observer_id)
        };
        let observer_opt = (!obs.observer_id.trim().is_empty()).then(|| obs.observer_id.clone());

        if let Err((reason, detail)) = input.subject.check_binding(
            &obs.base_commit,
            &obs.candidate_commit,
            &obs.candidate_tree,
            &obs.source_manifest_digest,
            &obs.policy_digest,
        ) {
            dispositions.push(ObligationDisposition {
                id: obs_label,
                kind: ObligationKind::BehavioralCase,
                status: ObligationStatus::Stale,
                reason_code: reason.to_string(),
                detail,
                observer_id: observer_opt,
            });
            continue;
        }
        if !obs.origin.is_qualified() {
            dispositions.push(ObligationDisposition {
                id: obs_label,
                kind: ObligationKind::BehavioralCase,
                status: ObligationStatus::PolicyViolation,
                reason_code: REASON_ORACLE_NOT_QUALIFIED.to_string(),
                detail: format!(
                    "unqualified behavioral observation origin {:?} rejected",
                    obs.origin.as_str()
                ),
                observer_id: observer_opt,
            });
            continue;
        }
        if !obs.execution_error.present {
            dispositions.push(ObligationDisposition {
                id: obs_label,
                kind: ObligationKind::BehavioralCase,
                status: ObligationStatus::PolicyViolation,
                reason_code: REASON_MISSING_EXECUTION_ERROR_FIELD.to_string(),
                detail: "behavioral observation missing explicit execution_error field".to_string(),
                observer_id: observer_opt,
            });
            continue;
        }
        if let Some(ref err) = obs.execution_error.value {
            dispositions.push(ObligationDisposition {
                id: obs_label,
                kind: ObligationKind::BehavioralCase,
                status: ObligationStatus::Unresolved,
                reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                detail: format!("behavioral observer execution_error: {err}"),
                observer_id: observer_opt,
            });
            continue;
        }
        if !obs.complete {
            dispositions.push(ObligationDisposition {
                id: obs_label,
                kind: ObligationKind::BehavioralCase,
                status: ObligationStatus::Unresolved,
                reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                detail: "behavioral observation marked incomplete".to_string(),
                observer_id: observer_opt.clone(),
            });
            // Preserve any explicit failing case even from an incomplete run so failures are never masked.
            for c in &obs.observed_cases {
                if matches!(
                    c.status,
                    CaseOutcomeStatus::Fail
                        | CaseOutcomeStatus::Xfail
                        | CaseOutcomeStatus::Xpass
                        | CaseOutcomeStatus::BuildFail
                ) {
                    dispositions.push(ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Failed,
                        reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                        detail: "case failed in incomplete behavioral run".to_string(),
                        observer_id: observer_opt.clone(),
                    });
                }
            }
            continue;
        }
        qualified_cases.extend(obs.observed_cases.iter().cloned());
    }

    // 6. 3-step non-demoting inventory reconciliation.
    let inventory_result = match reconcile_inventory(&InventoryReconcileInput {
        policy: loaded_policy,
        target_platform: input.target_platform.clone(),
        accepted_inventory: input.accepted_inventory.clone(),
        signed_requirements: input.signed_requirements.clone(),
        authorized_renames: input.authorized_renames.clone(),
        authorized_retires: input.authorized_retires.clone(),
        approved_additions: input.approved_additions.clone(),
        observed_cases: qualified_cases,
        observed_by_candidate: false,
    }) {
        Ok(res) => {
            let missing: BTreeSet<&str> = res.missing_cases.iter().map(String::as_str).collect();
            let failed: BTreeSet<&str> = res.failed_cases.iter().map(String::as_str).collect();
            let skipped: BTreeSet<&str> = res.skipped_cases.iter().map(String::as_str).collect();
            let dup: BTreeSet<&str> = res.duplicate_cases.iter().map(String::as_str).collect();
            let incomplete: BTreeSet<&str> =
                res.incomplete_cases.iter().map(String::as_str).collect();
            let mut downgrade_by_case: BTreeMap<&str, &DiagnosticFinding> = BTreeMap::new();
            for f in &res.downgrade_reasons {
                if !f.case_id.is_empty() {
                    downgrade_by_case.entry(f.case_id.as_str()).or_insert(f);
                }
            }

            let mut recorded_ids: BTreeSet<String> = BTreeSet::new();
            for c in &res.next_inventory.cases {
                if !input.target_platform.is_empty()
                    && !c.platform_rule.applies_to(&input.target_platform)
                {
                    continue;
                }
                recorded_ids.insert(c.id.clone());
                let disp = if missing.contains(c.id.as_str()) {
                    ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Failed,
                        reason_code: REASON_REQUIRED_CASE_MISSING.to_string(),
                        detail: "required behavioral case missing".to_string(),
                        observer_id: None,
                    }
                } else if failed.contains(c.id.as_str()) {
                    ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Failed,
                        reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                        detail: "required behavioral case failed".to_string(),
                        observer_id: None,
                    }
                } else if skipped.contains(c.id.as_str()) {
                    ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Failed,
                        reason_code: REASON_REQUIRED_CASE_SKIPPED.to_string(),
                        detail: "required behavioral case skipped".to_string(),
                        observer_id: None,
                    }
                } else if dup.contains(c.id.as_str()) {
                    ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Failed,
                        reason_code: REASON_DUPLICATE_TERMINAL_EVENT.to_string(),
                        detail: "duplicate terminal event for behavioral case".to_string(),
                        observer_id: None,
                    }
                } else if incomplete.contains(c.id.as_str()) {
                    ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Unresolved,
                        reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                        detail: "incomplete behavioral case outcome".to_string(),
                        observer_id: None,
                    }
                } else if let Some(df) = downgrade_by_case.get(c.id.as_str()) {
                    let status = if df.reason_code == REASON_ASSURANCE_DOWNGRADE {
                        ObligationStatus::Failed
                    } else {
                        ObligationStatus::PolicyViolation
                    };
                    ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status,
                        reason_code: safe_reason_code(&df.reason_code).to_string(),
                        detail: format!("assurance/observer violation on {}", c.id),
                        observer_id: None,
                    }
                } else {
                    ObligationDisposition {
                        id: c.id.clone(),
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Passed,
                        reason_code: REASON_OK.to_string(),
                        detail: "behavioral case passed".to_string(),
                        observer_id: None,
                    }
                };
                dispositions.push(disp);
            }

            for u in &res.unclassified_cases {
                dispositions.push(ObligationDisposition {
                    id: u.clone(),
                    kind: ObligationKind::BehavioralCase,
                    status: ObligationStatus::Failed,
                    reason_code: REASON_UNCLASSIFIED_CASE.to_string(),
                    detail: "unclassified behavioral case observed".to_string(),
                    observer_id: None,
                });
            }

            for df in &res.downgrade_reasons {
                if df.case_id.is_empty() || !recorded_ids.contains(&df.case_id) {
                    let id = if df.case_id.is_empty() {
                        format!("inventory::{}", safe_reason_code(&df.reason_code))
                    } else {
                        df.case_id.clone()
                    };
                    dispositions.push(ObligationDisposition {
                        id,
                        kind: ObligationKind::BehavioralCase,
                        status: ObligationStatus::Failed,
                        reason_code: safe_reason_code(&df.reason_code).to_string(),
                        detail: format!("inventory reconciliation finding: {}", df.reason_code),
                        observer_id: None,
                    });
                }
            }

            Some(res)
        }
        Err(err) => {
            let (st, rc, _) = err.gate_details(GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            let status = match st {
                GateStatus::Inconclusive => ObligationStatus::Unresolved,
                GateStatus::Stale => ObligationStatus::Stale,
                GateStatus::ReviewRequired => ObligationStatus::ReviewRequired,
                GateStatus::Failed => ObligationStatus::Failed,
                _ => ObligationStatus::PolicyViolation,
            };
            dispositions.push(ObligationDisposition {
                id: "inventory".to_string(),
                kind: ObligationKind::BehavioralCase,
                status,
                reason_code: rc.to_string(),
                detail: err.to_string(),
                observer_id: None,
            });
            None
        }
    };

    // 7. Structural observations (validate EVERY observation and EVERY required rule).
    let mut usable_structural: Vec<&StructuralObservation> = Vec::new();
    for obs in &input.structural_observations {
        let obs_disps = validate_structural_observation(
            &input.subject,
            obs,
            &input.required_structural_rules,
            input.now,
        );
        dispositions.extend(obs_disps);
        if is_qualified_usable_structural(&input.subject, obs) {
            usable_structural.push(obs);
        }
    }

    for rule in &input.required_structural_rules {
        let covering: Vec<&&StructuralObservation> = usable_structural
            .iter()
            .filter(|o| o.rule_ids_covered.iter().any(|r| r == &rule.rule_id))
            .collect();
        if covering.is_empty() {
            dispositions.push(ObligationDisposition {
                id: rule.rule_id.clone(),
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Unresolved,
                reason_code: REASON_MISSING_INDEPENDENT_OBSERVER.to_string(),
                detail: format!(
                    "missing qualified structural observer for required rule {:?}",
                    rule.rule_id
                ),
                observer_id: None,
            });
            continue;
        }

        let rule_id_prefix = format!("{}::", rule.rule_id);
        let already_disposed = dispositions.iter().any(|d| {
            d.observer_id.is_some()
                && (d.id == rule.rule_id || d.id.starts_with(&rule_id_prefix))
        });
        let has_aspect_loss = rule.required_aspects.iter().any(|aspect| {
            covering.iter().any(|o| {
                o.coverage_entries.iter().any(|e| {
                    &e.protected_aspect == aspect && e.baseline_covered && !e.candidate_covered
                })
            })
        });
        let mut missing_aspect = false;
        // Check every required protected aspect is actively covered by at least one qualified observer.
        for aspect in &rule.required_aspects {
            let covered = covering.iter().any(|o| {
                o.coverage_entries
                    .iter()
                    .any(|e| &e.protected_aspect == aspect && e.candidate_covered)
            });
            let lost = covering.iter().any(|o| {
                o.coverage_entries.iter().any(|e| {
                    &e.protected_aspect == aspect && e.baseline_covered && !e.candidate_covered
                })
            });
            if !covered && !lost {
                missing_aspect = true;
                dispositions.push(ObligationDisposition {
                    id: format!("coverage::{}::{}", rule.rule_id, aspect),
                    kind: ObligationKind::StructuralCoverage,
                    status: ObligationStatus::Unresolved,
                    reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                    detail: format!(
                        "coverage_loss: required aspect {:?} for rule {:?} not covered by any qualified observer",
                        aspect, rule.rule_id
                    ),
                    observer_id: None,
                });
            }
        }
        if !already_disposed && !has_aspect_loss && !missing_aspect {
            dispositions.push(ObligationDisposition {
                id: rule.rule_id.clone(),
                kind: ObligationKind::StructuralRule,
                status: ObligationStatus::Passed,
                reason_code: REASON_OK.to_string(),
                detail: format!("structural rule {} passed", rule.rule_id),
                observer_id: Some(covering[0].observer_id.clone()),
            });
        }
    }

    // 8. Derive overall verdict strictly from dispositions (never dropping any disposition).
    let mut worst_status = LocalDecisionStatus::Verified;
    let mut primary_reason = REASON_OK.to_string();

    for d in &dispositions {
        let mapped = LocalDecisionStatus::from_obligation(d.status);
        if mapped != LocalDecisionStatus::Verified {
            findings.push(finding_from_disposition(d));
        }
        if mapped.severity_rank() > worst_status.severity_rank() {
            worst_status = mapped;
            primary_reason = safe_reason_code(&d.reason_code).to_string();
        }
    }

    let verified = worst_status == LocalDecisionStatus::Verified;
    let mut decision = LocalDecision {
        schema_version: SCHEMA_VERSION_LOCAL_DECISION.to_string(),
        subject: input.subject.clone(),
        status: worst_status,
        verified,
        exit_code: worst_status.exit_code(),
        reason_code: primary_reason,
        dispositions,
        inventory_result,
        findings,
        advisory_findings: input.advisory_findings.clone(),
        decision_digest: String::new(),
        evaluated_at: input.now,
        publication_authority: false,
    };

    decision.decision_digest =
        compute_local_decision_digest(&decision).unwrap_or_else(|_| String::new());
    decision
}

/// Records an explicit, non-stale, local-only acceptance receipt for a verified [`LocalDecision`].
/// Always sets `publication_authority = false`.
pub fn accept_locally(
    decision: &LocalDecision,
    authority: &LocalAcceptanceAuthority,
) -> Result<LocalAcceptanceReceipt, OathError> {
    if !authority.explicitly_authorized {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WRITER_NOT_QUALIFIED,
            "local acceptance requires explicit authorization (verification-only context rejected)",
            false,
        ));
    }
    if authority.actor.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WRITER_NOT_QUALIFIED,
            "local acceptance actor must not be empty",
            false,
        ));
    }
    if decision.publication_authority {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "local decision must never carry publication_authority == true",
            false,
        ));
    }
    let recomputed = compute_local_decision_digest(decision)?;
    if decision.decision_digest.is_empty() || recomputed != decision.decision_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "local decision digest mismatch (decision was modified or missing digest)",
            false,
        ));
    }
    if !decision.verified || decision.status != LocalDecisionStatus::Verified {
        return Err(OathError::gate(
            decision.status.gate_status(),
            safe_reason_code(&decision.reason_code),
            format!(
                "cannot accept non-verified local decision (status={:?})",
                decision.status
            ),
            false,
        ));
    }
    if let Some(exp) = authority.expires_at
        && exp <= authority.now
    {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_WAIVER_EXPIRED,
            format!("local acceptance authority expired at {exp}"),
            false,
        ));
    }
    if authority.expected_revision != authority.actual_revision
        || authority.actual_revision != decision.subject.requirements_revision
    {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_ASSIGNMENT_ADVANCED,
            format!(
                "requirements revision drift: expected={}, actual={}, decision={}",
                authority.expected_revision,
                authority.actual_revision,
                decision.subject.requirements_revision
            ),
            false,
        ));
    }
    if authority.base_commit != decision.subject.base_commit
        || authority.candidate_commit != decision.subject.candidate_commit
    {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_HEAD_ADVANCED,
            "commit binding mismatch between authority and local decision",
            false,
        ));
    }
    if authority.selection_digest != decision.subject.selection_digest {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "selection_digest mismatch between authority and local decision",
            false,
        ));
    }
    if authority.policy_digest != decision.subject.policy_digest {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_SPEC_ADVANCED,
            "policy_digest mismatch between authority and local decision",
            false,
        ));
    }

    let mut receipt = LocalAcceptanceReceipt {
        schema_version: SCHEMA_VERSION_LOCAL_ACCEPTANCE.to_string(),
        decision_digest: decision.decision_digest.clone(),
        subject: decision.subject.clone(),
        accepted_by: authority.actor.clone(),
        revision: authority.actual_revision,
        accepted_at: authority.now,
        publication_authority: false,
        receipt_digest: String::new(),
    };
    receipt.receipt_digest = compute_local_acceptance_digest(&receipt)?;
    Ok(receipt)
}
