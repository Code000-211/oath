//! Formal workflow sessions, off-lock verification controller, and static spec-test coverage
//! reconciler matching `profiles/micropi/{session,controller,speccov}.go` (R53–R60).

use crate::jcs::{canonical_json_and_sha256, canonicalize_json, sha256_hex};
use crate::profiles::formal_design::DerivedObligation;
use crate::spec::{compute_graph_digest, validate_graph, ContractGraph};
use crate::types::{
    GateStatus, IsolationTier, OathError, ObservedCase,
    REASON_ASSIGNMENT_ADVANCED, REASON_ESCAPING_SYMLINK_OR_COLLISION,
    REASON_INCOMPLETE_EXECUTION, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_OK, REASON_POLICY_VIOLATION,
    REASON_REQUIRED_CASE_FAILED, REASON_REQUIRED_CASE_MISSING, REASON_SPEC_ADVANCED,
    REASON_SPEC_MISMATCH, REASON_SUBJECT_KIND_MISMATCH,
};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

// --- Constants ---

/// Identifies persisted `FormalWorkflowSession` snapshots.
pub const SCHEMA_VERSION_SESSION: &str = "oath.micropi-session/v1";

pub const PURPOSE_SPEC_COV_PARTIAL: &str = "spec_cov_partial";
pub const PURPOSE_SPEC_COV_FULL: &str = "spec_cov_full";

pub const EXPECTED_DIRECT_GO_FIXTURE_COUNT: usize = 30;
pub const EXPECTED_HUB_BEHAVIORAL_FIXTURE_COUNT: usize = 4;
pub const EXPECTED_GATE_RECORD_RUNTIME_FIXTURE_COUNT: usize = 1;
pub const EXPECTED_NON_DIRECT_FIXTURE_COUNT: usize =
    EXPECTED_HUB_BEHAVIORAL_FIXTURE_COUNT + EXPECTED_GATE_RECORD_RUNTIME_FIXTURE_COUNT;
pub const EXPECTED_TOTAL_SPEC_FIXTURE_COUNT: usize =
    EXPECTED_DIRECT_GO_FIXTURE_COUNT + EXPECTED_NON_DIRECT_FIXTURE_COUNT;

pub const REASON_REQUIRED_CLAIM_MAPPING_MISSING: &str = "required_claim_mapping_missing";
pub const REASON_REQUIRED_FIXTURE_MISSING: &str = "required_fixture_missing";

const MAX_STATIC_SPEC_TEST_FILE_BYTES: u64 = 16 << 20; // 16 MiB per scanned *_test.go file

fn decode_strict_json<T: DeserializeOwned>(raw: &[u8]) -> Result<T, OathError> {
    let canon = canonicalize_json(raw)?;
    serde_json::from_slice(&canon).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("strict JSON decode failed: {e}"),
            false,
        )
    })
}

fn dedup_sorted_copy(input: &[String]) -> Vec<String> {
    let set: BTreeSet<&str> = input
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    set.into_iter().map(str::to_string).collect()
}

// --- Session (R53, R54, Freeze-Review §4) ---

/// Describes one blocking pre-approval check gap (R06/R16 Freeze-Review §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalGap {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub reason_code: String,
    #[serde(default)]
    pub detail: String,
}

/// Represents a backtranslation, solver, or dialog answer strictly bound to
/// `(objective_id, graph_id, revision, dependent_digest)` (R54).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundAnswer {
    #[serde(default)]
    pub objective_id: String,
    #[serde(default)]
    pub graph_id: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub dependent_digest: String,
    #[serde(default)]
    pub kind: String, // "backtranslation" | "solver" | "dialog"
    #[serde(default)]
    pub payload: String,
}

/// Tracks formal-design workflow state across edits, reloads, resumes, delegations,
/// and mode switches (R53, R54, Freeze-Review §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalWorkflowSession {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub objective_id: String,
    #[serde(default)]
    pub graph_id: String,
    #[serde(default)]
    pub formal_design_origin: bool,
    #[serde(default)]
    pub frozen_revision: String,
    #[serde(default)]
    pub frozen_dependent_digest: String,
    #[serde(default)]
    pub draft_revision: String,
    #[serde(default)]
    pub draft_dependent_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auto_verify_triggered_rev: String,
    #[serde(default)]
    pub verification_active: bool,
    pub active_graph: Option<ContractGraph>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_graph: Option<ContractGraph>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub delegated_peer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub execution_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_stored_eval_revision: String,
    #[serde(default)]
    pub last_stored_eval_passed: bool,
    #[serde(default)]
    pub last_stored_eval_stale: bool,
    #[serde(default)]
    pub optional_auditor_enabled: bool,
    #[serde(default)]
    pub micropi_present: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_gaps: Vec<ApprovalGap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_answers: Vec<BoundAnswer>,
}

impl FormalWorkflowSession {
    /// Starts a fresh session bound to `graph`'s initial revision.
    pub fn new(
        objective_id: impl Into<String>,
        graph_id: impl Into<String>,
        formal_design_origin: bool,
        graph: &ContractGraph,
    ) -> Result<Self, OathError> {
        let objective_id = objective_id.into();
        let graph_id = graph_id.into();
        if objective_id.trim().is_empty() || graph_id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "objective_id and graph_id must not be empty",
                false,
            ));
        }
        validate_graph(graph)?;
        let digest = compute_graph_digest(graph)?;
        Ok(Self {
            schema_version: SCHEMA_VERSION_SESSION.to_string(),
            objective_id,
            graph_id,
            formal_design_origin,
            frozen_revision: graph.revision.clone(),
            frozen_dependent_digest: digest.clone(),
            draft_revision: graph.revision.clone(),
            draft_dependent_digest: digest,
            auto_verify_triggered_rev: String::new(),
            verification_active: false,
            active_graph: Some(graph.clone()),
            draft_graph: Some(graph.clone()),
            delegated_peer: String::new(),
            execution_mode: "default".to_string(),
            last_stored_eval_revision: String::new(),
            last_stored_eval_passed: false,
            last_stored_eval_stale: false,
            optional_auditor_enabled: true,
            micropi_present: true,
            approval_gaps: Vec::new(),
            accepted_answers: Vec::new(),
        })
    }

    /// Spawns a completely separate fresh graph and session (R53).
    pub fn start_new_objective(
        &self,
        new_objective_id: impl Into<String>,
        new_graph_id: impl Into<String>,
        new_graph: &ContractGraph,
    ) -> Result<Self, OathError> {
        let new_obj = new_objective_id.into();
        let new_gid = new_graph_id.into();
        if new_obj == self.objective_id || new_gid == self.graph_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "new objective must use distinct objective_id and graph_id",
                false,
            ));
        }
        Self::new(new_obj, new_gid, true, new_graph)
    }

    /// Applies a user free-text edit as a new `draft_revision` while preserving
    /// `formal_design_origin` and `frozen_revision` immutably (R53, R54).
    pub fn revise_free_text(&mut self, new_draft: &ContractGraph) -> Result<(), OathError> {
        validate_graph(new_draft)?;
        if new_draft.graph_id != self.graph_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "free-text revision must stay within the same graph_id (use start_new_objective for a new objective)",
                false,
            ));
        }
        let digest = compute_graph_digest(new_draft)?;
        if new_draft.revision == self.draft_revision && digest != self.draft_dependent_digest {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "revised draft content requires a distinct revision identifier",
                false,
            ));
        }
        self.draft_revision = new_draft.revision.clone();
        self.draft_dependent_digest = digest;
        self.draft_graph = Some(new_draft.clone());
        if !self.last_stored_eval_revision.is_empty()
            && self.last_stored_eval_revision != self.draft_revision
        {
            self.last_stored_eval_stale = true;
        }
        Ok(())
    }

    /// Intentionally preserves origin, frozen revision, and auto-verify trigger state (R53).
    pub fn resume(&mut self) {}

    /// Assigns a peer while preserving `formal_design_origin`, `frozen_revision`,
    /// and `auto_verify_triggered_rev` (R53).
    pub fn delegate(&mut self, peer: &str) {
        self.delegated_peer = peer.trim().to_string();
    }

    /// Changes local execution mode without altering `formal_design_origin`, `frozen_revision`,
    /// or protected obligations (R53).
    pub fn switch_mode(&mut self, mode: &str) {
        self.execution_mode = mode.trim().to_string();
    }

    /// Triggers automatic post-implementation verification at most once per active revision (R53).
    pub fn trigger_post_impl_verify(&mut self) -> Result<bool, OathError> {
        let active_rev = if !self.draft_revision.is_empty() {
            self.draft_revision.clone()
        } else {
            self.frozen_revision.clone()
        };
        if active_rev.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "no active revision to verify",
                false,
            ));
        }
        if self.auto_verify_triggered_rev == active_rev {
            return Ok(false);
        }
        self.auto_verify_triggered_rev = active_rev;
        self.verification_active = true;
        Ok(true)
    }

    /// Ends the active verification lock on `frozen_revision` without mutating it.
    pub fn complete_verification(&mut self) {
        self.verification_active = false;
    }

    /// Stores the latest local evaluation projection for the given revision.
    pub fn record_stored_evaluation(
        &mut self,
        revision: &str,
        passed: bool,
        gaps: &[ApprovalGap],
    ) {
        self.last_stored_eval_revision = revision.to_string();
        self.last_stored_eval_passed = passed;
        self.last_stored_eval_stale =
            revision != self.frozen_revision || revision != self.draft_revision;
        self.approval_gaps = gaps.to_vec();
    }

    /// Explicitly promotes the current `draft_graph` to `frozen_revision`/`active_graph`
    /// so a plan can become approvable again after [`Self::revise_free_text`] (P1-15).
    pub fn freeze_draft_for_approval(&mut self) -> Result<(), OathError> {
        if self.verification_active {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "cannot freeze draft while verification is active",
                false,
            ));
        }
        let Some(ref draft) = self.draft_graph else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "no draft graph available to freeze",
                false,
            ));
        };
        validate_graph(draft)?;
        if draft.graph_id != self.graph_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "draft graph_id does not match session graph_id",
                false,
            ));
        }
        if draft.revision != self.draft_revision {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_SPEC_ADVANCED,
                "draft graph revision does not match session draft_revision",
                false,
            ));
        }
        let digest = compute_graph_digest(draft)?;
        if digest != self.draft_dependent_digest {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
                "draft graph digest mismatch against draft_dependent_digest",
                false,
            ));
        }
        if self.last_stored_eval_revision != self.draft_revision
            || !self.last_stored_eval_passed
            || !self.approval_gaps.is_empty()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INCOMPLETE_EXECUTION,
                "draft requires a passing stored evaluation for draft_revision with zero approval gaps before freezing",
                false,
            ));
        }
        self.frozen_revision = self.draft_revision.clone();
        self.frozen_dependent_digest = digest;
        self.active_graph = Some(draft.clone());
        self.last_stored_eval_stale = false;
        Ok(())
    }

    /// Alias for [`Self::freeze_draft_for_approval`].
    pub fn promote_draft(&mut self) -> Result<(), OathError> {
        self.freeze_draft_for_approval()
    }

    /// Strictly validates `(objective_id, graph_id, revision, dependent_digest)` so a late
    /// backtranslation, solver, or dialog answer for draft A can NEVER bind to draft B (R54).
    pub fn submit_bound_answer(&mut self, ans: BoundAnswer) -> Result<(), OathError> {
        if ans.objective_id != self.objective_id {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_ASSIGNMENT_ADVANCED,
                format!(
                    "answer objective_id {:?} != session {:?}",
                    ans.objective_id, self.objective_id
                ),
                false,
            ));
        }
        if ans.graph_id != self.graph_id {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_SPEC_ADVANCED,
                format!(
                    "answer graph_id {:?} != session {:?}",
                    ans.graph_id, self.graph_id
                ),
                false,
            ));
        }
        let (expected_rev, expected_digest) = if self.verification_active {
            (&self.frozen_revision, &self.frozen_dependent_digest)
        } else {
            (&self.draft_revision, &self.draft_dependent_digest)
        };
        if &ans.revision != expected_rev {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_SPEC_ADVANCED,
                format!(
                    "late answer revision {:?} rejected (expected {:?})",
                    ans.revision, expected_rev
                ),
                false,
            ));
        }
        if ans.dependent_digest.is_empty() || &ans.dependent_digest != expected_digest {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
                format!(
                    "late answer dependent_digest {:?} rejected (expected {:?})",
                    ans.dependent_digest, expected_digest
                ),
                false,
            ));
        }
        match ans.kind.as_str() {
            "backtranslation" | "solver" | "dialog" => {}
            other => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("unknown bound answer kind {other:?}"),
                    false,
                ));
            }
        }
        self.accepted_answers.push(ans);
        Ok(())
    }

    /// Enforces R54 (missing UI grants zero approval) and Freeze-Review §4 R06/R16
    /// (plan approval stays blocked whenever stored evaluation is missing or stale).
    pub fn can_approve_plan(&self, ui_available: bool) -> (bool, Vec<ApprovalGap>) {
        let mut gaps = Vec::new();
        if !ui_available {
            gaps.push(ApprovalGap {
                id: "ui_missing".to_string(),
                kind: "ui".to_string(),
                reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                detail: "missing UI grants zero plan approval".to_string(),
            });
        }
        if self.last_stored_eval_revision.is_empty() {
            gaps.push(ApprovalGap {
                id: "stored_eval_missing".to_string(),
                kind: "pre_approval_eval".to_string(),
                reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                detail: "stored pre-approval evaluation is missing".to_string(),
            });
        } else if self.last_stored_eval_revision != self.frozen_revision
            || self.last_stored_eval_revision != self.draft_revision
            || self.last_stored_eval_stale
        {
            gaps.push(ApprovalGap {
                id: "stored_eval_stale".to_string(),
                kind: "pre_approval_eval".to_string(),
                reason_code: REASON_SPEC_ADVANCED.to_string(),
                detail: format!(
                    "stored evaluation revision {:?} is stale (frozen={:?}, draft={:?})",
                    self.last_stored_eval_revision, self.frozen_revision, self.draft_revision
                ),
            });
        } else if !self.last_stored_eval_passed {
            gaps.push(ApprovalGap {
                id: "stored_eval_failed".to_string(),
                kind: "pre_approval_eval".to_string(),
                reason_code: REASON_REQUIRED_CASE_MISSING.to_string(),
                detail: "stored pre-approval evaluation did not pass".to_string(),
            });
        }
        gaps.extend(self.approval_gaps.iter().cloned());
        (gaps.is_empty(), gaps)
    }

    /// Guarantees disabling the optional auditor or removing µPi leaves protected
    /// obligations 100% unchanged (R54).
    pub fn effective_protected_obligations(
        &self,
        base: &[DerivedObligation],
    ) -> Vec<DerivedObligation> {
        base.to_vec()
    }

    /// Persists the session atomically via temp file + fsync + rename under exclusive file lock.
    pub fn save_atomic(&self, path: &Path) -> Result<(), OathError> {
        reject_symlink(path)?;
        let (canon, _) = canonical_json_and_sha256(self)?;
        atomic_write_file_flocked(path, &canon)
    }
}

/// Loads and strictly validates a persisted [`FormalWorkflowSession`], verifying graph
/// digests and preserving `formal_design_origin`, `frozen_revision`, and
/// `auto_verify_triggered_rev` (R53, P1-15).
pub fn reload_session(path: &Path) -> Result<FormalWorkflowSession, OathError> {
    reject_symlink_with_ancestors(path)?;
    let raw = fs::read(path).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("read session {:?}: {e}", path),
            false,
        )
    })?;
    let s: FormalWorkflowSession = decode_strict_json(&raw)?;
    if s.schema_version != SCHEMA_VERSION_SESSION {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid session schema_version {:?}", s.schema_version),
            false,
        ));
    }
    let Some(ref active_graph) = s.active_graph else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "reloaded session missing active_graph",
            false,
        ));
    };
    validate_graph(active_graph)?;
    let active_digest = compute_graph_digest(active_graph)?;
    if active_graph.graph_id != s.graph_id {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            format!(
                "reloaded active_graph graph_id {:?} != session graph_id {:?}",
                active_graph.graph_id, s.graph_id
            ),
            false,
        ));
    }
    if active_graph.revision != s.frozen_revision {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            format!(
                "reloaded active_graph revision {:?} != frozen_revision {:?}",
                active_graph.revision, s.frozen_revision
            ),
            false,
        ));
    }
    if active_digest != s.frozen_dependent_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            "reloaded active_graph digest does not match frozen_dependent_digest",
            false,
        ));
    }
    if s.draft_graph.is_none() && !s.draft_revision.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            "reloaded session has draft_revision set without draft_graph",
            false,
        ));
    }
    if let Some(ref draft_graph) = s.draft_graph {
        validate_graph(draft_graph)?;
        if draft_graph.graph_id != s.graph_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SPEC_MISMATCH,
                format!(
                    "reloaded draft_graph graph_id {:?} != session graph_id {:?}",
                    draft_graph.graph_id, s.graph_id
                ),
                false,
            ));
        }
        let draft_digest = compute_graph_digest(draft_graph)?;
        if draft_graph.revision != s.draft_revision {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SPEC_MISMATCH,
                format!(
                    "reloaded draft_graph revision {:?} != draft_revision {:?}",
                    draft_graph.revision, s.draft_revision
                ),
                false,
            ));
        }
        if draft_digest != s.draft_dependent_digest {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SPEC_MISMATCH,
                "reloaded draft_graph digest does not match draft_dependent_digest",
                false,
            ));
        }
    }
    Ok(s)
}

// --- Controller (R56, R57, R60) ---

/// Records one prior verification attempt or resume transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHistoryEntry {
    pub attempt_id: String,
    pub revision: u64,
    pub fresh: bool,
    pub timestamp: DateTime<Utc>,
    pub note: String,
}

/// Single revision-bound read model shared by `tool_status()` and `slash_status()` with
/// ZERO Git, solver, or subprocess launches (R57, R60).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredProjection {
    pub revision: u64,
    pub status: String, // "local_complete" | "ci_pending" | "passed" | "failed" | "stale"
    pub ci_pending: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_obligations: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub valid_results: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_history: Vec<AuditHistoryEntry>,
    pub updated_at: DateTime<Utc>,
}

impl Default for StoredProjection {
    fn default() -> Self {
        Self {
            revision: 0,
            status: "stale".to_string(),
            ci_pending: false,
            open_obligations: Vec::new(),
            valid_results: BTreeMap::new(),
            audit_history: Vec::new(),
            updated_at: DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"),
        }
    }
}

/// Describes the outcome of `resume_verify` (R57).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyAttempt {
    pub attempt_id: String,
    pub fresh: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub valid_results: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_history: Vec<AuditHistoryEntry>,
}

/// Captures every parameter required to share a blind diff reconstruction (R56).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureParams {
    pub complete: bool,
    pub explicit_base: String,
    pub full_content_digest: String,
    pub revision_identity: String,
    pub reader: String,
    pub prompt: String,
    pub context_restrictions: Vec<String>,
    pub isolation_tier: IsolationTier,
    pub review_purpose: String,
}

/// Represents a non-authoritative local model/auditor vote (R56).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditorVote {
    pub auditor_id: String,
    pub vote: String,
    pub case_id: String,
}

struct ControllerState {
    report_path: Option<PathBuf>,
    graph_path: Option<PathBuf>,
    active_revision: u64,
    attempt_seq: u64,
    projection: StoredProjection,
    on_before_persist_io: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Coordinates off-lock persistence, unified status reads, `ci_pending` termination,
/// and resume/fresh attempt semantics (R56, R57, R60).
pub struct VerifyController {
    state: Mutex<ControllerState>,
    /// Serializes disk writes separately from `state` so reads remain non-blocking.
    persist_mu: Mutex<()>,
}

impl VerifyController {
    /// Constructs a `VerifyController` writing reports and graphs off-lock.
    pub fn new(report_path: Option<PathBuf>, graph_path: Option<PathBuf>) -> Self {
        Self {
            state: Mutex::new(ControllerState {
                report_path,
                graph_path,
                active_revision: 0,
                attempt_seq: 0,
                projection: StoredProjection {
                    revision: 0,
                    status: "stale".to_string(),
                    ..Default::default()
                },
                on_before_persist_io: None,
            }),
            persist_mu: Mutex::new(()),
        }
    }

    #[cfg(test)]
    fn set_on_before_persist_io(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        let mut st = self.state.lock().expect("controller state lock");
        st.on_before_persist_io = hook;
    }

    /// Atomically advances the active input revision under a brief mutex lock, marking
    /// the stored projection stale so late writes for older revisions are discarded (R60).
    pub fn advance_revision(&self) -> u64 {
        let mut st = self.state.lock().expect("controller state lock");
        st.active_revision += 1;
        st.projection.status = "stale".to_string();
        st.active_revision
    }

    /// Returns the current active revision without doing any I/O.
    pub fn active_revision(&self) -> u64 {
        self.state.lock().expect("controller state lock").active_revision
    }

    /// Copies immutable state under a brief lock, serializes disk writes via `persist_mu`
    /// (never holding `state` during I/O so `tool_status`/`slash_status` remain strictly
    /// non-blocking and zero-I/O), re-checks `report_copy.revision == active_revision`
    /// immediately before writing, and never mutates `active_revision` (R60).
    pub fn persist_state(
        &self,
        report: StoredProjection,
        graph: Option<&ContractGraph>,
    ) -> Result<bool, OathError> {
        if let Some(g) = graph {
            validate_graph(g)?;
        }

        let (start_rev, mut report_copy, report_path, graph_path, hook) = {
            let st = self.state.lock().expect("controller state lock");
            let start_rev = st.active_revision;
            if report.revision != start_rev {
                return Ok(false);
            }
            (
                start_rev,
                report,
                st.report_path.clone(),
                st.graph_path.clone(),
                st.on_before_persist_io.clone(),
            )
        };

        if let Some(h) = hook {
            h();
        }

        if report_copy.updated_at.timestamp() == 0 && report_copy.updated_at.timestamp_subsec_nanos() == 0 {
            report_copy.updated_at = Utc::now();
        }

        let (canon_report, _) = canonical_json_and_sha256(&report_copy)?;
        let canon_graph = match graph {
            Some(g) => Some(canonical_json_and_sha256(g)?.0),
            None => None,
        };

        let _persist_guard = self.persist_mu.lock().expect("controller persist lock");

        {
            let st = self.state.lock().expect("controller state lock");
            if st.active_revision != start_rev || report_copy.revision != st.active_revision {
                return Ok(false);
            }
        }

        if let Some(ref rp) = report_path {
            atomic_write_file_flocked(rp, &canon_report)?;
        }
        if let (Some(ref cg), Some(ref gp)) = (canon_graph, graph_path) {
            atomic_write_file_flocked(gp, cg)?;
        }

        let mut st = self.state.lock().expect("controller state lock");
        if st.active_revision != start_rev || report_copy.revision != st.active_revision {
            return Ok(false);
        }
        st.projection = report_copy;
        Ok(true)
    }

    /// Reads strictly from the unified revision-bound stored projection with ZERO Git,
    /// solver, or subprocess launches (R57, R60).
    pub fn tool_status(&self) -> StoredProjection {
        self.state.lock().expect("controller state lock").projection.clone()
    }

    /// Reads strictly from the exact same unified revision-bound stored projection as
    /// [`Self::tool_status`] (R57, R60).
    pub fn slash_status(&self) -> StoredProjection {
        self.tool_status()
    }

    /// Stops the local pass immediately when only protected CI checks remain (R57).
    pub fn terminate_if_ci_pending(&self) -> (bool, &'static str) {
        let p = self.tool_status();
        if p.ci_pending || p.status == "ci_pending" {
            (true, "terminate_local_pass")
        } else {
            (false, "continue_local")
        }
    }

    /// Preserves valid results and audit history on both manual and automatic resume.
    /// Creates a fresh attempt ONLY when `explicit_fresh == true`, while retaining prior
    /// history (R57).
    pub fn resume_verify(&self, explicit_fresh: bool) -> VerifyAttempt {
        let mut st = self.state.lock().expect("controller state lock");
        st.attempt_seq += 1;
        let attempt_id = format!("verify-attempt-{}", st.attempt_seq);
        let note = if explicit_fresh {
            "explicit fresh attempt started; prior audit history retained"
        } else {
            "resumed preserving valid results and audit history"
        };
        let entry = AuditHistoryEntry {
            attempt_id: attempt_id.clone(),
            revision: st.active_revision,
            fresh: explicit_fresh,
            timestamp: Utc::now(),
            note: note.to_string(),
        };
        st.projection.audit_history.push(entry);

        let valid_results = if explicit_fresh {
            BTreeMap::new()
        } else {
            st.projection.valid_results.clone()
        };
        let audit_history = st.projection.audit_history.clone();
        VerifyAttempt {
            attempt_id,
            fresh: explicit_fresh,
            valid_results,
            audit_history,
        }
    }
}

/// Returns `true` iff BOTH captures are complete AND every single parameter matches
/// exactly (R56).
pub fn can_share_blind_reconstruction(a: &CaptureParams, b: &CaptureParams) -> bool {
    if !a.complete || !b.complete {
        return false;
    }
    if a.explicit_base.is_empty()
        || a.full_content_digest.is_empty()
        || a.revision_identity.is_empty()
        || a.reader.is_empty()
        || a.prompt.is_empty()
        || a.review_purpose.is_empty()
    {
        return false;
    }
    if a.explicit_base != b.explicit_base
        || a.full_content_digest != b.full_content_digest
        || a.revision_identity != b.revision_identity
        || a.reader != b.reader
        || a.prompt != b.prompt
        || a.isolation_tier != b.isolation_tier
        || a.review_purpose != b.review_purpose
    {
        return false;
    }
    let a_res = dedup_sorted_copy(&a.context_restrictions);
    let b_res = dedup_sorted_copy(&b.context_restrictions);
    !a_res.is_empty() && a_res == b_res
}

/// Unconditionally rejects converting auditor/LLM votes into trusted test results (R56).
pub fn convert_auditor_vote_to_test_result(_vote: &AuditorVote) -> Result<ObservedCase, OathError> {
    Err(OathError::gate(
        GateStatus::PolicyViolation,
        REASON_POLICY_VIOLATION,
        "auditor votes never convert into trusted test results",
        false,
    ))
}

// --- Static Spec-Test Coverage Reconciler (R58, R59) ---

/// Built ONCE from immutable inputs and shared across both partial (`spec_cov_partial`)
/// and full (`spec_cov_full` / `SPEC_COV_FULL_SUITE=1`) reconciliation runs (R58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticSpecIndex {
    pub index_digest: String,
    pub file_count: usize,
    pub files_scanned: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scanned_files_digest: String,
    pub scan_count: i32,
    pub required_claims: Vec<String>,
    pub required_direct_fixtures: Vec<String>,
    pub required_hub_fixtures: Vec<String>,
    pub required_gate_record_fixtures: Vec<String>,
    pub required_subtests: Vec<String>,
}

/// Performs real filesystem traversal and file reads over a test tree so `scan_count()`
/// and `files_read()` measure genuine I/O (R58).
pub struct StaticIndexScanner {
    scan_count: AtomicI32,
    files_read: AtomicI64,
}

impl Default for StaticIndexScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl StaticIndexScanner {
    pub fn new() -> Self {
        Self {
            scan_count: AtomicI32::new(0),
            files_read: AtomicI64::new(0),
        }
    }

    pub fn scan_count(&self) -> i32 {
        self.scan_count.load(Ordering::SeqCst)
    }

    pub fn files_read(&self) -> i64 {
        self.files_read.load(Ordering::SeqCst)
    }

    /// Walks `root_dir` once, rejects symlinks, reads every `*_test.go` file to compute a
    /// canonical digest, increments real atomic counters, and returns the immutable
    /// [`StaticSpecIndex`] enforcing the 30 + 4 + 1 fixture taxonomy (R58, R59).
    pub fn scan_dir(
        &self,
        root_dir: &Path,
        required_claims: &[String],
        required_subtests: &[String],
        required_direct_fixtures: &[String],
        required_hub_fixtures: &[String],
        required_gate_record_fixtures: &[String],
    ) -> Result<StaticSpecIndex, OathError> {
        if root_dir.as_os_str().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "static spec scan root_dir must be non-empty",
                false,
            ));
        }
        let meta = fs::symlink_metadata(root_dir).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat scan root {:?}: {e}", root_dir),
                false,
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!(
                    "scan root {:?} must be a real non-symlink directory",
                    root_dir
                ),
                false,
            ));
        }

        #[derive(Serialize)]
        struct FileDigest {
            rel_path: String,
            sha256: String,
        }
        let mut entries = Vec::new();
        walk_test_files(root_dir, root_dir, self, &mut entries, &mut |rel_path, sha256| {
            FileDigest { rel_path, sha256 }
        })?;

        if entries.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("static spec scan found zero *_test.go files under {:?}", root_dir),
                false,
            ));
        }
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let (_, files_digest) = canonical_json_and_sha256(&entries)?;
        let scans = self.scan_count.fetch_add(1, Ordering::SeqCst) + 1;
        build_static_spec_index_internal(
            entries.len(),
            entries.len(),
            files_digest,
            scans,
            required_claims,
            required_subtests,
            required_direct_fixtures,
            required_hub_fixtures,
            required_gate_record_fixtures,
        )
    }
}

fn walk_test_files<T, F>(
    root: &Path,
    dir: &Path,
    scanner: &StaticIndexScanner,
    out: &mut Vec<T>,
    make: &mut F,
) -> Result<(), OathError>
where
    F: FnMut(String, String) -> T,
{
    let rd = fs::read_dir(dir).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("read_dir {:?}: {e}", dir),
            false,
        )
    })?;
    for item in rd {
        let entry = item.map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("dir entry {:?}: {e}", dir),
                false,
            )
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("lstat {:?}: {e}", path),
                false,
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("symlink {:?} rejected during static spec scan", path),
                false,
            ));
        }
        if meta.is_dir() {
            walk_test_files(root, &path, scanner, out, make)?;
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with("_test.go") {
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("non-regular file {:?} rejected during static spec scan", path),
                false,
            ));
        }
        let f = File::open(&path).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("open {:?}: {e}", path),
                false,
            )
        })?;
        let mut raw = Vec::new();
        f.take(MAX_STATIC_SPEC_TEST_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("read {:?}: {e}", path),
                    false,
                )
            })?;
        if (raw.len() as u64) > MAX_STATIC_SPEC_TEST_FILE_BYTES {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "test file {:?} exceeds {}-byte static scan cap",
                    path, MAX_STATIC_SPEC_TEST_FILE_BYTES
                ),
                false,
            ));
        }
        scanner.files_read.fetch_add(1, Ordering::SeqCst);
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        out.push(make(rel, sha256_hex(&raw)));
    }
    Ok(())
}

/// Rebuilt freshly on every run with actual observed outcomes (R58, R59).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicCatalog {
    pub run_id: String,
    pub purpose: String, // PURPOSE_SPEC_COV_PARTIAL or PURPOSE_SPEC_COV_FULL
    pub outer_test_passed: bool,
    pub observed_subtests: BTreeMap<String, bool>,
    pub claim_mappings: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub multi_claim_mappings: BTreeMap<String, Vec<String>>,
    pub direct_fixture_results: BTreeMap<String, bool>,
    pub hub_behavioral_results: BTreeMap<String, bool>,
    pub gate_record_runtime_results: BTreeMap<String, bool>,
}

/// Captures joint subtest/claim/fixture verification results (R58, R59).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub purpose: String,
    pub passed: bool,
    pub discharges_full_suite: bool,
    pub shared_static_index_digest: String,
    pub rebuilt_dynamic_catalog: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_subtests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_claim_mappings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_direct_fixtures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_hub_fixtures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_gate_record_fixtures: Vec<String>,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Builds the single immutable [`StaticSpecIndex`] once, deduplicating and trimming entries
/// BEFORE enforcing the exact 30 direct + 4 Hub + 1 gate-record fixture counts (P1-16, R59).
pub fn build_static_spec_index(
    file_count: usize,
    required_claims: &[String],
    required_subtests: &[String],
    required_direct_fixtures: &[String],
    required_hub_fixtures: &[String],
    required_gate_record_fixtures: &[String],
) -> Result<StaticSpecIndex, OathError> {
    build_static_spec_index_internal(
        file_count,
        file_count,
        String::new(),
        1,
        required_claims,
        required_subtests,
        required_direct_fixtures,
        required_hub_fixtures,
        required_gate_record_fixtures,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_static_spec_index_internal(
    file_count: usize,
    files_scanned: usize,
    scanned_files_digest: String,
    scan_count: i32,
    required_claims: &[String],
    required_subtests: &[String],
    required_direct_fixtures: &[String],
    required_hub_fixtures: &[String],
    required_gate_record_fixtures: &[String],
) -> Result<StaticSpecIndex, OathError> {
    if file_count == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("static spec index file_count must be > 0, got {file_count}"),
            false,
        ));
    }
    let claims = dedup_sorted_copy(required_claims);
    let subtests = dedup_sorted_copy(required_subtests);
    let direct = dedup_sorted_copy(required_direct_fixtures);
    let hub = dedup_sorted_copy(required_hub_fixtures);
    let gate_rec = dedup_sorted_copy(required_gate_record_fixtures);

    if claims.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "static spec index requires at least one non-empty claim",
            false,
        ));
    }
    if subtests.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "static spec index requires at least one non-empty subtest",
            false,
        ));
    }
    if direct.len() != EXPECTED_DIRECT_GO_FIXTURE_COUNT {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "documented unique direct Go fixture count must be {EXPECTED_DIRECT_GO_FIXTURE_COUNT}, got {}",
                direct.len()
            ),
            false,
        ));
    }
    if hub.len() != EXPECTED_HUB_BEHAVIORAL_FIXTURE_COUNT {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "documented unique Hub behavioral fixture count must be {EXPECTED_HUB_BEHAVIORAL_FIXTURE_COUNT}, got {}",
                hub.len()
            ),
            false,
        ));
    }
    if gate_rec.len() != EXPECTED_GATE_RECORD_RUNTIME_FIXTURE_COUNT {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "documented unique gate-record runtime fixture count must be {EXPECTED_GATE_RECORD_RUNTIME_FIXTURE_COUNT}, got {}",
                gate_rec.len()
            ),
            false,
        ));
    }

    let mut all_fixtures = BTreeSet::new();
    for f in &direct {
        all_fixtures.insert(f.as_str());
    }
    for f in &hub {
        if !all_fixtures.insert(f.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("fixture {f:?} duplicated across direct and Hub buckets"),
                false,
            ));
        }
    }
    for f in &gate_rec {
        if !all_fixtures.insert(f.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("fixture {f:?} duplicated across gate-record and other fixture buckets"),
                false,
            ));
        }
    }

    let mut idx = StaticSpecIndex {
        index_digest: String::new(),
        file_count,
        files_scanned,
        scanned_files_digest,
        scan_count,
        required_claims: claims,
        required_direct_fixtures: direct,
        required_hub_fixtures: hub,
        required_gate_record_fixtures: gate_rec,
        required_subtests: subtests,
    };
    let (_, digest) = canonical_json_and_sha256(&idx)?;
    idx.index_digest = digest;
    Ok(idx)
}

/// Shares ONE immutable [`StaticSpecIndex`] across both partial and full reconciliation runs
/// while rebuilding [`DynamicCatalog`] freshly each run (R58, R59).
pub struct SpecCoverageReconciler {
    static_index: StaticSpecIndex,
    scanner: Option<Arc<StaticIndexScanner>>,
    scan_calls: AtomicI32,
}

impl SpecCoverageReconciler {
    pub fn new(idx: StaticSpecIndex) -> Result<Self, OathError> {
        Self::with_scanner(idx, None)
    }

    pub fn with_scanner(
        idx: StaticSpecIndex,
        scanner: Option<Arc<StaticIndexScanner>>,
    ) -> Result<Self, OathError> {
        if idx.index_digest.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "static spec index must be initialized",
                false,
            ));
        }
        let sc = idx.scan_count;
        Ok(Self {
            static_index: idx,
            scanner,
            scan_calls: AtomicI32::new(sc),
        })
    }

    /// Returns a cloned copy of the shared immutable index (P1-16).
    pub fn static_index(&self) -> StaticSpecIndex {
        self.static_index.clone()
    }

    /// Returns how many times the static index was built/scanned.
    pub fn static_scan_count(&self) -> i32 {
        if let Some(ref s) = self.scanner {
            s.scan_count()
        } else {
            self.scan_calls.load(Ordering::SeqCst)
        }
    }

    /// Evaluates a package run (`purpose: "spec_cov_partial"`).
    /// A partial pass NEVER discharges `SPEC_COV_FULL_SUITE=1` full reconciliation (R58).
    pub fn reconcile_partial(&self, catalog: &DynamicCatalog) -> Result<ReconcileReport, OathError> {
        if catalog.purpose != PURPOSE_SPEC_COV_PARTIAL {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SUBJECT_KIND_MISMATCH,
                format!(
                    "partial reconcile requires purpose {PURPOSE_SPEC_COV_PARTIAL:?}, got {:?}",
                    catalog.purpose
                ),
                false,
            ));
        }
        let mut rep = self.evaluate(catalog);
        rep.discharges_full_suite = false;
        Ok(rep)
    }

    /// Evaluates full reconciliation (`purpose: "spec_cov_full"`, `SPEC_COV_FULL_SUITE=1`).
    pub fn reconcile_full(
        &self,
        env: &BTreeMap<String, String>,
        catalog: &DynamicCatalog,
    ) -> Result<ReconcileReport, OathError> {
        if env.get("SPEC_COV_FULL_SUITE").map(String::as_str) != Some("1") {
            return Err(OathError::gate(
                GateStatus::Failed,
                REASON_INCOMPLETE_EXECUTION,
                "full reconciliation requires SPEC_COV_FULL_SUITE=1",
                false,
            ));
        }
        if catalog.purpose != PURPOSE_SPEC_COV_FULL {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SUBJECT_KIND_MISMATCH,
                format!(
                    "partial/wrong purpose {:?} cannot discharge SPEC_COV_FULL_SUITE=1 full reconciliation",
                    catalog.purpose
                ),
                false,
            ));
        }
        let mut rep = self.evaluate(catalog);
        rep.discharges_full_suite = rep.passed;
        Ok(rep)
    }

    fn evaluate(&self, cat: &DynamicCatalog) -> ReconcileReport {
        let mut rep = ReconcileReport {
            purpose: cat.purpose.clone(),
            passed: false,
            discharges_full_suite: false,
            shared_static_index_digest: self.static_index.index_digest.clone(),
            rebuilt_dynamic_catalog: !cat.run_id.trim().is_empty(),
            missing_subtests: Vec::new(),
            missing_claim_mappings: Vec::new(),
            missing_direct_fixtures: Vec::new(),
            missing_hub_fixtures: Vec::new(),
            missing_gate_record_fixtures: Vec::new(),
            reason_code: REASON_OK.to_string(),
            detail: String::new(),
        };

        for st in &self.static_index.required_subtests {
            if !cat.observed_subtests.get(st).copied().unwrap_or(false) {
                rep.missing_subtests.push(st.clone());
            }
        }

        for claim in &self.static_index.required_claims {
            let mut raw_mapped = Vec::new();
            if let Some(single) = cat.claim_mappings.get(claim)
                && !single.trim().is_empty()
            {
                raw_mapped.push(single.trim().to_string());
            }
            if let Some(multi) = cat.multi_claim_mappings.get(claim) {
                for sub in multi {
                    if !sub.trim().is_empty() {
                        raw_mapped.push(sub.trim().to_string());
                    }
                }
            }
            let mapped = dedup_sorted_copy(&raw_mapped);
            if mapped.is_empty() {
                rep.missing_claim_mappings.push(claim.clone());
                continue;
            }
            let all_passed = mapped
                .iter()
                .all(|sub| cat.observed_subtests.get(sub).copied().unwrap_or(false));
            if !all_passed {
                rep.missing_claim_mappings.push(claim.clone());
            }
        }

        for fx in &self.static_index.required_direct_fixtures {
            if !cat.direct_fixture_results.get(fx).copied().unwrap_or(false) {
                rep.missing_direct_fixtures.push(fx.clone());
            }
        }
        for hfx in &self.static_index.required_hub_fixtures {
            if !cat.hub_behavioral_results.get(hfx).copied().unwrap_or(false) {
                rep.missing_hub_fixtures.push(hfx.clone());
            }
        }
        for gfx in &self.static_index.required_gate_record_fixtures {
            if !cat
                .gate_record_runtime_results
                .get(gfx)
                .copied()
                .unwrap_or(false)
            {
                rep.missing_gate_record_fixtures.push(gfx.clone());
            }
        }

        if !cat.outer_test_passed {
            rep.passed = false;
            rep.reason_code = REASON_REQUIRED_CASE_FAILED.to_string();
            rep.detail = "outer Go test did not pass".to_string();
        } else if !rep.rebuilt_dynamic_catalog {
            rep.passed = false;
            rep.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
            rep.detail = "dynamic per-run catalog missing run_id".to_string();
        } else if !rep.missing_claim_mappings.is_empty() {
            rep.passed = false;
            rep.reason_code = REASON_REQUIRED_CLAIM_MAPPING_MISSING.to_string();
            rep.detail = format!(
                "missing required claim mapping(s): {:?}",
                rep.missing_claim_mappings
            );
        } else if !rep.missing_direct_fixtures.is_empty()
            || !rep.missing_hub_fixtures.is_empty()
            || !rep.missing_gate_record_fixtures.is_empty()
        {
            rep.passed = false;
            rep.reason_code = REASON_REQUIRED_FIXTURE_MISSING.to_string();
            rep.detail = format!(
                "missing fixture comparison(s): direct={:?} hub={:?} gate_record={:?}",
                rep.missing_direct_fixtures,
                rep.missing_hub_fixtures,
                rep.missing_gate_record_fixtures
            );
        } else if !rep.missing_subtests.is_empty() {
            rep.passed = false;
            rep.reason_code = REASON_REQUIRED_CASE_MISSING.to_string();
            rep.detail = format!("missing required subtest(s): {:?}", rep.missing_subtests);
        } else {
            rep.passed = true;
            rep.reason_code = REASON_OK.to_string();
        }
        rep
    }
}

// --- Filesystem symlink / flock / atomic write helpers ---

fn reject_symlink(path: &Path) -> Result<(), OathError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    "refusing symlink path in micropi session/controller",
                    false,
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("lstat {:?}: {e}", path),
            false,
        )),
    }
}

fn reject_symlink_with_ancestors(path: &Path) -> Result<(), OathError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("current_dir: {e}"),
                    false,
                )
            })?
            .join(path)
    };
    let mut cur: &Path = abs.as_path();
    loop {
        reject_symlink(cur)?;
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    Ok(())
}

#[cfg(unix)]
fn fsync_dir(dir: &Path) -> Result<(), OathError> {
    let df = File::open(dir).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("open dir {:?}: {e}", dir),
            false,
        )
    })?;
    df.sync_all().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("fsync dir {:?}: {e}", dir),
            false,
        )
    })
}

#[cfg(not(unix))]
fn fsync_dir(_dir: &Path) -> Result<(), OathError> {
    Ok(())
}

#[cfg(unix)]
const LINUX_O_NOFOLLOW: i32 = {
    #[cfg(target_arch = "aarch64")]
    {
        0o100000
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0o400000
    }
};

#[cfg(unix)]
const LINUX_ELOOP: i32 = 40;

fn create_unique_temp(dir: &Path) -> Result<(PathBuf, File), OathError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(".micropi-tmp-{pid}-{seq}");
        let tmp_path = dir.join(name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(f) => return Ok((tmp_path, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create temp file in {:?}: {e}", dir),
                    false,
                ));
            }
        }
    }
    Err(OathError::gate(
        GateStatus::Inconclusive,
        REASON_INFRA_FAULT,
        format!("exhausted temp file attempts in {:?}", dir),
        false,
    ))
}

fn atomic_write_file_flocked(path: &Path, data: &[u8]) -> Result<(), OathError> {
    reject_symlink_with_ancestors(path)?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("create_dir_all {:?}: {e}", dir),
            false,
        )
    })?;
    reject_symlink_with_ancestors(dir)?;

    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    reject_symlink(&lock_path)?;

    let mut lock_opts = OpenOptions::new();
    lock_opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        lock_opts.mode(0o600).custom_flags(LINUX_O_NOFOLLOW);
    }
    let lock_file = lock_opts.open(&lock_path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(LINUX_ELOOP) {
            return OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                "refusing symlink lock file in micropi",
                false,
            );
        }
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("open lock file {:?}: {e}", lock_path),
            false,
        )
    })?;

    let lmeta = lock_file.metadata().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("stat lock file {:?}: {e}", lock_path),
            false,
        )
    })?;
    if !lmeta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            "lock file must be a regular file",
            false,
        ));
    }

    lock_file.lock().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("flock {:?}: {e}", lock_path),
            false,
        )
    })?;

    struct UnlockGuard<'a>(&'a File);
    impl Drop for UnlockGuard<'_> {
        fn drop(&mut self) {
            let _ = self.0.unlock();
        }
    }
    let _unlock = UnlockGuard(&lock_file);

    // Re-check symlink on path and ancestors under lock.
    reject_symlink_with_ancestors(path)?;

    let (tmp_path, mut tmp_file) = create_unique_temp(dir)?;
    if let Err(e) = tmp_file
        .write_all(data)
        .and_then(|()| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("write temp file {:?}: {e}", tmp_path),
            false,
        ));
    }
    drop(tmp_file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("rename {:?} -> {:?}: {e}", tmp_path, path),
            false,
        ));
    }
    fsync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::formal_design::derive_obligations;
    use crate::spec::{Node, NodeType, SCHEMA_VERSION_SPEC_CHANGE};
    use std::sync::mpsc;
    use std::thread;

    fn sample_graph(graph_id: &str, rev: &str, stmt: &str) -> ContractGraph {
        ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
            project_id: "proj-upi".to_string(),
            graph_id: graph_id.to_string(),
            revision: rev.to_string(),
            nodes: vec![Node::new("leaf-1", NodeType::FormalLeaf, stmt)],
            ..Default::default()
        }
    }

    #[test]
    fn test_formal_workflow_session_r53_r54_freeze_review() {
        let dir = tempfile::tempdir().unwrap();
        let session_path = dir.path().join("session.json");

        let g1 = sample_graph("graph-a", "rev-1", "original invariant");
        let mut s = FormalWorkflowSession::new("obj-1", "graph-a", true, &g1).unwrap();

        // Trigger automatic post-implementation verification at most ONCE per active revision (R53).
        assert!(s.trigger_post_impl_verify().unwrap());
        assert!(!s.trigger_post_impl_verify().unwrap());

        // Free-text revision preserves formal_design_origin & frozen_revision while advancing draft_revision.
        let g2 = sample_graph("graph-a", "rev-2", "refined invariant");
        s.revise_free_text(&g2).unwrap();
        assert!(s.formal_design_origin);
        assert_eq!(s.frozen_revision, "rev-1");
        assert_eq!(s.draft_revision, "rev-2");

        // Resume, delegate, switch mode, save & reload preserve state.
        s.resume();
        s.delegate("peer-alpha");
        s.switch_mode("strict");
        s.save_atomic(&session_path).unwrap();
        let mut reloaded = reload_session(&session_path).unwrap();
        assert!(reloaded.formal_design_origin);
        assert_eq!(reloaded.frozen_revision, "rev-1");
        assert_eq!(reloaded.draft_revision, "rev-2");
        assert_eq!(reloaded.auto_verify_triggered_rev, "rev-1");

        // Symlink path MUST be rejected.
        #[cfg(unix)]
        {
            let sym_path = dir.path().join("session-sym.json");
            std::os::unix::fs::symlink(&session_path, &sym_path).unwrap();
            assert!(reload_session(&sym_path).is_err());
        }

        // R54: Late answer for draft A (rev-1) rejected from binding to draft B (rev-2).
        reloaded.complete_verification();
        let err = reloaded
            .submit_bound_answer(BoundAnswer {
                objective_id: reloaded.objective_id.clone(),
                graph_id: reloaded.graph_id.clone(),
                revision: "rev-1".to_string(),
                dependent_digest: reloaded.frozen_dependent_digest.clone(),
                kind: "backtranslation".to_string(),
                payload: "stale answer from draft A".to_string(),
            })
            .unwrap_err();
        let (status, _, _) = err.gate_details(GateStatus::Failed, REASON_POLICY_VIOLATION);
        assert_eq!(status, GateStatus::Stale);

        // Valid answer for current draft B succeeds.
        reloaded
            .submit_bound_answer(BoundAnswer {
                objective_id: reloaded.objective_id.clone(),
                graph_id: reloaded.graph_id.clone(),
                revision: "rev-2".to_string(),
                dependent_digest: reloaded.draft_dependent_digest.clone(),
                kind: "solver".to_string(),
                payload: "unsat".to_string(),
            })
            .unwrap();

        // R54: Missing UI grants zero approval & stale/missing stored eval blocks plan approval.
        let (ok, gaps) = reloaded.can_approve_plan(false);
        assert!(!ok && !gaps.is_empty());
        reloaded.record_stored_evaluation("rev-1", true, &[]);
        assert!(!reloaded.can_approve_plan(true).0);

        // P1-15: freeze_draft_for_approval fails while verification_active, succeeds once ended.
        reloaded.verification_active = true;
        reloaded.record_stored_evaluation("rev-2", true, &[]);
        assert!(reloaded.freeze_draft_for_approval().is_err());
        reloaded.complete_verification();
        reloaded.freeze_draft_for_approval().unwrap();
        let (ok, gaps) = reloaded.can_approve_plan(true);
        assert!(ok && gaps.is_empty(), "gaps={gaps:?}");

        // P1-15: reload_session detects tampered graph digest.
        let tampered_raw = fs::read_to_string(&session_path).unwrap().replacen(
            &s.frozen_dependent_digest,
            "0000000000000000000000000000000000000000000000000000000000000000",
            1,
        );
        let bad_digest_path = dir.path().join("bad-digest.json");
        fs::write(&bad_digest_path, tampered_raw).unwrap();
        assert!(reload_session(&bad_digest_path).is_err());

        // R54: Disabling optional auditor or removing µPi leaves protected obligations unchanged.
        let base_obs = derive_obligations(&g1).unwrap();
        reloaded.optional_auditor_enabled = false;
        reloaded.micropi_present = false;
        let eff = reloaded.effective_protected_obligations(&base_obs);
        assert_eq!(eff.len(), base_obs.len());

        // R53: Starting a new objective spawns a completely separate fresh graph.
        let g_new = sample_graph("graph-b", "rev-1", "different objective");
        let s_new = reloaded.start_new_objective("obj-2", "graph-b", &g_new).unwrap();
        assert_ne!(s_new.graph_id, reloaded.graph_id);
        assert_ne!(s_new.objective_id, reloaded.objective_id);
        assert!(s_new.auto_verify_triggered_rev.is_empty());
    }

    #[test]
    fn test_verify_controller_r56_r57_r60() {
        let dir = tempfile::tempdir().unwrap();
        let report_path = dir.path().join("report.json");
        let graph_path = dir.path().join("graph.json");
        let ctrl = Arc::new(VerifyController::new(
            Some(report_path),
            Some(graph_path),
        ));

        // Verify persist_state executes ALL file I/O strictly OFF state lock.
        let (io_tx, io_rx) = mpsc::channel();
        let (rel_tx, rel_rx) = mpsc::channel();
        let rel_rx = Mutex::new(rel_rx);
        ctrl.set_on_before_persist_io(Some(Arc::new(move || {
            let _ = io_tx.send(());
            let _ = rel_rx.lock().unwrap().recv();
        })));

        let g = sample_graph("g1", "rev-1", "stmt");
        let start_rev = ctrl.active_revision();
        let ctrl_bg = Arc::clone(&ctrl);
        let g_bg = g.clone();
        let handle = thread::spawn(move || {
            let mut valid = BTreeMap::new();
            valid.insert("leaf-1".to_string(), "pass".to_string());
            ctrl_bg.persist_state(
                StoredProjection {
                    revision: start_rev,
                    status: "ci_pending".to_string(),
                    ci_pending: true,
                    valid_results: valid,
                    ..Default::default()
                },
                Some(&g_bg),
            )
        });

        io_rx.recv().unwrap();
        let ts = ctrl.tool_status();
        let ss = ctrl.slash_status();
        assert_eq!(ts.status, ss.status);
        assert_eq!(ts.revision, ss.revision);

        let rev2 = ctrl.advance_revision();
        assert_eq!(rev2, 1);
        rel_tx.send(()).unwrap();
        let written1 = handle.join().unwrap().unwrap();
        assert!(!written1, "stale rev-0 write should have been discarded");

        // P0-28 Regression: persist_mu ensures concurrent G1(rev1) + G2(rev2) never leaves rev1 on disk.
        let race_report = dir.path().join("race-report.json");
        let race_graph = dir.path().join("race-graph.json");
        let ctrl2 = Arc::new(VerifyController::new(
            Some(race_report.clone()),
            Some(race_graph),
        ));
        let r1 = ctrl2.advance_revision();
        let (g1_tx, g1_rx) = mpsc::channel();
        let (g1_rel_tx, g1_rel_rx) = mpsc::channel();
        let g1_rel_rx = Mutex::new(g1_rel_rx);
        ctrl2.set_on_before_persist_io(Some(Arc::new(move || {
            let _ = g1_tx.send(());
            let _ = g1_rel_rx.lock().unwrap().recv();
        })));
        let ctrl2_bg = Arc::clone(&ctrl2);
        let g_bg2 = g.clone();
        let race_handle = thread::spawn(move || {
            let mut valid = BTreeMap::new();
            valid.insert("k".to_string(), "rev1".to_string());
            ctrl2_bg.persist_state(
                StoredProjection {
                    revision: r1,
                    status: "stale".to_string(),
                    valid_results: valid,
                    ..Default::default()
                },
                Some(&g_bg2),
            )
        });
        g1_rx.recv().unwrap();
        ctrl2.set_on_before_persist_io(None);
        let r2 = ctrl2.advance_revision();
        let mut valid2 = BTreeMap::new();
        valid2.insert("k".to_string(), "rev2".to_string());
        let ok_r2 = ctrl2
            .persist_state(
                StoredProjection {
                    revision: r2,
                    status: "passed".to_string(),
                    valid_results: valid2,
                    ..Default::default()
                },
                Some(&g),
            )
            .unwrap();
        assert!(ok_r2);
        g1_rel_tx.send(()).unwrap();
        assert!(!race_handle.join().unwrap().unwrap());
        assert_eq!(ctrl2.tool_status().revision, r2);
        let disk_str = fs::read_to_string(&race_report).unwrap();
        assert!(disk_str.contains("\"revision\":2"), "disk={disk_str}");

        // Future revision mismatch rejected without mutating active_revision.
        ctrl.set_on_before_persist_io(None);
        assert!(!ctrl
            .persist_state(
                StoredProjection {
                    revision: rev2 + 1,
                    status: "passed".to_string(),
                    ..Default::default()
                },
                Some(&g),
            )
            .unwrap());
        assert_eq!(ctrl.active_revision(), rev2);
        let mut valid_ok = BTreeMap::new();
        valid_ok.insert("leaf-1".to_string(), "pass".to_string());
        assert!(ctrl
            .persist_state(
                StoredProjection {
                    revision: rev2,
                    status: "ci_pending".to_string(),
                    ci_pending: true,
                    valid_results: valid_ok,
                    ..Default::default()
                },
                Some(&g),
            )
            .unwrap());

        // Unified projection & ci_pending immediate termination (R57).
        assert_eq!(ctrl.terminate_if_ci_pending(), (true, "terminate_local_pass"));
        assert_eq!(ctrl.tool_status().ci_pending, ctrl.slash_status().ci_pending);

        // ResumeVerify preserves valid results & history on resume, clears valid results on explicit_fresh.
        let att1 = ctrl.resume_verify(false);
        assert_eq!(att1.valid_results.get("leaf-1").map(String::as_str), Some("pass"));
        assert_eq!(att1.audit_history.len(), 1);
        let att2 = ctrl.resume_verify(true);
        assert!(att2.valid_results.is_empty());
        assert_eq!(att2.audit_history.len(), 2);

        // R56: can_share_blind_reconstruction requires complete AND exact match on every parameter.
        let mut base = CaptureParams {
            complete: true,
            explicit_base: "abc123".to_string(),
            full_content_digest: "dig-full".to_string(),
            revision_identity: "rev-2".to_string(),
            reader: "reader-1".to_string(),
            prompt: "blind-diff-v1".to_string(),
            context_restrictions: vec!["no_solution".to_string()],
            isolation_tier: IsolationTier::Tier2,
            review_purpose: "retrace".to_string(),
        };
        assert!(can_share_blind_reconstruction(&base, &base));
        let mut incomplete = base.clone();
        incomplete.complete = false;
        assert!(!can_share_blind_reconstruction(&base, &incomplete));
        let mut diff_purpose = base.clone();
        diff_purpose.review_purpose = "other".to_string();
        assert!(!can_share_blind_reconstruction(&base, &diff_purpose));
        let mut diff_tier = base.clone();
        diff_tier.isolation_tier = IsolationTier::Tier1;
        assert!(!can_share_blind_reconstruction(&base, &diff_tier));

        // P2-06: context_restrictions compared as canonical sorted non-empty set.
        let mut reordered = base.clone();
        base.context_restrictions = vec!["b".into(), "a".into()];
        reordered.context_restrictions = vec!["a".into(), "b".into(), "a".into()];
        assert!(can_share_blind_reconstruction(&base, &reordered));
        let mut empty_res = base.clone();
        empty_res.context_restrictions.clear();
        assert!(!can_share_blind_reconstruction(&empty_res, &empty_res));

        // Auditor votes never convert into trusted test results (R56).
        assert!(convert_auditor_vote_to_test_result(&AuditorVote {
            auditor_id: "a1".into(),
            vote: "approve".into(),
            case_id: "c1".into(),
        })
        .is_err());
    }

    #[test]
    fn test_spec_coverage_reconciler_r58_r59() {
        let direct: Vec<String> = (0..EXPECTED_DIRECT_GO_FIXTURE_COUNT)
            .map(|i| format!("direct-fx-{i:02}"))
            .collect();
        let direct_map: BTreeMap<String, bool> =
            direct.iter().map(|n| (n.clone(), true)).collect();
        let hub: Vec<String> = [
            "hub-incident-post-fix",
            "hub-bug-a",
            "hub-bug-b",
            "hub-f5-reporter-blocked",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let hub_map: BTreeMap<String, bool> = hub.iter().map(|n| (n.clone(), true)).collect();
        let gate_rec = vec!["gate-record-approve".to_string()];
        let gate_rec_map: BTreeMap<String, bool> =
            [("gate-record-approve".to_string(), true)].into_iter().collect();

        // Real filesystem scanner counts genuine *_test.go reads and stays at scan_count == 1.
        let scan_dir = tempfile::tempdir().unwrap();
        for i in 0..6 {
            fs::write(
                scan_dir.path().join(format!("spec_{i:02}_test.go")),
                format!("package demo\n// test file {i}\n"),
            )
            .unwrap();
        }
        let scanner = Arc::new(StaticIndexScanner::new());
        let claims = vec!["claim-1".to_string()];
        let subtests = vec!["sub-1".to_string()];
        let idx = scanner
            .scan_dir(scan_dir.path(), &claims, &subtests, &direct, &hub, &gate_rec)
            .unwrap();
        assert_eq!(idx.files_scanned, 6);
        assert_eq!(scanner.files_read(), 6);
        assert_eq!(scanner.scan_count(), 1);
        assert!(!idx.scanned_files_digest.is_empty());

        let rec = SpecCoverageReconciler::with_scanner(idx, Some(Arc::clone(&scanner))).unwrap();

        let mut full_catalog = DynamicCatalog {
            run_id: "run-1".to_string(),
            purpose: PURPOSE_SPEC_COV_PARTIAL.to_string(),
            outer_test_passed: true,
            observed_subtests: [("sub-1".to_string(), true)].into_iter().collect(),
            claim_mappings: [("claim-1".to_string(), "sub-1".to_string())].into_iter().collect(),
            multi_claim_mappings: BTreeMap::new(),
            direct_fixture_results: direct_map.clone(),
            hub_behavioral_results: hub_map.clone(),
            gate_record_runtime_results: gate_rec_map.clone(),
        };

        // R58: Partial run passes locally but NEVER discharges SPEC_COV_FULL_SUITE=1.
        let p_rep = rec.reconcile_partial(&full_catalog).unwrap();
        assert!(p_rep.passed && !p_rep.discharges_full_suite);
        let full_env: BTreeMap<String, String> =
            [("SPEC_COV_FULL_SUITE".to_string(), "1".to_string())].into_iter().collect();
        assert!(rec.reconcile_full(&full_env, &full_catalog).is_err());

        // Full run shares the exact same StaticSpecIndex (scan_count stays 1, files_read stays 6).
        full_catalog.purpose = PURPOSE_SPEC_COV_FULL.to_string();
        full_catalog.run_id = "run-2".to_string();
        let f_rep = rec.reconcile_full(&full_env, &full_catalog).unwrap();
        assert!(f_rep.passed && f_rep.discharges_full_suite);
        assert_eq!(f_rep.shared_static_index_digest, p_rep.shared_static_index_digest);
        assert_eq!(rec.static_scan_count(), 1);
        assert_eq!(scanner.files_read(), 6);

        // R59 neg (1): Missing claim mapping blocks even with green outer test.
        let mut missing_claim = full_catalog.clone();
        missing_claim.claim_mappings.clear();
        let rep_claim = rec.reconcile_full(&full_env, &missing_claim).unwrap();
        assert!(!rep_claim.passed && rep_claim.reason_code == REASON_REQUIRED_CLAIM_MAPPING_MISSING);

        // R59 neg (2a): Missing direct fixture blocks.
        let mut missing_direct = full_catalog.clone();
        missing_direct.direct_fixture_results.remove("direct-fx-00");
        let rep_fx = rec.reconcile_full(&full_env, &missing_direct).unwrap();
        assert!(!rep_fx.passed && rep_fx.reason_code == REASON_REQUIRED_FIXTURE_MISSING);

        // R59 neg (2b): Missing Hub behavioral fixture blocks.
        let mut missing_hub = full_catalog.clone();
        missing_hub.hub_behavioral_results.remove("hub-bug-a");
        let rep_hub = rec.reconcile_full(&full_env, &missing_hub).unwrap();
        assert!(!rep_hub.passed && rep_hub.missing_hub_fixtures.len() == 1);

        // R59 neg (2c): Missing gate-record-approve runtime fixture blocks.
        let mut missing_gate = full_catalog.clone();
        missing_gate.gate_record_runtime_results.clear();
        let rep_gate = rec.reconcile_full(&full_env, &missing_gate).unwrap();
        assert!(!rep_gate.passed && rep_gate.missing_gate_record_fixtures.len() == 1);

        // P1-16: Duplicate/empty/cross-bucket fixture lists fail count/disjointness checks after dedup.
        let dup_direct = vec!["same-fx".to_string(); EXPECTED_DIRECT_GO_FIXTURE_COUNT];
        assert!(build_static_spec_index(10, &claims, &subtests, &dup_direct, &hub, &gate_rec).is_err());
        let empty_direct = vec![String::new(); EXPECTED_DIRECT_GO_FIXTURE_COUNT];
        assert!(build_static_spec_index(10, &claims, &subtests, &empty_direct, &hub, &gate_rec).is_err());
        assert!(build_static_spec_index(0, &claims, &subtests, &direct, &hub, &gate_rec).is_err());
        assert!(build_static_spec_index(10, &[], &subtests, &direct, &hub, &gate_rec).is_err());
        assert!(build_static_spec_index(10, &claims, &subtests, &direct, &hub, &["hub-bug-a".to_string()]).is_err());

        // Symlink inside scan directory rejected.
        #[cfg(unix)]
        {
            let sym_dir = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(
                scan_dir.path().join("spec_00_test.go"),
                sym_dir.path().join("link_test.go"),
            )
            .unwrap();
            assert!(StaticIndexScanner::new()
                .scan_dir(sym_dir.path(), &claims, &subtests, &direct, &hub, &gate_rec)
                .is_err());
        }

        // P1-16: static_index() returns an independent clone.
        let mut snap = rec.static_index();
        snap.required_claims[0] = "MUTATED".to_string();
        snap.required_gate_record_fixtures[0] = "MUTATED".to_string();
        assert_ne!(rec.static_index().required_claims[0], "MUTATED");
        assert_ne!(rec.static_index().required_gate_record_fixtures[0], "MUTATED");

        // P2-07: Multi-subtest claim mappings require ALL mapped subtests to pass.
        let mut multi_cat = full_catalog.clone();
        multi_cat.claim_mappings.clear();
        multi_cat.observed_subtests.insert("sub-a".to_string(), true);
        multi_cat.observed_subtests.insert("sub-b".to_string(), false);
        multi_cat.multi_claim_mappings.insert(
            "claim-1".to_string(),
            vec!["sub-a".to_string(), "sub-b".to_string()],
        );
        let rep_multi_fail = rec.reconcile_full(&full_env, &multi_cat).unwrap();
        assert!(!rep_multi_fail.passed && rep_multi_fail.reason_code == REASON_REQUIRED_CLAIM_MAPPING_MISSING);
        multi_cat.observed_subtests.insert("sub-b".to_string(), true);
        assert!(rec.reconcile_full(&full_env, &multi_cat).unwrap().passed);
    }
}
