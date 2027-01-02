//! Persistent single-execution-group scheduler, idempotent event ledger, bounded
//! transient infrastructure retry state machine, and commit-SHA-decoupled R43/R44
//! persistent domain-failure tracking matching `internal/runner/scheduler.go`.

use oath_core::jcs::validate_strict_json_no_case_collisions;
use oath_core::types::{
    safe_reason_code, CaseClaimLink, CaseOutcomeStatus, DomainVerdict, GateStatus, NullableError,
    OathError, ObservedCase, RunResult, REASON_AUTHORITATIVE_CONFLICT,
    REASON_DUPLICATE_TERMINAL_EVENT, REASON_ESCAPING_SYMLINK_OR_COLLISION,
    REASON_INCOMPLETE_EXECUTION, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_SCHEDULER_STATE_FILE_BYTES: usize = 64 << 20;
const SCHEDULER_SCHEMA_VERSION_V1: i32 = 1;
const SCHEDULER_SCHEMA_VERSION_V2: i32 = 2;

/// Lifecycle state of a single execution attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    Planned,
    Running,
    Succeeded,
    DomainFailed,
    InfraFailed,
    Inconclusive,
    Superseded,
    FrozenConflict,
}

impl AttemptState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            AttemptState::Succeeded
                | AttemptState::DomainFailed
                | AttemptState::InfraFailed
                | AttemptState::Inconclusive
                | AttemptState::Superseded
                | AttemptState::FrozenConflict
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AttemptState::Planned => "planned",
            AttemptState::Running => "running",
            AttemptState::Succeeded => "succeeded",
            AttemptState::DomainFailed => "domain_failed",
            AttemptState::InfraFailed => "infra_failed",
            AttemptState::Inconclusive => "inconclusive",
            AttemptState::Superseded => "superseded",
            AttemptState::FrozenConflict => "frozen_conflict",
        }
    }
}

/// Uniquely identifies a scheduled execution group.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GroupKey {
    #[serde(rename = "ProjectID", alias = "project_id", default)]
    pub project_id: String,
    #[serde(
        rename = "EffectiveInputDigest",
        alias = "effective_input_digest",
        default
    )]
    pub effective_input_digest: String,
    #[serde(rename = "Profile", alias = "profile", default)]
    pub profile: String,
    #[serde(rename = "Purpose", alias = "purpose", default)]
    pub purpose: String,
    #[serde(rename = "Group", alias = "group", default)]
    pub group: String,
}

/// Tracks one whole-group execution attempt and its delivered events.
#[derive(Debug, Clone)]
pub struct ExecutionAttempt {
    pub run_id: String,
    pub attempt_number: usize,
    pub owner: String,
    pub host_id: String,
    pub has_owner_lock: bool,
    pub state: AttemptState,
    pub result: Option<RunResult>,
    pub events: BTreeMap<String, String>,
    pub case_events: BTreeMap<String, String>,
    pub case_verdicts: BTreeMap<String, CaseOutcomeStatus>,
}

/// Holds the authoritative execution history for one `GroupKey`.
#[derive(Debug, Clone)]
pub struct GroupRecord {
    pub key: GroupKey,
    pub active_run_id: String,
    pub attempts: Vec<ExecutionAttempt>,
    pub infra_retries_used: usize,
    pub frozen: bool,
    pub freeze_reason: String,
    pub persistent_domain_fail: bool,
    pub authoritative_verdict: Option<DomainVerdict>,
    pub authoritative_cases: BTreeMap<String, CaseOutcomeStatus>,
    pub superseded_run_ids: BTreeSet<String>,
}

/// Typed R44 persistent domain failure entry.
/// `digest_version == 2` denotes a V2 commit-SHA-independent (`tree_content_digest`) record;
/// `digest_version < 2` denotes an unresolved legacy V1 record requiring migration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistentFailureRecord {
    pub project_id: String,
    pub effective_input_digest: String,
    pub originating_run_id: String,
    pub related_run_ids: Vec<String>,
    pub digest_version: i32,
    pub migrated_from_digest: String,
    pub tree_content_digest: String,
    pub originating_commit: String,
    pub policy_digest: String,
    pub spec_identity: String,
    pub platform: String,
    pub profile: String,
    pub purpose: String,
    pub verifier_id: String,
}

/// Result of `check_or_migrate_persistent_failure`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FailureMigrationCheck {
    pub matched_run_id: String,
    pub unresolved_legacy: bool,
    pub unresolved_run_id: String,
}

#[derive(Debug, Default)]
struct SchedulerInner {
    total_workers_used: usize,
    groups: BTreeMap<GroupKey, GroupRecord>,
    persistent_failures: BTreeMap<String, PersistentFailureRecord>,
    unresolved_legacy_failures: BTreeMap<String, PersistentFailureRecord>,
}

/// Single-execution-group scheduler, idempotent event ledger, bounded transient
/// infrastructure retry state machine, persistent domain-failure tracker, and
/// authoritative contradiction freeze (R34, R43, R44).
pub struct GroupScheduler {
    persist_path: Option<PathBuf>,
    max_infra_retries: usize,
    global_worker_budget: usize,
    inner: Mutex<SchedulerInner>,
}

pub type ExecutionLedger = GroupScheduler;

impl GroupScheduler {
    /// Constructs an in-memory scheduler enforcing shared retry and worker budgets.
    pub fn new(max_infra_retries: usize, global_worker_budget: usize) -> Self {
        Self {
            persist_path: None,
            max_infra_retries,
            global_worker_budget,
            inner: Mutex::new(SchedulerInner::default()),
        }
    }

    /// Constructs a `GroupScheduler` backed by durable atomic JSON persistence at `path`
    /// with OS-level cross-process file locking (`flock`) and strict JSON decoding (P1-09).
    pub fn new_persistent(
        path: impl AsRef<Path>,
        max_infra_retries: usize,
        global_worker_budget: usize,
    ) -> Result<Self, OathError> {
        let p = path.as_ref();
        if p.as_os_str().is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "persistent scheduler path is required",
                false,
            ));
        }
        let abs_path = absolute_clean_path(p)?;
        check_no_symlink_ancestors(&abs_path)?;
        if let Some(parent) = abs_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create scheduler state directory: {e}"),
                    true,
                )
            })?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let sched = Self {
            persist_path: Some(abs_path),
            max_infra_retries,
            global_worker_budget,
            inner: Mutex::new(SchedulerInner::default()),
        };
        let mut inner = sched.lock_inner()?;
        sched.with_file_lock(true, || sched.load_locked(&mut inner))?;
        drop(inner);
        Ok(sched)
    }

    /// Ensures the backing `scheduler.json` file exists on disk as a valid
    /// `schema_version: 2` snapshot without overwriting existing state.
    pub fn ensure_persisted(&self) -> Result<(), OathError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || match fs::symlink_metadata(path) {
            Ok(_) => self.load_locked(&mut inner),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.save_locked(&inner),
            Err(e) => Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat scheduler state: {e}"),
                true,
            )),
        })
    }

    /// Registers `(key, run_id, owner)` before execution begins.
    /// Returns `(registered_run_id, is_duplicate)`.
    pub fn plan(
        &self,
        key: GroupKey,
        run_id: &str,
        owner: &str,
    ) -> Result<(String, bool), OathError> {
        self.plan_with_owner_meta(key, run_id, owner, "", false)
    }

    /// Registers `(key, run_id, owner)` together with host/lock liveness metadata.
    pub fn plan_with_owner_meta(
        &self,
        key: GroupKey,
        run_id: &str,
        owner: &str,
        host_id: &str,
        has_owner_lock: bool,
    ) -> Result<(String, bool), OathError> {
        if key.project_id.is_empty() || key.effective_input_digest.is_empty() || run_id.is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "projectID, effectiveInputDigest, and runID are required",
                false,
            ));
        }

        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;

            if let Some(rec) = inner.groups.get(&key)
                && rec.frozen
            {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!("execution group is frozen due to {}", rec.freeze_reason),
                    false,
                ));
            }

            let pk = persist_key(&key.project_id, &key.effective_input_digest);
            if let Some(pf) = inner.persistent_failures.get(&pk) {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    format!(
                        "genuine domain failure persists for identical effective input digest (originating run {:?})",
                        pf.originating_run_id
                    ),
                    false,
                ));
            }
            if let Some(leg) = inner.unresolved_legacy_failures.get(&pk) {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    format!(
                        "legacy v1 domain failure persists for effective input digest (originating run {:?})",
                        leg.originating_run_id
                    ),
                    false,
                ));
            }
            if let Some(unres) = first_unresolved_legacy(&inner, &key.project_id) {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    format!(
                        "unresolved legacy v1 persistent failure (originating run {:?}) requires reconciliation before scheduling new runs",
                        unres.originating_run_id
                    ),
                    false,
                ));
            }

            if let Some(rec) = inner.groups.get(&key)
                && !rec.active_run_id.is_empty()
                && let Some(active) = find_attempt(rec, &rec.active_run_id)
            {
                match active.state {
                    AttemptState::Planned | AttemptState::Running | AttemptState::Succeeded => {
                        return Ok((rec.active_run_id.clone(), true));
                    }
                    AttemptState::DomainFailed => {
                        return Err(OathError::gate(
                            GateStatus::Failed,
                            REASON_REQUIRED_CASE_FAILED,
                            "genuine domain failure persists for execution group",
                            false,
                        ));
                    }
                    AttemptState::InfraFailed => {
                        return Err(OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_INFRA_FAULT,
                            "previous attempt failed due to infrastructure fault; use retry_infra_fault",
                            true,
                        ));
                    }
                    AttemptState::Inconclusive => {
                        return Err(OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_INCOMPLETE_EXECUTION,
                            "previous attempt ended inconclusive; automatic retry forbidden",
                            false,
                        ));
                    }
                    AttemptState::Superseded | AttemptState::FrozenConflict => {}
                }
            }

            let active_count = active_workers(&inner);
            if self.global_worker_budget > 0 && active_count >= self.global_worker_budget {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "global worker budget exhausted ({active_count}/{} active)",
                        self.global_worker_budget
                    ),
                    true,
                ));
            }

            let rec = inner
                .groups
                .entry(key.clone())
                .or_insert_with(|| GroupRecord {
                    key: key.clone(),
                    active_run_id: String::new(),
                    attempts: Vec::new(),
                    infra_retries_used: 0,
                    frozen: false,
                    freeze_reason: String::new(),
                    persistent_domain_fail: false,
                    authoritative_verdict: None,
                    authoritative_cases: BTreeMap::new(),
                    superseded_run_ids: BTreeSet::new(),
                });
            let attempt_number = rec.attempts.len() + 1;
            rec.attempts.push(ExecutionAttempt {
                run_id: run_id.to_string(),
                attempt_number,
                owner: owner.to_string(),
                host_id: host_id.to_string(),
                has_owner_lock,
                state: AttemptState::Planned,
                result: None,
                events: BTreeMap::new(),
                case_events: BTreeMap::new(),
                case_verdicts: BTreeMap::new(),
            });
            rec.active_run_id = run_id.to_string();
            inner.total_workers_used += 1;
            self.save_locked(&inner)?;
            Ok((run_id.to_string(), false))
        })
    }

    /// Records one terminal event for an active registered execution.
    /// Byte-identical redelivery is idempotent; conflicting reuse freezes the group.
    pub fn record_event(
        &self,
        key: &GroupKey,
        run_id: &str,
        event_id: &str,
        case_id: &str,
        status: CaseOutcomeStatus,
        raw_payload: &[u8],
    ) -> Result<bool, OathError> {
        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            let mut deferred_err = None;
            let mut is_dup = false;

            {
                let Some(rec) = inner.groups.get_mut(key) else {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        "execution group not registered",
                        false,
                    ));
                };
                if rec.frozen {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_AUTHORITATIVE_CONFLICT,
                        "execution group is frozen due to authoritative conflict",
                        false,
                    ));
                }
                if rec.superseded_run_ids.contains(run_id) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("superseded worker {run_id:?} has zero authority over successor"),
                        false,
                    ));
                }
                if run_id != rec.active_run_id {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!(
                            "unassigned worker {run_id:?} is not active run {:?}",
                            rec.active_run_id
                        ),
                        false,
                    ));
                }
                let Some(attempt) = find_attempt_mut(rec, run_id) else {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        "attempt not found",
                        false,
                    ));
                };
                if attempt.state.is_terminal() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!(
                            "cannot record event on sealed attempt {run_id:?} in terminal state {:?}",
                            attempt.state.as_str()
                        ),
                        false,
                    ));
                }
                if attempt.state == AttemptState::Planned {
                    attempt.state = AttemptState::Running;
                }

                let digest = hex::encode(Sha256::digest(raw_payload));
                let mut freeze_conflict = false;
                if let Some(prev_digest) = attempt.events.get(event_id) {
                    if *prev_digest == digest {
                        return Ok(false);
                    }
                    attempt.state = AttemptState::FrozenConflict;
                    freeze_conflict = true;
                    deferred_err = Some(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("conflicting payload reused eventID {event_id:?}"),
                        false,
                    ));
                } else if !case_id.is_empty() {
                    if let Some(prev_event_id) = attempt.case_events.get(case_id)
                        && prev_event_id != event_id
                    {
                        let prev = prev_event_id.clone();
                        attempt.events.insert(event_id.to_string(), digest);
                        attempt
                            .case_verdicts
                            .insert(case_id.to_string(), CaseOutcomeStatus::Duplicate);
                        is_dup = true;
                        deferred_err = Some(OathError::gate(
                            GateStatus::Failed,
                            REASON_DUPLICATE_TERMINAL_EVENT,
                            format!(
                                "distinct terminal events ({prev:?} vs {event_id:?}) for case {case_id:?}"
                            ),
                            false,
                        ));
                    } else {
                        attempt
                            .case_events
                            .insert(case_id.to_string(), event_id.to_string());
                        attempt.case_verdicts.insert(case_id.to_string(), status);
                        attempt.events.insert(event_id.to_string(), digest);
                    }
                } else {
                    attempt.events.insert(event_id.to_string(), digest);
                }
                if freeze_conflict {
                    rec.frozen = true;
                    rec.freeze_reason = REASON_AUTHORITATIVE_CONFLICT.to_string();
                }
            }

            self.save_locked(&inner)?;
            if let Some(err) = deferred_err {
                let _ = is_dup;
                return Err(err);
            }
            Ok(is_dup)
        })
    }

    /// Finalizes an active execution attempt.
    pub fn complete_attempt(
        &self,
        key: &GroupKey,
        run_id: &str,
        result: &RunResult,
    ) -> Result<(), OathError> {
        self.complete_attempt_with_failure_meta(key, run_id, result, None)
    }

    /// Finalizes an active execution attempt and attaches V2 persistent-failure metadata
    /// when `result.domain_verdict == DomainVerdict::Fail`.
    pub fn complete_attempt_with_failure_meta(
        &self,
        key: &GroupKey,
        run_id: &str,
        result: &RunResult,
        fail_meta: Option<&PersistentFailureRecord>,
    ) -> Result<(), OathError> {
        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            let mut deferred_err = None;
            let mut new_pf: Option<(String, PersistentFailureRecord)> = None;

            {
                let Some(rec) = inner.groups.get_mut(key) else {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        "execution group not registered",
                        false,
                    ));
                };
                if rec.superseded_run_ids.contains(run_id) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!(
                            "late superseded worker {run_id:?} cannot alter successor {:?}",
                            rec.active_run_id
                        ),
                        false,
                    ));
                }
                if run_id != rec.active_run_id {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!(
                            "run {run_id:?} is not the active run {:?}",
                            rec.active_run_id
                        ),
                        false,
                    ));
                }
                if rec.frozen {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_AUTHORITATIVE_CONFLICT,
                        "execution group is frozen",
                        false,
                    ));
                }
                let Some(attempt_idx) = rec.attempts.iter().position(|a| a.run_id == run_id) else {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        "attempt not found",
                        false,
                    ));
                };
                if rec.attempts[attempt_idx].state.is_terminal() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!(
                            "cannot complete sealed attempt {run_id:?} already in terminal state {:?}",
                            rec.attempts[attempt_idx].state.as_str()
                        ),
                        false,
                    ));
                }
                rec.attempts[attempt_idx].result = Some(result.clone());

                if matches!(
                    result.domain_verdict,
                    DomainVerdict::Pass | DomainVerdict::Fail
                ) {
                    let cases = extract_case_verdicts(&result.observed_cases);
                    match apply_authoritative_to_rec(rec, Some(attempt_idx), result.domain_verdict, &cases) {
                        Ok(Some(pf)) => new_pf = Some(pf),
                        Ok(None) => {}
                        Err(e) => deferred_err = Some(e),
                    }
                }

                if deferred_err.is_none() {
                    if result.domain_verdict == DomainVerdict::Fail {
                        rec.attempts[attempt_idx].state = AttemptState::DomainFailed;
                        rec.persistent_domain_fail = true;
                        let mut pf = PersistentFailureRecord {
                            project_id: key.project_id.clone(),
                            effective_input_digest: key.effective_input_digest.clone(),
                            originating_run_id: run_id.to_string(),
                            digest_version: 2,
                            profile: key.profile.clone(),
                            purpose: key.purpose.clone(),
                            ..Default::default()
                        };
                        if let Some(m) = fail_meta {
                            pf.tree_content_digest = m.tree_content_digest.clone();
                            pf.originating_commit = m.originating_commit.clone();
                            pf.policy_digest = m.policy_digest.clone();
                            pf.spec_identity = m.spec_identity.clone();
                            pf.platform = m.platform.clone();
                            if !m.profile.is_empty() {
                                pf.profile = m.profile.clone();
                            }
                            if !m.purpose.is_empty() {
                                pf.purpose = m.purpose.clone();
                            }
                            pf.verifier_id = m.verifier_id.clone();
                        }
                        new_pf = Some((
                            persist_key(&key.project_id, &key.effective_input_digest),
                            pf,
                        ));
                    } else if result.timed_out {
                        rec.attempts[attempt_idx].state = AttemptState::Inconclusive;
                    } else if result.infra_fault
                        && result.domain_verdict != DomainVerdict::Pass
                        && result.domain_verdict != DomainVerdict::Fail
                    {
                        rec.attempts[attempt_idx].state = AttemptState::InfraFailed;
                    } else if result.domain_verdict == DomainVerdict::Pass
                        && result.execution_error.is_explicit_null()
                        && !result.stream_truncated
                        && !result.infra_fault
                    {
                        rec.attempts[attempt_idx].state = AttemptState::Succeeded;
                    } else {
                        rec.attempts[attempt_idx].state = AttemptState::Inconclusive;
                    }
                }
            }

            if let Some((pk, pf)) = new_pf {
                inner.persistent_failures.insert(pk, pf);
            }
            self.save_locked(&inner)?;
            if let Some(err) = deferred_err {
                return Err(err);
            }
            Ok(())
        })
    }

    /// Records an authoritative verdict for `key` and checks for contradictions in either
    /// arrival order. Unassigned/rogue or superseded `run_id`s are rejected without freezing.
    pub fn record_authoritative_outcome(
        &self,
        key: GroupKey,
        run_id: &str,
        verdict: DomainVerdict,
        cases: &BTreeMap<String, CaseOutcomeStatus>,
    ) -> Result<(), OathError> {
        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            if !inner.groups.contains_key(&key) {
                if run_id.is_empty() {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        "runID is required",
                        false,
                    ));
                }
                inner.groups.insert(
                    key.clone(),
                    GroupRecord {
                        key: key.clone(),
                        active_run_id: run_id.to_string(),
                        attempts: Vec::new(),
                        infra_retries_used: 0,
                        frozen: false,
                        freeze_reason: String::new(),
                        persistent_domain_fail: false,
                        authoritative_verdict: None,
                        authoritative_cases: BTreeMap::new(),
                        superseded_run_ids: BTreeSet::new(),
                    },
                );
            }

            let mut deferred_err = None;
            let mut new_pf = None;
            {
                let rec = inner.groups.get_mut(&key).expect("inserted above");
                if rec.superseded_run_ids.contains(run_id) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("superseded worker {run_id:?} has zero authority"),
                        false,
                    ));
                }
                if run_id != rec.active_run_id {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!(
                            "unassigned worker {run_id:?} is not active run {:?}",
                            rec.active_run_id
                        ),
                        false,
                    ));
                }
                let attempt_idx = rec.attempts.iter().position(|a| a.run_id == run_id);
                match apply_authoritative_to_rec(rec, attempt_idx, verdict, cases) {
                    Ok(pf) => new_pf = pf,
                    Err(e) => deferred_err = Some(e),
                }
            }
            if let Some((pk, pf)) = new_pf {
                inner.persistent_failures.entry(pk).or_insert(pf);
            }
            self.save_locked(&inner)?;
            if let Some(err) = deferred_err {
                return Err(err);
            }
            Ok(())
        })
    }

    /// Transitions an active non-terminal attempt whose owner has been definitively proven
    /// stopped (`confirmed_stopped == true`) to `AttemptState::InfraFailed`.
    pub fn reconcile_confirmed_dead_owner(
        &self,
        key: &GroupKey,
        dead_run_id: &str,
        confirmed_stopped: bool,
        reason: &str,
    ) -> Result<bool, OathError> {
        if !confirmed_stopped {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "refusing dead-owner reconciliation without confirmed execution-stop evidence",
                false,
            ));
        }
        if dead_run_id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "deadRunID is required for reconciliation",
                false,
            ));
        }

        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            let reconciled = {
                let Some(rec) = inner.groups.get_mut(key) else {
                    return Ok(false);
                };
                if rec.frozen || rec.persistent_domain_fail || rec.active_run_id != dead_run_id {
                    return Ok(false);
                }
                let Some(attempt) = find_attempt_mut(rec, dead_run_id) else {
                    return Ok(false);
                };
                if attempt.state.is_terminal() {
                    return Ok(false);
                }
                let safe_reason = safe_optional_reason(reason);
                let final_reason = if safe_reason.is_empty() {
                    REASON_INFRA_FAULT.to_string()
                } else {
                    safe_reason
                };
                attempt.state = AttemptState::InfraFailed;
                attempt.result = Some(RunResult {
                    run_id: dead_run_id.to_string(),
                    exit_code: -1,
                    timed_out: false,
                    stream_truncated: false,
                    stream_closed_cleanly: false,
                    infra_fault: true,
                    infra_fault_reason: final_reason,
                    environment_digest: String::new(),
                    invocation_digest: String::new(),
                    command_digest: String::new(),
                    raw_stdout: Vec::new(),
                    raw_stderr: Vec::new(),
                    observed_cases: Vec::new(),
                    case_claim_links: Vec::new(),
                    unmapped_claims: Vec::new(),
                    execution_error: NullableError::some(REASON_INFRA_FAULT),
                    domain_verdict: DomainVerdict::Unknown,
                });
                true
            };
            if reconciled {
                self.save_locked(&inner)?;
            }
            Ok(reconciled)
        })
    }

    /// Supersedes a proven transient infrastructure failure and schedules a fresh whole-group
    /// attempt under the shared retry and worker budgets.
    pub fn retry_infra_fault(
        &self,
        key: &GroupKey,
        failed_run_id: &str,
        new_run_id: &str,
        owner: &str,
    ) -> Result<(), OathError> {
        self.retry_infra_fault_with_owner_meta(key, failed_run_id, new_run_id, owner, "", false)
    }

    /// Supersedes `failed_run_id` and registers a fresh whole-group attempt with owner metadata.
    pub fn retry_infra_fault_with_owner_meta(
        &self,
        key: &GroupKey,
        failed_run_id: &str,
        new_run_id: &str,
        owner: &str,
        host_id: &str,
        has_owner_lock: bool,
    ) -> Result<(), OathError> {
        if new_run_id.is_empty() || new_run_id == failed_run_id {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "new unique runID is required for retry",
                false,
            ));
        }

        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            let pk = persist_key(&key.project_id, &key.effective_input_digest);
            let has_pf = inner.persistent_failures.contains_key(&pk);
            let has_leg = inner.unresolved_legacy_failures.contains_key(&pk);
            let active_count = active_workers(&inner);

            let Some(rec) = inner.groups.get_mut(key) else {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    "execution group not registered",
                    false,
                ));
            };
            if rec.frozen {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_AUTHORITATIVE_CONFLICT,
                    "cannot retry frozen execution group",
                    false,
                ));
            }
            if rec.persistent_domain_fail {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    "cannot retry genuine domain failure as infrastructure fault",
                    false,
                ));
            }
            if has_pf {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    "cannot retry persistent domain failure",
                    false,
                ));
            }
            if has_leg {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    "cannot retry legacy persistent domain failure",
                    false,
                ));
            }
            if rec.active_run_id != failed_run_id {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!(
                        "run {failed_run_id:?} is not active run {:?}",
                        rec.active_run_id
                    ),
                    false,
                ));
            }
            let Some(failed_idx) = rec.attempts.iter().position(|a| a.run_id == failed_run_id)
            else {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    "only proven transient infrastructure faults may be retried",
                    false,
                ));
            };
            if rec.attempts[failed_idx].state != AttemptState::InfraFailed {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    "only proven transient infrastructure faults may be retried",
                    false,
                ));
            }
            if rec.infra_retries_used >= self.max_infra_retries {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "infra retry budget exhausted ({}/{})",
                        rec.infra_retries_used, self.max_infra_retries
                    ),
                    false,
                ));
            }
            if self.global_worker_budget > 0 && active_count >= self.global_worker_budget {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "global worker budget exhausted ({active_count}/{} active)",
                        self.global_worker_budget
                    ),
                    true,
                ));
            }

            rec.attempts[failed_idx].state = AttemptState::Superseded;
            rec.superseded_run_ids.insert(failed_run_id.to_string());
            let attempt_number = rec.attempts.len() + 1;
            rec.attempts.push(ExecutionAttempt {
                run_id: new_run_id.to_string(),
                attempt_number,
                owner: owner.to_string(),
                host_id: host_id.to_string(),
                has_owner_lock,
                state: AttemptState::Planned,
                result: None,
                events: BTreeMap::new(),
                case_events: BTreeMap::new(),
                case_verdicts: BTreeMap::new(),
            });
            rec.active_run_id = new_run_id.to_string();
            rec.infra_retries_used += 1;
            inner.total_workers_used += 1;
            self.save_locked(&inner)
        })
    }

    /// Atomically claims one budgeted owner slot for fresh verification after a prior
    /// `AttemptState::Succeeded` on `key`.
    pub fn plan_reverify_after_sealed_pass(
        &self,
        key: GroupKey,
        expected_prev_run_id: &str,
        run_id: &str,
        owner: &str,
        host_id: &str,
        has_owner_lock: bool,
    ) -> Result<(String, bool), OathError> {
        if key.project_id.is_empty() || key.effective_input_digest.is_empty() || run_id.is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "projectID, effectiveInputDigest, and runID are required",
                false,
            ));
        }
        if !expected_prev_run_id.is_empty() && run_id == expected_prev_run_id {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "re-verification requires a distinct runID",
                false,
            ));
        }

        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            if let Some(rec) = inner.groups.get(&key)
                && rec.frozen
            {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!("execution group is frozen due to {}", rec.freeze_reason),
                    false,
                ));
            }
            let pk = persist_key(&key.project_id, &key.effective_input_digest);
            if let Some(pf) = inner.persistent_failures.get(&pk) {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    format!(
                        "genuine domain failure persists for identical effective input digest (originating run {:?})",
                        pf.originating_run_id
                    ),
                    false,
                ));
            }
            if let Some(leg) = inner.unresolved_legacy_failures.get(&pk) {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    format!(
                        "legacy v1 domain failure persists for effective input digest (originating run {:?})",
                        leg.originating_run_id
                    ),
                    false,
                ));
            }
            if let Some(unres) = first_unresolved_legacy(&inner, &key.project_id) {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    format!(
                        "unresolved legacy v1 persistent failure (originating run {:?}) requires reconciliation before scheduling new runs",
                        unres.originating_run_id
                    ),
                    false,
                ));
            }

            if let Some(rec) = inner.groups.get(&key)
                && !rec.active_run_id.is_empty()
                && let Some(active) = find_attempt(rec, &rec.active_run_id)
            {
                match active.state {
                    AttemptState::Planned | AttemptState::Running => {
                        return Ok((rec.active_run_id.clone(), true));
                    }
                    AttemptState::Succeeded => {
                        if !expected_prev_run_id.is_empty()
                            && rec.active_run_id != expected_prev_run_id
                        {
                            return Ok((rec.active_run_id.clone(), true));
                        }
                    }
                    AttemptState::DomainFailed => {
                        return Err(OathError::gate(
                            GateStatus::Failed,
                            REASON_REQUIRED_CASE_FAILED,
                            "genuine domain failure persists for execution group",
                            false,
                        ));
                    }
                    AttemptState::InfraFailed => {
                        return Err(OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_INFRA_FAULT,
                            "previous attempt failed due to infrastructure fault; use retry_infra_fault",
                            true,
                        ));
                    }
                    AttemptState::Inconclusive => {
                        return Err(OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_INCOMPLETE_EXECUTION,
                            "previous attempt ended inconclusive; automatic retry forbidden",
                            false,
                        ));
                    }
                    AttemptState::FrozenConflict => {
                        return Err(OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_AUTHORITATIVE_CONFLICT,
                            "execution group is frozen due to authoritative conflict",
                            false,
                        ));
                    }
                    AttemptState::Superseded => {}
                }
            }

            let active_count = active_workers(&inner);
            if self.global_worker_budget > 0 && active_count >= self.global_worker_budget {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "global worker budget exhausted ({active_count}/{} active)",
                        self.global_worker_budget
                    ),
                    true,
                ));
            }

            let rec = inner
                .groups
                .entry(key.clone())
                .or_insert_with(|| GroupRecord {
                    key: key.clone(),
                    active_run_id: String::new(),
                    attempts: Vec::new(),
                    infra_retries_used: 0,
                    frozen: false,
                    freeze_reason: String::new(),
                    persistent_domain_fail: false,
                    authoritative_verdict: None,
                    authoritative_cases: BTreeMap::new(),
                    superseded_run_ids: BTreeSet::new(),
                });
            let attempt_number = rec.attempts.len() + 1;
            rec.attempts.push(ExecutionAttempt {
                run_id: run_id.to_string(),
                attempt_number,
                owner: owner.to_string(),
                host_id: host_id.to_string(),
                has_owner_lock,
                state: AttemptState::Planned,
                result: None,
                events: BTreeMap::new(),
                case_events: BTreeMap::new(),
                case_verdicts: BTreeMap::new(),
            });
            rec.active_run_id = run_id.to_string();
            inner.total_workers_used += 1;
            self.save_locked(&inner)?;
            Ok((run_id.to_string(), false))
        })
    }

    /// Checks V2 persistent failures for `(project_id, v2_digest)`, atomically migrates
    /// matching legacy V1 entries, and reports any remaining unresolved legacy V1 failure.
    pub fn check_or_migrate_persistent_failure(
        &self,
        project_id: &str,
        v2_digest: &str,
        legacy_v1_digest: &str,
        meta: &PersistentFailureRecord,
    ) -> Result<FailureMigrationCheck, OathError> {
        if project_id.trim().is_empty() || v2_digest.trim().is_empty() {
            return Ok(FailureMigrationCheck::default());
        }
        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            let v2_pk = persist_key(project_id, v2_digest);
            let existing_v2 = inner.persistent_failures.get(&v2_pk).cloned();
            let leg_v2 = inner.unresolved_legacy_failures.get(&v2_pk).cloned();
            let v1_pk = if legacy_v1_digest.trim().is_empty() {
                String::new()
            } else {
                persist_key(project_id, legacy_v1_digest)
            };
            let leg_v1 = if !v1_pk.is_empty() && v1_pk != v2_pk {
                inner.unresolved_legacy_failures.get(&v1_pk).cloned()
            } else {
                None
            };

            if existing_v2.is_some() || leg_v2.is_some() || leg_v1.is_some() {
                let mut primary = String::new();
                let mut extras = Vec::new();
                if let Some(ref e) = existing_v2 {
                    primary = e.originating_run_id.clone();
                    extras.extend(e.related_run_ids.clone());
                }
                if let Some(ref l2) = leg_v2 {
                    if primary.is_empty() {
                        primary = l2.originating_run_id.clone();
                    } else {
                        extras.push(l2.originating_run_id.clone());
                    }
                    extras.extend(l2.related_run_ids.clone());
                }
                if let Some(ref l1) = leg_v1 {
                    if primary.is_empty() {
                        primary = l1.originating_run_id.clone();
                    } else {
                        extras.push(l1.originating_run_id.clone());
                    }
                    extras.extend(l1.related_run_ids.clone());
                }
                let (primary_run, related_runs) = merge_run_ids(&primary, &extras);
                let mut all_runs = Vec::with_capacity(1 + related_runs.len());
                all_runs.push(primary_run.clone());
                all_runs.extend(related_runs.clone());

                let mut merged = existing_v2.unwrap_or_default();
                merged.project_id = project_id.to_string();
                merged.effective_input_digest = v2_digest.to_string();
                merged.originating_run_id = primary_run;
                merged.related_run_ids = related_runs;
                merged.digest_version = 2;

                if leg_v1.is_some() {
                    merged.migrated_from_digest = legacy_v1_digest.to_string();
                } else if merged.migrated_from_digest.is_empty()
                    && let Some(ref l2) = leg_v2
                {
                    merged.migrated_from_digest = l2.effective_input_digest.clone();
                }
                fill_missing_meta(
                    &mut merged,
                    meta,
                    &inner,
                    project_id,
                    &all_runs,
                    leg_v1.is_some(),
                );

                let matched_run_id = merged.originating_run_id.clone();
                inner.persistent_failures.insert(v2_pk.clone(), merged);
                let mut dirty = false;
                if leg_v2.is_some() {
                    inner.unresolved_legacy_failures.remove(&v2_pk);
                    dirty = true;
                }
                if leg_v1.is_some() {
                    inner.unresolved_legacy_failures.remove(&v1_pk);
                    dirty = true;
                }
                if dirty {
                    self.save_locked(&inner)?;
                }
                return Ok(FailureMigrationCheck {
                    matched_run_id,
                    unresolved_legacy: false,
                    unresolved_run_id: String::new(),
                });
            }

            if let Some(unres) = first_unresolved_legacy(&inner, project_id) {
                return Ok(FailureMigrationCheck {
                    matched_run_id: String::new(),
                    unresolved_legacy: true,
                    unresolved_run_id: unres.originating_run_id.clone(),
                });
            }
            Ok(FailureMigrationCheck::default())
        })
    }

    /// Explicitly migrates an unresolved legacy V1 failure record to a V2 record.
    pub fn reconcile_legacy_failure(
        &self,
        project_id: &str,
        legacy_v1_digest: &str,
        v2_digest: &str,
        meta: &PersistentFailureRecord,
    ) -> Result<(), OathError> {
        if project_id.trim().is_empty()
            || legacy_v1_digest.trim().is_empty()
            || v2_digest.trim().is_empty()
        {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "projectID, legacyV1Digest, and v2Digest are required",
                false,
            ));
        }
        let mut inner = self.lock_inner()?;
        self.with_file_lock(true, || {
            self.load_locked(&mut inner)?;
            let v1_pk = persist_key(project_id, legacy_v1_digest);
            let Some(leg_rec) = inner.unresolved_legacy_failures.get(&v1_pk).cloned() else {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    format!(
                        "unresolved legacy failure {legacy_v1_digest:?} not found for project {project_id:?}"
                    ),
                    false,
                ));
            };
            let v2_pk = persist_key(project_id, v2_digest);
            let existing_v2 = inner.persistent_failures.get(&v2_pk).cloned();
            let (primary, extras) = if let Some(ref e) = existing_v2 {
                let mut ex = e.related_run_ids.clone();
                ex.push(leg_rec.originating_run_id.clone());
                ex.extend(leg_rec.related_run_ids.clone());
                (e.originating_run_id.clone(), ex)
            } else {
                (
                    leg_rec.originating_run_id.clone(),
                    leg_rec.related_run_ids.clone(),
                )
            };
            let (primary_run, related_runs) = merge_run_ids(&primary, &extras);
            let mut all_runs = Vec::with_capacity(1 + related_runs.len());
            all_runs.push(primary_run.clone());
            all_runs.extend(related_runs.clone());

            let mut merged = existing_v2.unwrap_or_default();
            merged.project_id = project_id.to_string();
            merged.effective_input_digest = v2_digest.to_string();
            merged.originating_run_id = primary_run;
            merged.related_run_ids = related_runs;
            merged.digest_version = 2;
            merged.migrated_from_digest = legacy_v1_digest.to_string();
            fill_missing_meta(&mut merged, meta, &inner, project_id, &all_runs, true);

            inner.persistent_failures.insert(v2_pk, merged);
            inner.unresolved_legacy_failures.remove(&v1_pk);
            self.save_locked(&inner)
        })
    }

    pub fn is_frozen(&self, key: &GroupKey) -> (bool, String) {
        let Ok(mut inner) = self.lock_inner() else {
            return (false, String::new());
        };
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        match inner.groups.get(key) {
            Some(rec) => (rec.frozen, rec.freeze_reason.clone()),
            None => (false, String::new()),
        }
    }

    pub fn is_frozen_for_input(
        &self,
        project_id: &str,
        eff_digest: &str,
        legacy_v1_digest: &str,
    ) -> (bool, String) {
        let Ok(mut inner) = self.lock_inner() else {
            return (false, String::new());
        };
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        for rec in inner.groups.values() {
            if !rec.frozen || rec.key.project_id != project_id {
                continue;
            }
            if !eff_digest.is_empty() && rec.key.effective_input_digest == eff_digest {
                return (true, rec.freeze_reason.clone());
            }
            if !legacy_v1_digest.is_empty()
                && rec.key.effective_input_digest == legacy_v1_digest
            {
                return (true, rec.freeze_reason.clone());
            }
        }
        (false, String::new())
    }

    pub fn has_persistent_failure(
        &self,
        project_id: &str,
        effective_input_digest: &str,
    ) -> (bool, String) {
        let Ok(mut inner) = self.lock_inner() else {
            return (false, String::new());
        };
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        let pk = persist_key(project_id, effective_input_digest);
        if let Some(rec) = inner.persistent_failures.get(&pk) {
            return (true, rec.originating_run_id.clone());
        }
        if let Some(rec) = inner.unresolved_legacy_failures.get(&pk) {
            return (true, rec.originating_run_id.clone());
        }
        (false, String::new())
    }

    pub fn persistent_failures(&self) -> BTreeMap<String, String> {
        let Ok(mut inner) = self.lock_inner() else {
            return BTreeMap::new();
        };
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        let mut out = BTreeMap::new();
        for rec in inner
            .persistent_failures
            .values()
            .chain(inner.unresolved_legacy_failures.values())
        {
            out.insert(
                format!("{}:{}", rec.project_id, rec.effective_input_digest),
                rec.originating_run_id.clone(),
            );
        }
        out
    }

    pub fn all_records(&self) -> Vec<GroupRecord> {
        let Ok(mut inner) = self.lock_inner() else {
            return Vec::new();
        };
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        let mut out: Vec<GroupRecord> = inner.groups.values().cloned().collect();
        sort_group_records(&mut out);
        out
    }

    pub fn active_workers(&self) -> usize {
        let Ok(mut inner) = self.lock_inner() else {
            return 0;
        };
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        active_workers(&inner)
    }

    pub fn workers_used(&self) -> usize {
        let Ok(mut inner) = self.lock_inner() else {
            return 0;
        };
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        inner.total_workers_used
    }

    pub fn snapshot(&self, key: &GroupKey) -> Option<GroupRecord> {
        let mut inner = self.lock_inner().ok()?;
        let _ = self.with_file_lock(false, || self.load_locked(&mut inner));
        inner.groups.get(key).cloned()
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, SchedulerInner>, OathError> {
        self.inner.lock().map_err(|_| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "scheduler mutex poisoned",
                true,
            )
        })
    }

    fn with_file_lock<T, F: FnOnce() -> Result<T, OathError>>(
        &self,
        exclusive: bool,
        f: F,
    ) -> Result<T, OathError> {
        let Some(ref path) = self.persist_path else {
            return f();
        };
        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        check_no_symlink_ancestors(&lock_path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("ensure scheduler directory: {e}"),
                    true,
                )
            })?;
        }
        if let Ok(meta) = fs::symlink_metadata(&lock_path)
            && meta.file_type().is_symlink()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!(
                    "refusing symlink scheduler lock path {}",
                    lock_path.display()
                ),
                false,
            ));
        }
        let lf = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ESCAPING_SYMLINK_OR_COLLISION,
                        format!(
                            "refusing symlink scheduler lock path {}",
                            lock_path.display()
                        ),
                        false,
                    )
                } else {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("open scheduler lock file: {e}"),
                        true,
                    )
                }
            })?;
        let mode = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        let rc = unsafe { libc::flock(lf.as_raw_fd(), mode) };
        if rc != 0 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "acquire scheduler flock: {}",
                    std::io::Error::last_os_error()
                ),
                true,
            ));
        }
        let res = f();
        unsafe {
            let _ = libc::flock(lf.as_raw_fd(), libc::LOCK_UN);
        }
        res
    }

    fn load_locked(&self, inner: &mut SchedulerInner) -> Result<(), OathError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let Some(raw) = read_scheduler_file_nofollow(path)? else {
            return Ok(());
        };
        if raw.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }
        validate_strict_json_no_case_collisions(&raw).map_err(|_| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "corrupt or invalid persisted scheduler state",
                false,
            )
        })?;
        let st: PersistedSchedulerState = serde_json::from_slice(&raw).map_err(|_| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "corrupt or invalid persisted scheduler state",
                false,
            )
        })?;
        let (groups, pfs, legacy_pfs) = decode_persisted_state(st.clone())?;
        inner.total_workers_used = st.total_workers_used;
        inner.groups = groups;
        inner.persistent_failures = pfs;
        inner.unresolved_legacy_failures = legacy_pfs;
        Ok(())
    }

    fn save_locked(&self, inner: &SchedulerInner) -> Result<(), OathError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let groups: Vec<PersistedGroupRecord> = inner
            .groups
            .values()
            .map(|rec| PersistedGroupRecord {
                key: rec.key.clone(),
                active_run_id: rec.active_run_id.clone(),
                attempts: rec
                    .attempts
                    .iter()
                    .map(|a| PersistedExecutionAttempt {
                        run_id: a.run_id.clone(),
                        attempt_number: a.attempt_number,
                        owner: a.owner.clone(),
                        host_id: a.host_id.clone(),
                        has_owner_lock: a.has_owner_lock,
                        state: a.state,
                        result: a.result.as_ref().map(to_persisted_result),
                        events: a.events.clone(),
                        case_events: a.case_events.clone(),
                        case_verdicts: a.case_verdicts.clone(),
                    })
                    .collect(),
                infra_retries_used: rec.infra_retries_used,
                frozen: rec.frozen,
                freeze_reason: rec.freeze_reason.clone(),
                persistent_domain_fail: rec.persistent_domain_fail,
                authoritative_verdict: rec.authoritative_verdict,
                authoritative_cases: rec.authoritative_cases.clone(),
                superseded_run_ids: rec
                    .superseded_run_ids
                    .iter()
                    .map(|s| (s.clone(), true))
                    .collect(),
            })
            .collect();

        let mut pfs: Vec<PersistedDomainFailureRec> = Vec::with_capacity(
            inner.persistent_failures.len() + inner.unresolved_legacy_failures.len(),
        );
        for rec in inner.persistent_failures.values() {
            pfs.push(to_persisted_pf(rec, rec.digest_version.max(2)));
        }
        for rec in inner.unresolved_legacy_failures.values() {
            pfs.push(to_persisted_pf(rec, 1));
        }
        pfs.sort_by(|a, b| {
            a.project_id
                .cmp(&b.project_id)
                .then_with(|| a.effective_input_digest.cmp(&b.effective_input_digest))
                .then_with(|| a.digest_version.cmp(&b.digest_version))
                .then_with(|| a.run_id.cmp(&b.run_id))
        });

        let st = PersistedSchedulerState {
            schema_version: SCHEDULER_SCHEMA_VERSION_V2,
            total_workers_used: inner.total_workers_used,
            groups,
            persistent_failures: pfs,
        };
        let raw = serde_json::to_vec(&st).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("marshal scheduler state: {e}"),
                true,
            )
        })?;

        check_no_symlink_ancestors(path)?;
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlink scheduler state path {}", path.display()),
                false,
            ));
        }
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut tmp = tempfile::Builder::new()
            .prefix(".oath-sched-")
            .suffix(".tmp")
            .tempfile_in(dir)
            .map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create temp scheduler file: {e}"),
                    true,
                )
            })?;
        tmp.write_all(&raw).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("write temp scheduler file: {e}"),
                true,
            )
        })?;
        tmp.as_file().sync_all().map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("fsync temp scheduler file: {e}"),
                true,
            )
        })?;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
        tmp.persist(path).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("atomic rename scheduler file: {}", e.error),
                true,
            )
        })?;
        Ok(())
    }
}

/// Stable, non-secret host+boot identifier for the local kernel instance.
pub fn local_host_id() -> String {
    let host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let mut h = Sha256::new();
    h.update(b"oath.host.v1\0");
    h.update(host.as_bytes());
    h.update([0u8]);
    h.update(boot_id.as_bytes());
    format!("host-{}", &hex::encode(h.finalize())[..32])
}

/// Guard holding a per-run exclusive kernel `flock`.
pub struct RunExecutionLockGuard {
    file: Option<File>,
    path: PathBuf,
}

impl RunExecutionLockGuard {
    pub fn release(mut self) {
        self.unlock(true);
    }

    fn unlock(&mut self, remove: bool) {
        if let Some(f) = self.file.take() {
            if remove {
                let _ = fs::remove_file(&self.path);
            }
            unsafe {
                let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
            }
            drop(f);
        }
    }
}

impl Drop for RunExecutionLockGuard {
    fn drop(&mut self) {
        self.unlock(true);
    }
}

/// Guard returned by `try_probe_run_execution_stopped` when the owner is confirmed dead.
pub struct ProbeLockGuard {
    file: Option<File>,
    path: PathBuf,
}

impl ProbeLockGuard {
    pub fn release(mut self, remove_dead_lock_file: bool) {
        if let Some(f) = self.file.take() {
            if remove_dead_lock_file {
                let _ = fs::remove_file(&self.path);
            }
            unsafe {
                let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
            }
            drop(f);
        }
    }
}

impl Drop for ProbeLockGuard {
    fn drop(&mut self) {
        if let Some(f) = self.file.take() {
            unsafe {
                let _ = libc::flock(f.as_raw_fd(), libc::LOCK_UN);
            }
            drop(f);
        }
    }
}

fn run_execution_lock_path(persist_path: &Path, run_id: &str) -> Result<PathBuf, OathError> {
    if persist_path.as_os_str().is_empty() || run_id.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            "persistPath and runID are required for execution lock",
            false,
        ));
    }
    let abs = absolute_clean_path(persist_path)?;
    let sum = hex::encode(Sha256::digest(run_id.as_bytes()));
    let mut os = abs.into_os_string();
    os.push(format!(".run.{}.lock", &sum[..32]));
    Ok(PathBuf::from(os))
}

/// Acquires an exclusive kernel `flock` on a per-run lock file adjacent to `persist_path`.
pub fn acquire_run_execution_lock(
    persist_path: &Path,
    run_id: &str,
) -> Result<RunExecutionLockGuard, OathError> {
    let lock_path = run_execution_lock_path(persist_path, run_id)?;
    check_no_symlink_ancestors(&lock_path)?;
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("ensure scheduler lock directory: {e}"),
                true,
            )
        })?;
    }
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlink run lock path {}", lock_path.display()),
                false,
            ));
        }
        if !meta.file_type().is_file() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("run lock path {} must be a regular file", lock_path.display()),
                false,
            ));
        }
    }
    let lf = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("refusing symlink run lock path {}", lock_path.display()),
                    false,
                )
            } else {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("open run lock file: {e}"),
                    true,
                )
            }
        })?;
    let rc = unsafe { libc::flock(lf.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!(
                "acquire run execution flock for {run_id:?}: {}",
                std::io::Error::last_os_error()
            ),
            true,
        ));
    }
    Ok(RunExecutionLockGuard {
        file: Some(lf),
        path: lock_path,
    })
}

/// Checks kernel-backed `flock` evidence on the SAME host to determine whether `run_id`'s
/// execution has definitively stopped.
pub fn try_probe_run_execution_stopped(
    persist_path: &Path,
    run_id: &str,
) -> Result<Option<ProbeLockGuard>, OathError> {
    let lock_path = run_execution_lock_path(persist_path, run_id)?;
    check_no_symlink_ancestors(&lock_path)?;
    let meta = match fs::symlink_metadata(&lock_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                e.to_string(),
                true,
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink run lock path {}", lock_path.display()),
            false,
        ));
    }
    if !meta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("run lock path {} must be a regular file", lock_path.display()),
            false,
        ));
    }
    // Open WITHOUT O_CREATE so a missing/deleted lock file is never mistaken for a dead owner.
    let lf = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlink run lock path {}", lock_path.display()),
                false,
            ));
        }
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                e.to_string(),
                true,
            ));
        }
    };
    let rc = unsafe { libc::flock(lf.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        if errno == Some(libc::EWOULDBLOCK) || errno == Some(libc::EAGAIN) {
            return Ok(None);
        }
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("probe flock failed: {}", std::io::Error::last_os_error()),
            true,
        ));
    }
    // Confirm our locked fd still refers to the live inode at lock_path.
    use std::os::unix::fs::MetadataExt;
    let same = match (lf.metadata(), fs::symlink_metadata(&lock_path)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    };
    if !same {
        unsafe {
            let _ = libc::flock(lf.as_raw_fd(), libc::LOCK_UN);
        }
        return Ok(None);
    }
    Ok(Some(ProbeLockGuard {
        file: Some(lf),
        path: lock_path,
    }))
}

/// Reads persisted `GroupRecord`s and R44 persistent domain failures from `path` strictly
/// read-only (zero writes, zero lock-file creation, `O_NOFOLLOW` symlink rejection).
pub fn load_scheduler_snapshot(
    path: impl AsRef<Path>,
) -> Result<(Vec<GroupRecord>, Vec<PersistentFailureRecord>), OathError> {
    let p = path.as_ref();
    if p.as_os_str().is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "scheduler state path must be non-empty",
            false,
        ));
    }
    let Some(raw) = read_scheduler_file_nofollow(p)? else {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("scheduler state {} not found", p.display()),
            false,
        ));
    };
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok((Vec::new(), Vec::new()));
    }
    validate_strict_json_no_case_collisions(&raw).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "corrupt or invalid persisted scheduler state",
            false,
        )
    })?;
    let st: PersistedSchedulerState = serde_json::from_slice(&raw).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "corrupt or invalid persisted scheduler state",
            false,
        )
    })?;
    let (groups, pfs, legacy_pfs) = decode_persisted_state(st)?;
    let mut records: Vec<GroupRecord> = groups.into_values().collect();
    sort_group_records(&mut records);
    let mut pf_out: Vec<PersistentFailureRecord> = pfs
        .into_values()
        .chain(legacy_pfs.into_values())
        .collect();
    pf_out.sort_by(|a, b| {
        a.project_id
            .cmp(&b.project_id)
            .then_with(|| a.effective_input_digest.cmp(&b.effective_input_digest))
            .then_with(|| a.digest_version.cmp(&b.digest_version))
            .then_with(|| a.originating_run_id.cmp(&b.originating_run_id))
    });
    Ok((records, pf_out))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSchedulerState {
    schema_version: i32,
    total_workers_used: usize,
    #[serde(default)]
    groups: Vec<PersistedGroupRecord>,
    #[serde(default)]
    persistent_failures: Vec<PersistedDomainFailureRec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedDomainFailureRec {
    project_id: String,
    effective_input_digest: String,
    run_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    related_run_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    digest_version: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    migrated_from_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tree_content_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    originating_commit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    policy_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    spec_identity: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    profile: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    purpose: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    verifier_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedGroupRecord {
    key: GroupKey,
    #[serde(default)]
    active_run_id: String,
    #[serde(default)]
    attempts: Vec<PersistedExecutionAttempt>,
    #[serde(default)]
    infra_retries_used: usize,
    #[serde(default)]
    frozen: bool,
    #[serde(default)]
    freeze_reason: String,
    #[serde(default)]
    persistent_domain_fail: bool,
    #[serde(default)]
    authoritative_verdict: Option<DomainVerdict>,
    #[serde(default)]
    authoritative_cases: BTreeMap<String, CaseOutcomeStatus>,
    #[serde(default)]
    superseded_run_ids: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedExecutionAttempt {
    run_id: String,
    attempt_number: usize,
    #[serde(default)]
    owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    host_id: String,
    #[serde(default)]
    has_owner_lock: bool,
    state: AttemptState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<PersistedRunResult>,
    #[serde(default)]
    events: BTreeMap<String, String>,
    #[serde(default)]
    case_events: BTreeMap<String, String>,
    #[serde(default)]
    case_verdicts: BTreeMap<String, CaseOutcomeStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRunResult {
    #[serde(default)]
    run_id: String,
    #[serde(default)]
    exit_code: i32,
    #[serde(default)]
    timed_out: bool,
    #[serde(default)]
    stream_truncated: bool,
    #[serde(default)]
    stream_closed_cleanly: bool,
    #[serde(default)]
    infra_fault: bool,
    #[serde(default)]
    infra_fault_reason: String,
    #[serde(default)]
    environment_digest: String,
    #[serde(default)]
    invocation_digest: String,
    #[serde(default)]
    command_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_stdout: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_stderr: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observed_cases: Vec<ObservedCase>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    case_claim_links: Vec<CaseClaimLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unmapped_claims: Vec<String>,
    #[serde(default)]
    execution_error_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    execution_error_value: Option<String>,
    domain_verdict: DomainVerdict,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn persist_key(project_id: &str, effective_input_digest: &str) -> String {
    format!("{project_id}\0{effective_input_digest}")
}

fn safe_optional_reason(s: &str) -> String {
    if s.trim().is_empty() {
        String::new()
    } else {
        safe_reason_code(s).to_string()
    }
}

fn sanitize_persisted_cases(cases: &[ObservedCase]) -> Vec<ObservedCase> {
    cases
        .iter()
        .cloned()
        .map(|mut oc| {
            oc.diagnostic.clear(); // R52: raw diagnostics belong strictly in private --audit-dir.
            oc
        })
        .collect()
}

fn to_persisted_result(r: &RunResult) -> PersistedRunResult {
    // R52 (P2-P1-3): NEVER persist raw_stdout, raw_stderr, raw infra_fault_reason, or diagnostics.
    PersistedRunResult {
        run_id: r.run_id.clone(),
        exit_code: r.exit_code,
        timed_out: r.timed_out,
        stream_truncated: r.stream_truncated,
        stream_closed_cleanly: r.stream_closed_cleanly,
        infra_fault: r.infra_fault,
        infra_fault_reason: safe_optional_reason(&r.infra_fault_reason),
        environment_digest: r.environment_digest.clone(),
        invocation_digest: r.invocation_digest.clone(),
        command_digest: r.command_digest.clone(),
        raw_stdout: None,
        raw_stderr: None,
        observed_cases: sanitize_persisted_cases(&r.observed_cases),
        case_claim_links: r.case_claim_links.clone(),
        unmapped_claims: r.unmapped_claims.clone(),
        execution_error_present: r.execution_error.present,
        execution_error_value: r
            .execution_error
            .value
            .as_deref()
            .map(|s| safe_reason_code(s).to_string()),
        domain_verdict: r.domain_verdict,
    }
}

fn from_persisted_result(p: PersistedRunResult) -> RunResult {
    // R52 (P2-P1-3): Scrub raw logs/diagnostics on load as well.
    RunResult {
        run_id: p.run_id,
        exit_code: p.exit_code,
        timed_out: p.timed_out,
        stream_truncated: p.stream_truncated,
        stream_closed_cleanly: p.stream_closed_cleanly,
        infra_fault: p.infra_fault,
        infra_fault_reason: safe_optional_reason(&p.infra_fault_reason),
        environment_digest: p.environment_digest,
        invocation_digest: p.invocation_digest,
        command_digest: p.command_digest,
        raw_stdout: Vec::new(),
        raw_stderr: Vec::new(),
        observed_cases: sanitize_persisted_cases(&p.observed_cases),
        case_claim_links: p.case_claim_links,
        unmapped_claims: p.unmapped_claims,
        execution_error: NullableError {
            present: p.execution_error_present,
            value: p
                .execution_error_value
                .as_deref()
                .map(|s| safe_reason_code(s).to_string()),
        },
        domain_verdict: p.domain_verdict,
    }
}

fn to_persisted_pf(rec: &PersistentFailureRecord, dv: i32) -> PersistedDomainFailureRec {
    PersistedDomainFailureRec {
        project_id: rec.project_id.clone(),
        effective_input_digest: rec.effective_input_digest.clone(),
        run_id: rec.originating_run_id.clone(),
        related_run_ids: rec.related_run_ids.clone(),
        digest_version: dv,
        migrated_from_digest: rec.migrated_from_digest.clone(),
        tree_content_digest: rec.tree_content_digest.clone(),
        originating_commit: rec.originating_commit.clone(),
        policy_digest: rec.policy_digest.clone(),
        spec_identity: rec.spec_identity.clone(),
        platform: rec.platform.clone(),
        profile: rec.profile.clone(),
        purpose: rec.purpose.clone(),
        verifier_id: rec.verifier_id.clone(),
    }
}

type DecodedState = (
    BTreeMap<GroupKey, GroupRecord>,
    BTreeMap<String, PersistentFailureRecord>,
    BTreeMap<String, PersistentFailureRecord>,
);

fn decode_persisted_state(st: PersistedSchedulerState) -> Result<DecodedState, OathError> {
    if st.schema_version != SCHEDULER_SCHEMA_VERSION_V1
        && st.schema_version != SCHEDULER_SCHEMA_VERSION_V2
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "unsupported persisted scheduler schema_version {}",
                st.schema_version
            ),
            false,
        ));
    }

    let mut groups = BTreeMap::new();
    for pg in st.groups {
        let superseded: BTreeSet<String> = pg
            .superseded_run_ids
            .into_iter()
            .filter_map(|(k, v)| if v { Some(k) } else { None })
            .collect();
        let attempts = pg
            .attempts
            .into_iter()
            .map(|pa| ExecutionAttempt {
                run_id: pa.run_id,
                attempt_number: pa.attempt_number,
                owner: pa.owner,
                host_id: pa.host_id,
                has_owner_lock: pa.has_owner_lock,
                state: pa.state,
                result: pa.result.map(from_persisted_result),
                events: pa.events,
                case_events: pa.case_events,
                case_verdicts: pa.case_verdicts,
            })
            .collect();
        groups.insert(
            pg.key.clone(),
            GroupRecord {
                key: pg.key,
                active_run_id: pg.active_run_id,
                attempts,
                infra_retries_used: pg.infra_retries_used,
                frozen: pg.frozen,
                freeze_reason: pg.freeze_reason,
                persistent_domain_fail: pg.persistent_domain_fail,
                authoritative_verdict: pg.authoritative_verdict,
                authoritative_cases: pg.authoritative_cases,
                superseded_run_ids: superseded,
            },
        );
    }

    let mut pfs = BTreeMap::new();
    let mut legacy_pfs = BTreeMap::new();
    for pf in st.persistent_failures {
        if pf.project_id.trim().is_empty()
            || pf.effective_input_digest.trim().is_empty()
            || pf.run_id.trim().is_empty()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "persisted scheduler persistent_failure missing required fields",
                false,
            ));
        }
        let mut dv = pf.digest_version;
        if dv == 0 && st.schema_version == SCHEDULER_SCHEMA_VERSION_V1 {
            dv = 1;
        }
        if dv != 1 && dv != 2 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "unsupported persistent_failure digest_version {} for schema_version {}",
                    pf.digest_version, st.schema_version
                ),
                false,
            ));
        }
        let rec = PersistentFailureRecord {
            project_id: pf.project_id.clone(),
            effective_input_digest: pf.effective_input_digest.clone(),
            originating_run_id: pf.run_id,
            related_run_ids: pf.related_run_ids,
            digest_version: dv,
            migrated_from_digest: pf.migrated_from_digest,
            tree_content_digest: pf.tree_content_digest,
            originating_commit: pf.originating_commit,
            policy_digest: pf.policy_digest,
            spec_identity: pf.spec_identity,
            platform: pf.platform,
            profile: pf.profile,
            purpose: pf.purpose,
            verifier_id: pf.verifier_id,
        };
        let pk = persist_key(&pf.project_id, &pf.effective_input_digest);
        if dv < 2 {
            legacy_pfs.insert(pk, rec);
        } else {
            pfs.insert(pk, rec);
        }
    }
    Ok((groups, pfs, legacy_pfs))
}

fn check_no_symlink_ancestors(path: &Path) -> Result<(), OathError> {
    let abs = absolute_clean_path(path)?;
    let mut cur = PathBuf::new();
    let comps: Vec<_> = abs.components().collect();
    for (i, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        if cur == Path::new("/") {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ESCAPING_SYMLINK_OR_COLLISION,
                        format!(
                            "refusing symlink component {} in scheduler path",
                            cur.display()
                        ),
                        false,
                    ));
                }
                if i + 1 < comps.len() && !meta.is_dir() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        format!(
                            "ancestor {} of scheduler state is not a directory",
                            cur.display()
                        ),
                        false,
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("stat scheduler path component {}: {e}", cur.display()),
                    true,
                ));
            }
        }
    }
    Ok(())
}

fn io_err(e: std::io::Error) -> OathError {
    OathError::gate(
        GateStatus::Inconclusive,
        REASON_INFRA_FAULT,
        e.to_string(),
        true,
    )
}

fn read_scheduler_file_nofollow(path: &Path) -> Result<Option<Vec<u8>>, OathError> {
    check_no_symlink_ancestors(path)?;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink scheduler state path {}", path.display()),
            false,
        ));
    }
    if !meta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "scheduler state path {} must be a regular file",
                path.display()
            ),
            false,
        ));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("refusing symlink scheduler state path {}", path.display()),
                    false,
                )
            } else {
                io_err(e)
            }
        })?;
    let mut data = Vec::new();
    f.take((MAX_SCHEDULER_STATE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(io_err)?;
    if data.len() > MAX_SCHEDULER_STATE_FILE_BYTES {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "scheduler state {} exceeds {MAX_SCHEDULER_STATE_FILE_BYTES}-byte limit",
                path.display()
            ),
            false,
        ));
    }
    Ok(Some(data))
}

fn absolute_clean_path(path: &Path) -> Result<PathBuf, OathError> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(io_err)?
            .join(path)
    };
    Ok(crate::cache::clean_path(&joined))
}

fn active_workers(inner: &SchedulerInner) -> usize {
    inner
        .groups
        .values()
        .filter(|rec| {
            !rec.frozen
                && !rec.active_run_id.is_empty()
                && find_attempt(rec, &rec.active_run_id)
                    .is_some_and(|a| !a.state.is_terminal())
        })
        .count()
}

fn first_unresolved_legacy<'a>(
    inner: &'a SchedulerInner,
    project_id: &str,
) -> Option<&'a PersistentFailureRecord> {
    inner
        .unresolved_legacy_failures
        .values()
        .filter(|rec| rec.project_id == project_id)
        .min_by(|a, b| {
            a.effective_input_digest
                .cmp(&b.effective_input_digest)
                .then_with(|| a.originating_run_id.cmp(&b.originating_run_id))
        })
}

fn derive_originating_commit(
    inner: &SchedulerInner,
    project_id: &str,
    run_ids: &[String],
    matched_legacy_v1: bool,
    fallback_commit: &str,
) -> String {
    let want: HashMap<&str, bool> = run_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| (s, true))
        .collect();
    if !want.is_empty() {
        for rec in inner.groups.values() {
            if rec.key.project_id != project_id {
                continue;
            }
            let Some(commit_oid) = rec.key.group.strip_prefix("commit:").map(str::trim) else {
                continue;
            };
            if commit_oid.is_empty() {
                continue;
            }
            if want.contains_key(rec.active_run_id.as_str())
                || rec
                    .attempts
                    .iter()
                    .any(|a| want.contains_key(a.run_id.as_str()))
            {
                return commit_oid.to_string();
            }
        }
    }
    if matched_legacy_v1 {
        fallback_commit.trim().to_string()
    } else {
        String::new()
    }
}

fn merge_run_ids(primary: &str, extra: &[String]) -> (String, Vec<String>) {
    let mut seen = BTreeSet::new();
    let mut all = Vec::new();
    let mut add = |id: &str| {
        let trimmed = id.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            all.push(trimmed.to_string());
        }
    };
    add(primary);
    for id in extra {
        add(id);
    }
    if all.is_empty() {
        (String::new(), Vec::new())
    } else {
        let first = all.remove(0);
        (first, all)
    }
}

fn fill_missing_meta(
    merged: &mut PersistentFailureRecord,
    meta: &PersistentFailureRecord,
    inner: &SchedulerInner,
    project_id: &str,
    all_runs: &[String],
    matched_legacy_v1: bool,
) {
    if merged.tree_content_digest.is_empty() {
        merged.tree_content_digest = meta.tree_content_digest.clone();
    }
    if merged.originating_commit.is_empty() {
        merged.originating_commit = derive_originating_commit(
            inner,
            project_id,
            all_runs,
            matched_legacy_v1,
            &meta.originating_commit,
        );
    }
    if merged.policy_digest.is_empty() {
        merged.policy_digest = meta.policy_digest.clone();
    }
    if merged.spec_identity.is_empty() {
        merged.spec_identity = meta.spec_identity.clone();
    }
    if merged.platform.is_empty() {
        merged.platform = meta.platform.clone();
    }
    if merged.profile.is_empty() {
        merged.profile = meta.profile.clone();
    }
    if merged.purpose.is_empty() {
        merged.purpose = meta.purpose.clone();
    }
    if merged.verifier_id.is_empty() {
        merged.verifier_id = meta.verifier_id.clone();
    }
}

fn apply_authoritative_to_rec(
    rec: &mut GroupRecord,
    attempt_idx: Option<usize>,
    verdict: DomainVerdict,
    cases: &BTreeMap<String, CaseOutcomeStatus>,
) -> Result<Option<(String, PersistentFailureRecord)>, OathError> {
    if rec.frozen {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_AUTHORITATIVE_CONFLICT,
            "execution group already frozen",
            false,
        ));
    }
    if let Some(prev) = rec.authoritative_verdict
        && prev != verdict
    {
        rec.frozen = true;
        rec.freeze_reason = REASON_AUTHORITATIVE_CONFLICT.to_string();
        if let Some(idx) = attempt_idx {
            rec.attempts[idx].state = AttemptState::FrozenConflict;
        }
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_AUTHORITATIVE_CONFLICT,
            format!(
                "authoritative contradiction: recorded {:?} vs incoming {:?}",
                prev.as_str(),
                verdict.as_str()
            ),
            false,
        ));
    }
    for (cid, &st) in cases {
        if let Some(&prev) = rec.authoritative_cases.get(cid)
            && prev != st
        {
            rec.frozen = true;
            rec.freeze_reason = REASON_AUTHORITATIVE_CONFLICT.to_string();
            if let Some(idx) = attempt_idx {
                rec.attempts[idx].state = AttemptState::FrozenConflict;
            }
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_AUTHORITATIVE_CONFLICT,
                format!("authoritative contradiction for case {cid:?}: recorded {prev:?} vs incoming {st:?}"),
                false,
            ));
        }
    }
    if rec.authoritative_verdict.is_none() {
        rec.authoritative_verdict = Some(verdict);
    }
    for (cid, &st) in cases {
        rec.authoritative_cases.insert(cid.clone(), st);
    }
    if verdict == DomainVerdict::Fail {
        rec.persistent_domain_fail = true;
        let run_id = attempt_idx
            .map(|idx| rec.attempts[idx].run_id.clone())
            .unwrap_or_else(|| rec.active_run_id.clone());
        let pk = persist_key(&rec.key.project_id, &rec.key.effective_input_digest);
        let pf = PersistentFailureRecord {
            project_id: rec.key.project_id.clone(),
            effective_input_digest: rec.key.effective_input_digest.clone(),
            originating_run_id: run_id,
            digest_version: 2,
            profile: rec.key.profile.clone(),
            purpose: rec.key.purpose.clone(),
            ..Default::default()
        };
        return Ok(Some((pk, pf)));
    }
    Ok(None)
}

fn find_attempt<'a>(rec: &'a GroupRecord, run_id: &str) -> Option<&'a ExecutionAttempt> {
    rec.attempts.iter().find(|a| a.run_id == run_id)
}

fn find_attempt_mut<'a>(
    rec: &'a mut GroupRecord,
    run_id: &str,
) -> Option<&'a mut ExecutionAttempt> {
    rec.attempts.iter_mut().find(|a| a.run_id == run_id)
}

fn extract_case_verdicts(observed: &[ObservedCase]) -> BTreeMap<String, CaseOutcomeStatus> {
    observed
        .iter()
        .map(|o| (o.id.clone(), o.status))
        .collect()
}

fn sort_group_records(records: &mut [GroupRecord]) {
    records.sort_by(|a, b| {
        a.key
            .project_id
            .cmp(&b.key.project_id)
            .then_with(|| a.key.group.cmp(&b.key.group))
            .then_with(|| a.key.profile.cmp(&b.key.profile))
            .then_with(|| a.key.purpose.cmp(&b.key.purpose))
            .then_with(|| {
                a.key
                    .effective_input_digest
                    .cmp(&b.key.effective_input_digest)
            })
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn mk_result(run_id: &str, verdict: DomainVerdict, infra: bool) -> RunResult {
        RunResult {
            run_id: run_id.into(),
            exit_code: if verdict == DomainVerdict::Pass { 0 } else { 1 },
            timed_out: false,
            stream_truncated: false,
            stream_closed_cleanly: !infra,
            infra_fault: infra,
            infra_fault_reason: if infra { "runner evicted".into() } else { String::new() },
            environment_digest: String::new(),
            invocation_digest: String::new(),
            command_digest: String::new(),
            raw_stdout: Vec::new(),
            raw_stderr: Vec::new(),
            observed_cases: Vec::new(),
            case_claim_links: Vec::new(),
            unmapped_claims: Vec::new(),
            execution_error: if infra {
                NullableError::some(REASON_INFRA_FAULT)
            } else {
                NullableError::null()
            },
            domain_verdict: verdict,
        }
    }

    #[test]
    fn test_scheduler_lifecycle_and_invariants() {
        let sched = GroupScheduler::new(1, 3);
        let key = GroupKey {
            project_id: "proj".into(),
            effective_input_digest: "sha256:eff1".into(),
            profile: "go".into(),
            purpose: "ci".into(),
            group: "g1".into(),
        };

        let (a1, d1) = sched.plan(key.clone(), "run-1", "worker-a").unwrap();
        assert_eq!((a1.as_str(), d1), ("run-1", false));
        let (a2, d2) = sched.plan(key.clone(), "run-2", "worker-b").unwrap();
        assert_eq!((a2.as_str(), d2), ("run-1", true));

        assert!(!sched
            .record_event(&key, "run-1", "evt-1", "pkg/TestA", CaseOutcomeStatus::Pass, br#"{"ok":true}"#)
            .unwrap());
        assert!(!sched
            .record_event(&key, "run-1", "evt-1", "pkg/TestA", CaseOutcomeStatus::Pass, br#"{"ok":true}"#)
            .unwrap());
        assert!(sched
            .record_event(&key, "run-1", "evt-2", "pkg/TestA", CaseOutcomeStatus::Pass, br#"{"ok":true,"n":2}"#)
            .is_err());

        sched
            .complete_attempt(&key, "run-1", &mk_result("run-1", DomainVerdict::Unknown, true))
            .unwrap();
        sched
            .retry_infra_fault(&key, "run-1", "run-2", "worker-b")
            .unwrap();

        assert!(sched
            .record_event(&key, "run-1", "evt-late", "pkg/TestB", CaseOutcomeStatus::Pass, b"{}")
            .is_err());
        assert!(sched
            .complete_attempt(&key, "run-1", &mk_result("run-1", DomainVerdict::Pass, false))
            .is_err());

        sched
            .complete_attempt(&key, "run-2", &mk_result("run-2", DomainVerdict::Fail, false))
            .unwrap();
        assert!(sched
            .retry_infra_fault(&key, "run-2", "run-3", "worker-c")
            .is_err());

        let mut resharded = key.clone();
        resharded.group = "g1-resharded".into();
        assert!(sched.plan(resharded, "run-99", "worker-z").is_err());
    }

    #[test]
    fn test_scheduler_authoritative_contradiction_both_orders() {
        for (first_v, first_c, second_v, second_c) in [
            (
                DomainVerdict::Pass,
                CaseOutcomeStatus::Pass,
                DomainVerdict::Fail,
                CaseOutcomeStatus::Fail,
            ),
            (
                DomainVerdict::Fail,
                CaseOutcomeStatus::Fail,
                DomainVerdict::Pass,
                CaseOutcomeStatus::Pass,
            ),
        ] {
            let sched = GroupScheduler::new(1, 4);
            let key = GroupKey {
                project_id: "proj".into(),
                effective_input_digest: "sha256:conflict".into(),
                profile: "go".into(),
                purpose: "ci".into(),
                group: "g1".into(),
            };
            sched.plan(key.clone(), "run-1", "w1").unwrap();
            sched
                .record_authoritative_outcome(
                    key.clone(),
                    "run-1",
                    first_v,
                    &BTreeMap::from([("p/T".into(), first_c)]),
                )
                .unwrap();
            let err = sched
                .record_authoritative_outcome(
                    key.clone(),
                    "run-1",
                    second_v,
                    &BTreeMap::from([("p/T".into(), second_c)]),
                )
                .unwrap_err();
            assert_eq!(err.gate_details(GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION).1, REASON_AUTHORITATIVE_CONFLICT);
            assert_eq!(
                sched.is_frozen(&key),
                (true, REASON_AUTHORITATIVE_CONFLICT.to_string())
            );
        }
    }

    #[test]
    fn test_scheduler_persistence_sanitization_and_dead_owner() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("scheduler.json");
        let ps = GroupScheduler::new_persistent(&state_path, 2, 1).unwrap();
        let key = GroupKey {
            project_id: "org:team:repo".into(),
            effective_input_digest: "sha256:colon-test".into(),
            profile: "go".into(),
            purpose: "ci".into(),
            group: "g-colon".into(),
        };

        let guard = acquire_run_execution_lock(&state_path, "run-dead-1").unwrap();
        ps.plan_with_owner_meta(key.clone(), "run-dead-1", "verifier", &local_host_id(), true)
            .unwrap();
        assert!(try_probe_run_execution_stopped(&state_path, "run-dead-1")
            .unwrap()
            .is_none());
        assert!(ps
            .reconcile_confirmed_dead_owner(&key, "run-dead-1", false, REASON_INFRA_FAULT)
            .is_err());

        drop(guard);
        let lp = run_execution_lock_path(&state_path, "run-dead-1").unwrap();
        fs::write(&lp, b"").unwrap();
        let probe = try_probe_run_execution_stopped(&state_path, "run-dead-1")
            .unwrap()
            .expect("dead lock file must prove stopped");
        let reconciled = ps
            .reconcile_confirmed_dead_owner(&key, "run-dead-1", true, REASON_INFRA_FAULT)
            .unwrap();
        probe.release(reconciled);
        assert!(reconciled);
        assert_eq!(ps.active_workers(), 0);

        // Concurrent retry race: exactly 1 winner.
        let ps_arc = Arc::new(ps);
        let wins = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for i in 0..8 {
            let p = Arc::clone(&ps_arc);
            let k = key.clone();
            let w = Arc::clone(&wins);
            handles.push(thread::spawn(move || {
                if p.retry_infra_fault_with_owner_meta(
                    &k,
                    "run-dead-1",
                    &format!("run-retry-{i}"),
                    "verifier",
                    &local_host_id(),
                    true,
                )
                .is_ok()
                {
                    w.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(wins.load(Ordering::SeqCst), 1);

        // Persist raw secrets and confirm R52 scrubs them on disk and on load.
        let active = ps_arc.snapshot(&key).unwrap().active_run_id;
        let mut secret_res = mk_result(&active, DomainVerdict::Fail, false);
        secret_res.raw_stdout = b"SECRET_RAW_STDOUT_999".to_vec();
        secret_res.raw_stderr = b"SECRET_RAW_STDERR_999".to_vec();
        secret_res.infra_fault_reason = "SECRET_INFRA_REASON_999".into();
        secret_res.observed_cases = vec![ObservedCase {
            id: "pkg/TestFail".into(),
            package: "pkg".into(),
            test: "TestFail".into(),
            leaf: "TestFail".into(),
            purpose: "ci".into(),
            status: CaseOutcomeStatus::Fail,
            duration_ms: oath_core::types::Counter(1),
            terminal_count: oath_core::types::Counter(1),
            platform: "linux/amd64".into(),
            independent: true,
            event_id: "evt-1".into(),
            diagnostic: "SECRET_DIAG_999".into(),
        }];
        ps_arc.complete_attempt(&key, &active, &secret_res).unwrap();

        let disk = fs::read_to_string(&state_path).unwrap();
        for secret in [
            "SECRET_RAW_STDOUT_999",
            "SECRET_RAW_STDERR_999",
            "SECRET_INFRA_REASON_999",
            "SECRET_DIAG_999",
        ] {
            assert!(!disk.contains(secret), "leaked {secret}");
        }

        let (recs, pfs) = load_scheduler_snapshot(&state_path).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(pfs.len(), 1);
        assert_eq!(pfs[0].project_id, "org:team:repo");
    }

    #[test]
    fn test_scheduler_legacy_v1_to_v2_migration_and_mixed_upgrade() {
        let proj = "github.com/acme/mixed-upgrade";
        let commit_c = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let commit_cp = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let v1_c = "1111111111111111111111111111111111111111111111111111111111111111";
        let v2_tree = "2222222222222222222222222222222222222222222222222222222222222222";
        let run_b27 = "attest-b27f332-run-1";
        let run_326 = "attest-3264f44-run-2";

        let mixed = format!(
            r#"{{
  "schema_version": 1,
  "total_workers_used": 2,
  "groups": [
    {{
      "key": {{"ProjectID":"{proj}","EffectiveInputDigest":"{v1_c}","Profile":"go-core","Purpose":"contract","Group":"grp-main"}},
      "active_run_id": "{run_b27}",
      "attempts": [{{"run_id":"{run_b27}","attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{{}},"case_events":{{}},"case_verdicts":{{}}}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {{}},
      "superseded_run_ids": {{}}
    }},
    {{
      "key": {{"ProjectID":"{proj}","EffectiveInputDigest":"{v2_tree}","Profile":"go-core","Purpose":"contract","Group":"commit:{commit_c}"}},
      "active_run_id": "{run_326}",
      "attempts": [{{"run_id":"{run_326}","attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{{}},"case_events":{{}},"case_verdicts":{{}}}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {{}},
      "superseded_run_ids": {{}}
    }}
  ],
  "persistent_failures": [
    {{"project_id":"{proj}","effective_input_digest":"{v1_c}","run_id":"{run_b27}"}},
    {{"project_id":"{proj}","effective_input_digest":"{v2_tree}","run_id":"{run_326}"}}
  ]
}}"#
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mixed.json");
        fs::write(&path, mixed).unwrap();
        let sched = GroupScheduler::new_persistent(&path, 1, 4).unwrap();
        let meta = PersistentFailureRecord {
            project_id: proj.into(),
            tree_content_digest: "tree-c".into(),
            originating_commit: commit_cp.into(),
            policy_digest: "pol-1".into(),
            spec_identity: "spec-1".into(),
            platform: "linux/amd64".into(),
            profile: "go-core".into(),
            purpose: "contract".into(),
            verifier_id: "gotest-tier2".into(),
            ..Default::default()
        };
        let chk = sched
            .check_or_migrate_persistent_failure(proj, v2_tree, v1_c, &meta)
            .unwrap();
        assert!(!chk.unresolved_legacy);
        assert!(!chk.matched_run_id.is_empty());

        let (_, pfs) = load_scheduler_snapshot(&path).unwrap();
        assert_eq!(pfs.len(), 1);
        assert_eq!(pfs[0].digest_version, 2);
        assert_eq!(pfs[0].migrated_from_digest, v1_c);
        assert_eq!(pfs[0].originating_commit, commit_c);
        let mut all = vec![pfs[0].originating_run_id.clone()];
        all.extend(pfs[0].related_run_ids.clone());
        assert!(all.contains(&run_b27.to_string()));
        assert!(all.contains(&run_326.to_string()));
    }

    #[test]
    fn test_scheduler_sequential_budget_and_reverify_cas() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sched.json");
        let ps = GroupScheduler::new_persistent(&path, 2, 1).unwrap();
        for i in 0..5 {
            let k = GroupKey {
                project_id: "proj-b".into(),
                effective_input_digest: format!("sha256:seq-{i}"),
                profile: "go".into(),
                purpose: "ci".into(),
                group: "g".into(),
            };
            let rid = format!("run-{i}");
            ps.plan(k.clone(), &rid, "v").unwrap();
            ps.complete_attempt(&k, &rid, &mk_result(&rid, DomainVerdict::Pass, false))
                .unwrap();
            assert_eq!(ps.active_workers(), 0);
        }
        assert_eq!(ps.workers_used(), 5);

        let k0 = GroupKey {
            project_id: "proj-b".into(),
            effective_input_digest: "sha256:seq-0".into(),
            profile: "go".into(),
            purpose: "ci".into(),
            group: "g".into(),
        };
        let (win, dup) = ps
            .plan_reverify_after_sealed_pass(k0.clone(), "run-0", "reverify-1", "v", &local_host_id(), true)
            .unwrap();
        assert!(!dup);
        assert_eq!(win, "reverify-1");
        let (coal, dup2) = ps
            .plan_reverify_after_sealed_pass(k0.clone(), "run-0", "reverify-2", "v", &local_host_id(), true)
            .unwrap();
        assert!(dup2);
        assert_eq!(coal, "reverify-1");
        let err = ps
            .complete_attempt(&k0, "reverify-1", &mk_result("reverify-1", DomainVerdict::Fail, false))
            .unwrap_err();
        assert_eq!(err.gate_details(GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION).1, REASON_AUTHORITATIVE_CONFLICT);
        assert!(ps.is_frozen(&k0).0);
    }
}
