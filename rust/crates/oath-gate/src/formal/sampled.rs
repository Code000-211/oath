//! Pre-run seed-locked sampled / property generator verifier with durable
//! advisory file-lock persistence (R09).
//!
//! Plans lock generator ID, version, distribution, domain, `min_samples`,
//! `min_bound`, seed policy, and pre-allocated seed/draw rule BEFORE execution
//! starts. Observed counterexamples and failures (including on rejected
//! candidates) are retained in restricted failure records and are never erased
//! by a new seed, timestamp, or shard split for the same effective inputs.

use chrono::{DateTime, Utc};
use oath_core::jcs::canonical_json_and_sha256;
use oath_core::{
    AuditRecord, Counter, GateStatus, OathError, REASON_ASSURANCE_DOWNGRADE,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED,
};
use oath_evidence::{build_audit_record, decode_strict_json};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Identifies persisted `SampleStore` files.
pub const SCHEMA_VERSION_SAMPLE_STORE: &str = "oath.sampled-store/v1";

/// Identifies locked `SamplePlan` documents.
pub const SCHEMA_VERSION_SAMPLE_PLAN: &str = "oath.sample-plan/v1";

/// Bounds stored restricted audit payloads (64 KiB).
pub const DEFAULT_MAX_COUNTEREXAMPLE_BYTES: usize = 64 * 1024;

/// Strict allowlist of pre-run seed policies (R09).
pub fn is_allowed_seed_policy(policy: &str) -> bool {
    matches!(
        policy,
        "fixed" | "preallocated" | "deterministic_derived"
    )
}

/// Pre-run seed-locked sampled/property test plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamplePlan {
    pub schema_version: String,
    pub plan_id: String,
    pub generator_id: String,
    pub generator_version: String,
    pub distribution: String,
    pub domain: String,
    pub min_samples: Counter,
    pub min_bound: Counter,
    pub seed_policy: String,
    pub locked_seed: String,
    pub draw_rule: String,
    pub effective_inputs_digest: String,
    pub locked_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plan_digest: String,
}

/// One execution against a pre-locked [`SamplePlan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SampleRun {
    pub run_id: String,
    #[serde(default)]
    pub plan_id: String,
    pub shard_id: String,
    pub seed: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub draws: Vec<String>,
    pub actual_samples: Counter,
    pub actual_bound: Counter,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub effective_inputs_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub candidate_commit: String,
    #[serde(default)]
    pub candidate_rejected: bool,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub counterexample: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failure_reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at: Option<DateTime<Utc>>,
}

/// Persistent observed sampled failure or counterexample (R09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureRecord {
    pub failure_id: String,
    pub plan_id: String,
    pub run_id: String,
    pub generator_id: String,
    pub effective_inputs_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub candidate_commit: String,
    #[serde(default)]
    pub candidate_rejected: bool,
    pub seed: String,
    pub shard_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub counterexample: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub failure_reason: String,
    pub resolved: bool,
    pub recorded_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_record: Option<AuditRecord>,
}

/// Summarizes [`SampleStore::record_run`] acceptance or rejection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub accepted: bool,
    pub blocked_by_prior_failure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_failure: Option<FailureRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prior_failures: Vec<FailureRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSampleStore {
    schema_version: String,
    #[serde(default)]
    plans: Vec<SamplePlan>,
    #[serde(default)]
    runs: Vec<SampleRun>,
    #[serde(default)]
    failures: Vec<FailureRecord>,
}

#[derive(Debug, Default)]
struct StoreState {
    plans: BTreeMap<String, SamplePlan>,
    runs: Vec<SampleRun>,
    failures: Vec<FailureRecord>,
}

/// Thread-safe store for pre-run locked [`SamplePlan`]s, executed [`SampleRun`]s,
/// and persistent [`FailureRecord`]s with durable advisory file locking.
pub struct SampleStore {
    path: Option<PathBuf>,
    write_mu: Mutex<()>,
    state: RwLock<StoreState>,
}

impl SampleStore {
    /// Opens or creates a [`SampleStore`]. When `path` is `None`, runs in memory.
    /// Existing symlinked store, lock, or parent directories are rejected (fail-closed).
    pub fn open(path: Option<impl AsRef<Path>>) -> Result<Self, OathError> {
        let store_path = path.map(|p| p.as_ref().to_path_buf());
        let store = Self {
            path: store_path.clone(),
            write_mu: Mutex::new(()),
            state: RwLock::new(StoreState::default()),
        };
        if let Some(p) = &store_path {
            reject_symlink(p)?;
            reject_symlink(&lock_path_for(p))?;
            store.load_from_disk(p)?;
        }
        Ok(store)
    }

    /// Locks a [`SamplePlan`] BEFORE execution begins (R09).
    pub fn lock_plan_before_launch(&self, mut plan: SamplePlan) -> Result<SamplePlan, OathError> {
        validate_sample_plan(&mut plan)?;
        plan.plan_digest = canonical_plan_digest(&plan)?;

        let _write_guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock_guard = if let Some(ref p) = self.path {
            let guard = lock_file_exclusive(&lock_path_for(p)).map_err(|e| {
                if matches!(e, OathError::Gate { .. }) {
                    e
                } else {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("acquire sample store lock: {e}"),
                        true,
                    )
                }
            })?;
            self.load_from_disk(p).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("reload sample store: {e}"),
                    true,
                )
            })?;
            Some(guard)
        } else {
            None
        };

        let (existing, prev_gen_plans) = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let mut found = None;
            let mut prev = Vec::new();
            for (k, p) in &st.plans {
                if p.plan_id.trim() == plan.plan_id || k.trim() == plan.plan_id {
                    if p.plan_id != plan.plan_id || k != &plan.plan_id {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_POLICY_VIOLATION,
                            format!(
                                "whitespace-variant plan_id collision between {k:?} and {:?}",
                                plan.plan_id
                            ),
                            false,
                        ));
                    }
                    found = Some(p.clone());
                    continue;
                }
                if p.generator_id.trim() == plan.generator_id {
                    if p.generator_id != plan.generator_id {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_POLICY_VIOLATION,
                            format!(
                                "whitespace-variant generator_id collision between {:?} and {:?}",
                                p.generator_id, plan.generator_id
                            ),
                            false,
                        ));
                    }
                    prev.push(p.clone());
                }
            }
            (found, prev)
        };

        if let Some(ex) = existing {
            if ex.plan_digest == plan.plan_digest {
                return Ok(ex);
            }
            if plan.min_samples < ex.min_samples {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "cannot weaken min_samples from {} to {} for locked plan {:?}",
                        ex.min_samples.0, plan.min_samples.0, plan.plan_id
                    ),
                    false,
                ));
            }
            if plan.min_bound < ex.min_bound {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "cannot weaken min_bound from {} to {} for locked plan {:?}",
                        ex.min_bound.0, plan.min_bound.0, plan.plan_id
                    ),
                    false,
                ));
            }
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "locked plan {:?} cannot be altered after lock (post-hoc seed/domain/draw change rejected)",
                    plan.plan_id
                ),
                false,
            ));
        }

        // Preserve generator-level floor commitments across new plan revisions (R09).
        for prev in &prev_gen_plans {
            if plan.min_samples < prev.min_samples {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "generator {:?} min_samples {} weaker than locked floor {} (plan {:?})",
                        plan.generator_id, plan.min_samples.0, prev.min_samples.0, prev.plan_id
                    ),
                    false,
                ));
            }
            if plan.min_bound < prev.min_bound {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "generator {:?} min_bound {} weaker than locked floor {} (plan {:?})",
                        plan.generator_id, plan.min_bound.0, prev.min_bound.0, prev.plan_id
                    ),
                    false,
                ));
            }
            if plan.domain != prev.domain {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "generator {:?} domain changed from {:?} to {:?}",
                        plan.generator_id, prev.domain, plan.domain
                    ),
                    false,
                ));
            }
            if plan.distribution != prev.distribution {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "generator {:?} distribution changed from {:?} to {:?}",
                        plan.generator_id, prev.distribution, plan.distribution
                    ),
                    false,
                ));
            }
            if plan.draw_rule != prev.draw_rule {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "generator {:?} draw_rule changed from {:?} to {:?}",
                        plan.generator_id, prev.draw_rule, plan.draw_rule
                    ),
                    false,
                ));
            }
            if !plan.seed_policy.eq_ignore_ascii_case(prev.seed_policy.trim()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "generator {:?} seed_policy changed from {:?} to {:?}",
                        plan.generator_id, prev.seed_policy, plan.seed_policy
                    ),
                    false,
                ));
            }
        }

        let (next_plans, next_runs, next_failures) = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let mut plans = st.plans.clone();
            plans.insert(plan.plan_id.clone(), plan.clone());
            (plans, st.runs.clone(), st.failures.clone())
        };

        if let Some(ref p) = self.path {
            persist_sample_store(p, &next_plans, &next_runs, &next_failures).map_err(|e| {
                if matches!(e, OathError::Gate { .. }) {
                    e
                } else {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("persist sample store: {e}"),
                        true,
                    )
                }
            })?;
        }

        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.plans = next_plans;
        st.runs = next_runs;
        st.failures = next_failures;
        Ok(plan)
    }

    /// Verifies a run against its pre-locked [`SamplePlan`] and persists all runs
    /// and failures (including failures from rejected candidates).
    pub fn record_run(&self, plan_id: &str, mut run: SampleRun) -> (RunOutcome, Option<OathError>) {
        let mut outcome = RunOutcome::default();
        let plan_id = plan_id.trim();
        run.run_id = run.run_id.trim().to_string();
        run.plan_id = run.plan_id.trim().to_string();
        run.shard_id = run.shard_id.trim().to_string();
        run.seed = run.seed.trim().to_string();
        run.effective_inputs_digest = run.effective_inputs_digest.trim().to_string();

        if plan_id.is_empty() {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "plan_id is required",
                    false,
                )),
            );
        }
        if run.run_id.is_empty() {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "run_id is required",
                    false,
                )),
            );
        }
        if !run.plan_id.is_empty() && run.plan_id != plan_id {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("run.plan_id {:?} does not match {plan_id:?}", run.plan_id),
                    false,
                )),
            );
        }
        run.plan_id = plan_id.to_string();
        let executed_at = run.executed_at.unwrap_or_else(Utc::now);
        run.executed_at = Some(executed_at);

        let _write_guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock_guard = if let Some(ref p) = self.path {
            let guard = match lock_file_exclusive(&lock_path_for(p)) {
                Ok(g) => g,
                Err(e) => {
                    return (
                        outcome,
                        Some(if matches!(e, OathError::Gate { .. }) {
                            e
                        } else {
                            OathError::gate(
                                GateStatus::Inconclusive,
                                REASON_INFRA_FAULT,
                                format!("acquire sample store lock: {e}"),
                                true,
                            )
                        }),
                    );
                }
            };
            if let Err(e) = self.load_from_disk(p) {
                return (
                    outcome,
                    Some(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("reload sample store: {e}"),
                        true,
                    )),
                );
            }
            Some(guard)
        } else {
            None
        };

        let (plan, existing_failures, next_plans, mut next_runs) = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            let Some(plan) = st.plans.get(plan_id).cloned() else {
                return (
                    outcome,
                    Some(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        format!("sample plan {plan_id:?} was not locked before launch"),
                        false,
                    )),
                );
            };
            (plan, st.failures.clone(), st.plans.clone(), st.runs.clone())
        };

        if next_runs.iter().any(|r| r.run_id.trim() == run.run_id) {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("duplicate run_id {:?}", run.run_id),
                    false,
                )),
            );
        }
        if executed_at < plan.locked_at {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "run {:?} executed_at ({}) precedes plan {:?} locked_at ({})",
                        run.run_id,
                        executed_at.to_rfc3339(),
                        plan.plan_id,
                        plan.locked_at.to_rfc3339()
                    ),
                    false,
                )),
            );
        }

        let eff_digest = if run.effective_inputs_digest.is_empty() {
            run.effective_inputs_digest = plan.effective_inputs_digest.clone();
            plan.effective_inputs_digest.clone()
        } else {
            run.effective_inputs_digest.clone()
        };
        if !is_lower_hex_64(&eff_digest) {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "effective_inputs_digest must be a 64-hex sha256 digest",
                    false,
                )),
            );
        }
        if eff_digest != plan.effective_inputs_digest {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    "run effective_inputs_digest does not match locked plan",
                    false,
                )),
            );
        }

        // Enforce locked seed (no post-hoc seed selection).
        if run.seed != plan.locked_seed {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "run seed {:?} does not match locked seed {:?}",
                        run.seed, plan.locked_seed
                    ),
                    false,
                )),
            );
        }
        // Enforce draw retention / count consistency.
        if !run.draws.is_empty() && run.draws.len() as u64 != run.actual_samples.0 {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "retained draws count ({}) does not match actual_samples ({})",
                        run.draws.len(),
                        run.actual_samples.0
                    ),
                    false,
                )),
            );
        }

        let has_failure = !run.passed
            || !run.counterexample.trim().is_empty()
            || !run.failure_reason.trim().is_empty();
        let mut next_failures = existing_failures.clone();
        let new_fail = if has_failure {
            let raw_fail = format!(
                "plan={} run={} shard={} seed={} reason={} counterexample={}",
                plan.plan_id,
                run.run_id,
                run.shard_id,
                run.seed,
                run.failure_reason,
                run.counterexample
            );
            let (audit_rec, _) = build_audit_record(
                raw_fail.as_bytes(),
                Some(DEFAULT_MAX_COUNTEREXAMPLE_BYTES),
                REASON_REQUIRED_CASE_FAILED,
                "retain_until_fixed",
            );
            let fr = FailureRecord {
                failure_id: format!("fail-{}", &audit_rec.integrity_digest[..16]),
                plan_id: plan.plan_id.clone(),
                run_id: run.run_id.clone(),
                generator_id: plan.generator_id.clone(),
                effective_inputs_digest: eff_digest.clone(),
                candidate_commit: run.candidate_commit.clone(),
                candidate_rejected: run.candidate_rejected,
                seed: run.seed.clone(),
                shard_id: run.shard_id.clone(),
                counterexample: run.counterexample.clone(),
                failure_reason: run.failure_reason.clone(),
                resolved: false,
                recorded_at: executed_at,
                audit_record: Some(audit_rec),
            };
            next_failures.push(fr.clone());
            Some(fr)
        } else {
            None
        };

        next_runs.push(run.clone());

        // Persist BEFORE returning any error so failures (including on rejected
        // candidates) are durably retained (R09).
        if let Some(ref p) = self.path
            && let Err(e) = persist_sample_store(p, &next_plans, &next_runs, &next_failures)
        {
            return (
                outcome,
                Some(if matches!(e, OathError::Gate { .. }) {
                    e
                } else {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("persist sample store: {e}"),
                        true,
                    )
                }),
            );
        }

        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.plans = next_plans;
            st.runs = next_runs;
            st.failures = next_failures;
        }

        outcome.recorded_failure = new_fail;

        if run.actual_samples < plan.min_samples {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "actual_samples {} below locked min_samples {}",
                        run.actual_samples.0, plan.min_samples.0
                    ),
                    false,
                )),
            );
        }
        if run.actual_bound < plan.min_bound {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "actual_bound {} below locked min_bound {}",
                        run.actual_bound.0, plan.min_bound.0
                    ),
                    false,
                )),
            );
        }
        if has_failure {
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    format!("sampled run {:?} failed and failure was persisted", run.run_id),
                    false,
                )),
            );
        }

        // Persistent failure invariant: check ANY unresolved failure for the same
        // (generator_id, effective_inputs_digest), regardless of seed, timestamp, or shard.
        let prior: Vec<FailureRecord> = existing_failures
            .into_iter()
            .filter(|f| {
                !f.resolved
                    && f.generator_id == plan.generator_id
                    && f.effective_inputs_digest == eff_digest
            })
            .collect();
        if !prior.is_empty() {
            let count = prior.len();
            outcome.blocked_by_prior_failure = true;
            outcome.prior_failures = prior;
            return (
                outcome,
                Some(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    format!(
                        "unresolved failure persists for generator {:?} on effective inputs {eff_digest} ({count} prior record(s))",
                        plan.generator_id
                    ),
                    false,
                )),
            );
        }

        outcome.accepted = true;
        (outcome, None)
    }

    /// Returns all retained [`FailureRecord`]s matching `generator_id` and
    /// `effective_inputs_digest`. Reloads from disk under a shared lock when
    /// file-backed.
    pub fn failures_for(
        &self,
        generator_id: &str,
        effective_inputs_digest: &str,
    ) -> Vec<FailureRecord> {
        let generator_id = generator_id.trim();
        let effective_inputs_digest = effective_inputs_digest.trim();
        if let Some(ref p) = self.path {
            let _write_guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());
            if let Ok(_lock) = lock_file_shared(&lock_path_for(p)) {
                let _ = self.load_from_disk(p);
            }
        }
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.failures
            .iter()
            .filter(|f| {
                f.generator_id.trim() == generator_id
                    && f.effective_inputs_digest.trim() == effective_inputs_digest
            })
            .cloned()
            .collect()
    }

    fn load_from_disk(&self, path: &Path) -> Result<(), OathError> {
        reject_symlink(path)?;
        let data = match fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("read sample store {path:?}: {e}"),
                    true,
                ));
            }
        };
        if data.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }
        let ps: PersistedSampleStore = decode_strict_json(&data)?;
        if ps.schema_version != SCHEMA_VERSION_SAMPLE_STORE {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "unsupported sample store schema_version {:?}",
                    ps.schema_version
                ),
                false,
            ));
        }
        let mut plans = BTreeMap::new();
        for p in ps.plans {
            plans.insert(p.plan_id.clone(), p);
        }
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.plans = plans;
        st.runs = ps.runs;
        st.failures = ps.failures;
        Ok(())
    }
}

/// Strictly rejects any attempt to automatically reclassify an enumerated
/// inventory obligation as a sampled check (R09).
pub fn check_reclassification(
    enumerated_ids: &[String],
    sampled_ids: &[String],
) -> Result<(), OathError> {
    let mut enum_set: BTreeMap<String, &str> = BTreeMap::new();
    for id in enumerated_ids {
        let norm = id.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "empty ID in enumerated_ids",
                false,
            ));
        }
        enum_set.insert(norm, id.as_str());
    }
    let mut conflicts = Vec::new();
    for id in sampled_ids {
        let norm = id.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "empty ID in sampled_ids",
                false,
            ));
        }
        if let Some(&orig) = enum_set.get(&norm) {
            conflicts.push(orig.to_string());
        }
    }
    if !conflicts.is_empty() {
        conflicts.sort();
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            format!(
                "cannot auto-reclassify enumerated obligation(s) as sampled checks: {conflicts:?}"
            ),
            false,
        ));
    }
    Ok(())
}

fn validate_sample_plan(plan: &mut SamplePlan) -> Result<(), OathError> {
    plan.schema_version = plan.schema_version.trim().to_string();
    if plan.schema_version.is_empty() {
        plan.schema_version = SCHEMA_VERSION_SAMPLE_PLAN.to_string();
    }
    if plan.schema_version != SCHEMA_VERSION_SAMPLE_PLAN {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid sample plan schema_version {:?}", plan.schema_version),
            false,
        ));
    }
    plan.plan_id = plan.plan_id.trim().to_string();
    plan.generator_id = plan.generator_id.trim().to_string();
    plan.generator_version = plan.generator_version.trim().to_string();
    plan.distribution = plan.distribution.trim().to_string();
    plan.domain = plan.domain.trim().to_string();
    plan.seed_policy = plan.seed_policy.trim().to_ascii_lowercase();
    plan.locked_seed = plan.locked_seed.trim().to_string();
    plan.draw_rule = plan.draw_rule.trim().to_string();
    plan.effective_inputs_digest = plan.effective_inputs_digest.trim().to_string();

    for (name, val) in [
        ("plan_id", plan.plan_id.as_str()),
        ("generator_id", plan.generator_id.as_str()),
        ("generator_version", plan.generator_version.as_str()),
        ("distribution", plan.distribution.as_str()),
        ("domain", plan.domain.as_str()),
        ("seed_policy", plan.seed_policy.as_str()),
        ("locked_seed", plan.locked_seed.as_str()),
        ("draw_rule", plan.draw_rule.as_str()),
    ] {
        if val.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("sample plan missing required field {name:?}"),
                false,
            ));
        }
    }
    if !is_allowed_seed_policy(&plan.seed_policy) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid seed_policy {:?}", plan.seed_policy),
            false,
        ));
    }
    if plan.min_samples.0 == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "sample plan min_samples must be > 0",
            false,
        ));
    }
    if plan.min_bound.0 == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "sample plan min_bound must be > 0",
            false,
        ));
    }
    if !is_lower_hex_64(&plan.effective_inputs_digest) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "sample plan effective_inputs_digest must be a 64-hex sha256 digest",
            false,
        ));
    }
    Ok(())
}

fn canonical_plan_digest(plan: &SamplePlan) -> Result<String, OathError> {
    let mut norm = plan.clone();
    norm.plan_digest.clear();
    norm.locked_at = DateTime::<Utc>::from_timestamp(0, 0).expect("unix epoch");
    let (_, digest) = canonical_json_and_sha256(&norm)?;
    Ok(digest)
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn persist_sample_store(
    path: &Path,
    plans: &BTreeMap<String, SamplePlan>,
    runs: &[SampleRun],
    failures: &[FailureRecord],
) -> Result<(), OathError> {
    reject_symlink(path)?;
    let ps = PersistedSampleStore {
        schema_version: SCHEMA_VERSION_SAMPLE_STORE.to_string(),
        plans: plans.values().cloned().collect(),
        runs: runs.to_vec(),
        failures: failures.to_vec(),
    };
    let data = serde_json::to_vec_pretty(&ps).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("marshal sample store: {e}"),
            true,
        )
    })?;
    write_file_atomic(path, &data, 0o600).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("write sample store: {e}"),
            true,
        )
    })
}

fn reject_symlink(path: &Path) -> Result<(), OathError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("resolve cwd: {e}"),
                    true,
                )
            })?
            .join(path)
    };
    let abs = normalize_lexically(&abs);

    // Walk upward checking every existing component for symlinks, including
    // parent directories when the leaf file does not exist yet (P1-11).
    let mut cur: &Path = &abs;
    let mut deepest_existing: Option<PathBuf> = None;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ESCAPING_SYMLINK_OR_COLLISION,
                        format!("refusing symlinked path {cur:?}"),
                        false,
                    ));
                }
                if deepest_existing.is_none() {
                    deepest_existing = Some(cur.to_path_buf());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("lstat {cur:?}: {e}"),
                    true,
                ));
            }
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    if let Some(existing) = deepest_existing {
        let resolved = fs::canonicalize(&existing).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("canonicalize {existing:?}: {e}"),
                true,
            )
        })?;
        if resolved != existing {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("path {existing:?} resolves unexpectedly via symlink to {resolved:?}"),
                false,
            ));
        }
    }
    Ok(())
}

fn normalize_lexically(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(all(any(target_os = "linux", target_os = "android"), target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_arch = "aarch64")
))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
const O_NOFOLLOW: i32 = 0;

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn lock_file_exclusive(lock_path: &Path) -> Result<FileLockGuard, OathError> {
    lock_file_mode(lock_path, true)
}

fn lock_file_shared(lock_path: &Path) -> Result<FileLockGuard, OathError> {
    lock_file_mode(lock_path, false)
}

fn lock_file_mode(lock_path: &Path, exclusive: bool) -> Result<FileLockGuard, OathError> {
    reject_symlink(lock_path)?;
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create lock dir {parent:?}: {e}"),
                true,
            )
        })?;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    let file = opts.open(lock_path).map_err(|e| {
        if is_eloop(&e) {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlinked lock file {lock_path:?}"),
                false,
            )
        } else {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("open lock file {lock_path:?}: {e}"),
                true,
            )
        }
    })?;
    let lock_res = if exclusive {
        file.lock()
    } else {
        file.lock_shared()
    };
    lock_res.map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("flock {lock_path:?}: {e}"),
            true,
        )
    })?;
    Ok(FileLockGuard { file })
}

fn is_eloop(err: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return err.raw_os_error() == Some(40);
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    return err.raw_os_error() == Some(62);
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn write_file_atomic(path: &Path, data: &[u8], perm: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut attempt = 0u32;
    let (mut tmp, tmp_path) = loop {
        let candidate = dir.join(format!(".oath-sampled-{pid}-{nanos}-{attempt}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(perm).custom_flags(O_NOFOLLOW);
        }
        match opts.open(&candidate) {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    };

    let res = (|| -> io::Result<()> {
        tmp.write_all(data)?;
        tmp.sync_all()?;
        drop(tmp);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(perm))?;
        }
        fs::rename(&tmp_path, path)?;
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};
    use oath_core::jcs::sha256_hex;
    use std::sync::Arc;
    use std::thread;

    fn make_plan(
        plan_id: &str,
        seed: &str,
        min_samples: u64,
        min_bound: u64,
        eff_digest: &str,
    ) -> SamplePlan {
        SamplePlan {
            schema_version: SCHEMA_VERSION_SAMPLE_PLAN.to_string(),
            plan_id: plan_id.to_string(),
            generator_id: "gen.sort_props".to_string(),
            generator_version: "1.2.0".to_string(),
            distribution: "uniform_int_slices".to_string(),
            domain: "len in [0,64], elem in [-1000,1000]".to_string(),
            min_samples: Counter(min_samples),
            min_bound: Counter(min_bound),
            seed_policy: "preallocated".to_string(),
            locked_seed: seed.to_string(),
            draw_rule: "chacha8_counter_from_locked_seed".to_string(),
            effective_inputs_digest: eff_digest.to_string(),
            locked_at: Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap(),
            plan_digest: String::new(),
        }
    }

    #[test]
    fn lock_persist_and_record_run() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("sampled.json");
        let st = SampleStore::open(Some(&store_path)).unwrap();

        let eff = sha256_hex(b"inputs-v1");
        let plan = make_plan("plan-1", "seed-locked-1", 4, 64, &eff);
        let locked = st.lock_plan_before_launch(plan.clone()).unwrap();
        assert!(!locked.plan_digest.is_empty());

        // Idempotent re-lock succeeds.
        assert!(st.lock_plan_before_launch(plan.clone()).is_ok());

        // Post-hoc seed change rejected.
        let mut bad_seed = plan.clone();
        bad_seed.locked_seed = "seed-posthoc".into();
        assert!(st.lock_plan_before_launch(bad_seed).is_err());

        // Wrong seed run rejected.
        assert!(
            st.record_run(
                "plan-1",
                SampleRun {
                    run_id: "r-bad-seed".into(),
                    shard_id: "0".into(),
                    seed: "wrong-seed".into(),
                    draws: vec!["d1".into(), "d2".into(), "d3".into(), "d4".into()],
                    actual_samples: Counter(4),
                    actual_bound: Counter(64),
                    passed: true,
                    ..Default::default()
                },
            )
            .1
            .is_some()
        );

        // Reduced sample count rejected.
        assert!(
            st.record_run(
                "plan-1",
                SampleRun {
                    run_id: "r-low-samples".into(),
                    shard_id: "0".into(),
                    seed: "seed-locked-1".into(),
                    draws: vec!["d1".into(), "d2".into()],
                    actual_samples: Counter(2),
                    actual_bound: Counter(64),
                    passed: true,
                    ..Default::default()
                },
            )
            .1
            .is_some()
        );

        // Valid run succeeds.
        let (out, err) = st.record_run(
            "plan-1",
            SampleRun {
                run_id: "r-ok".into(),
                shard_id: "0".into(),
                seed: "seed-locked-1".into(),
                draws: vec!["d1".into(), "d2".into(), "d3".into(), "d4".into()],
                actual_samples: Counter(4),
                actual_bound: Counter(64),
                passed: true,
                ..Default::default()
            },
        );
        assert!(err.is_none() && out.accepted);

        // Reopen store from disk (strict JSON decode check).
        let st2 = SampleStore::open(Some(&store_path)).unwrap();
        let weak = make_plan("plan-2", "seed-2", 2, 64, &eff);
        assert!(st2.lock_plan_before_launch(weak).is_err());

        let weak_bound = make_plan("plan-3", "seed-3", 4, 32, &eff);
        assert!(st2.lock_plan_before_launch(weak_bound).is_err());

        let mut weak_domain = make_plan("plan-4", "seed-4", 4, 64, &eff);
        weak_domain.domain = "len in [0,4]".into();
        assert!(st2.lock_plan_before_launch(weak_domain).is_err());
    }

    #[test]
    fn persistent_failure_across_seed_and_shards() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("sampled.json");
        let st = SampleStore::open(Some(&store_path)).unwrap();

        let eff = sha256_hex(b"inputs-same-bug");
        st.lock_plan_before_launch(make_plan("plan-a", "seed-a", 3, 32, &eff))
            .unwrap();

        let (out, err) = st.record_run(
            "plan-a",
            SampleRun {
                run_id: "r-fail".into(),
                shard_id: "shard-0".into(),
                seed: "seed-a".into(),
                draws: vec!["[]".into(), "[2,1]".into(), "[1,1]".into()],
                actual_samples: Counter(3),
                actual_bound: Counter(32),
                candidate_commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                candidate_rejected: true,
                passed: false,
                counterexample: "[2, 1, 2] -> lost duplicate".into(),
                failure_reason: "multiset_mismatch".into(),
                executed_at: Some(Utc.with_ymd_and_hms(2027, 1, 1, 1, 0, 0).unwrap()),
                ..Default::default()
            },
        );
        assert!(err.is_some() && !out.accepted);
        let rf = out.recorded_failure.expect("recorded failure");
        assert!(rf.candidate_rejected && rf.audit_record.is_some());

        // Reopen and attempt fresh passing run with NEW plan, NEW seed, NEW timestamp, DIFFERENT shard.
        let st2 = SampleStore::open(Some(&store_path)).unwrap();
        st2.lock_plan_before_launch(make_plan("plan-b", "seed-b-fresh", 3, 32, &eff))
            .unwrap();
        let (out2, err2) = st2.record_run(
            "plan-b",
            SampleRun {
                run_id: "r-pass-new-seed".into(),
                shard_id: "shard-9".into(),
                seed: "seed-b-fresh".into(),
                draws: vec!["[1]".into(), "[2]".into(), "[3]".into()],
                actual_samples: Counter(3),
                actual_bound: Counter(32),
                candidate_commit: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                passed: true,
                executed_at: Some(Utc.with_ymd_and_hms(2027, 1, 2, 0, 0, 0).unwrap()),
                ..Default::default()
            },
        );
        assert!(
            err2.is_some()
                && !out2.accepted
                && out2.blocked_by_prior_failure
                && out2.prior_failures.len() == 1
        );

        let fails = st2.failures_for("gen.sort_props", &eff);
        assert_eq!(fails.len(), 1);
        assert_eq!(fails[0].counterexample, "[2, 1, 2] -> lost duplicate");
    }

    #[test]
    fn rejects_unlocked_run_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let st = SampleStore::open(Some(dir.path().join("store.json"))).unwrap();
        assert!(
            st.record_run(
                "never-locked",
                SampleRun {
                    run_id: "r1".into(),
                    passed: true,
                    ..Default::default()
                },
            )
            .1
            .is_some()
        );

        #[cfg(unix)]
        {
            let target = dir.path().join("real.json");
            fs::write(&target, b"{}").unwrap();
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(SampleStore::open(Some(&link)).is_err());

            let lock_link = dir.path().join("ok.json.lock");
            std::os::unix::fs::symlink(&target, &lock_link).unwrap();
            assert!(SampleStore::open(Some(dir.path().join("ok.json"))).is_err());
        }
    }

    #[test]
    fn check_reclassification_works() {
        assert!(
            check_reclassification(
                &["case.enum.1".into(), "case.enum.2".into()],
                &["prop.sample.1".into()],
            )
            .is_ok()
        );
        let err = check_reclassification(
            &["TestSort/Empty".into(), "TestSort/Dups".into()],
            &[" testsort/dups ".into()],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OathError::Gate {
                reason_code: REASON_ASSURANCE_DOWNGRADE,
                ..
            }
        ));
    }

    #[test]
    fn concurrent_access() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("concurrent.json");
        let st = Arc::new(SampleStore::open(Some(&store_path)).unwrap());
        let eff = sha256_hex(b"concurrent-inputs");
        st.lock_plan_before_launch(make_plan("plan-c", "seed-c", 1, 10, &eff))
            .unwrap();

        let mut handles = Vec::new();
        for idx in 0..8 {
            let st = Arc::clone(&st);
            handles.push(thread::spawn(move || {
                let (out, err) = st.record_run(
                    "plan-c",
                    SampleRun {
                        run_id: format!("run-{idx}"),
                        shard_id: format!("s-{idx}"),
                        seed: "seed-c".into(),
                        draws: vec!["x".into()],
                        actual_samples: Counter(1),
                        actual_bound: Counter(10),
                        passed: true,
                        ..Default::default()
                    },
                );
                assert!(err.is_none() && out.accepted, "run-{idx} failed: {err:?}");
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn p0_23_normalization_and_immutability() {
        let dir = tempfile::tempdir().unwrap();
        let st = SampleStore::open(Some(dir.path().join("norm.json"))).unwrap();
        let eff = sha256_hex(b"inputs-norm");
        let plan = make_plan("plan-1", "seed-1", 4, 32, &eff);
        st.lock_plan_before_launch(plan.clone()).unwrap();

        let mut ws_weak = make_plan("plan-ws-weak", "seed-2", 2, 32, &eff);
        ws_weak.generator_id = "gen.sort_props ".into();
        assert!(st.lock_plan_before_launch(ws_weak).is_err());

        assert!(
            st.record_run(
                "plan-1",
                SampleRun {
                    run_id: "r-fail-canon".into(),
                    shard_id: "0".into(),
                    seed: "seed-1".into(),
                    draws: vec!["a".into(), "b".into(), "c".into(), "d".into()],
                    actual_samples: Counter(4),
                    actual_bound: Counter(32),
                    passed: false,
                    failure_reason: "bug".into(),
                    executed_at: Some(plan.locked_at + Duration::minutes(1)),
                    ..Default::default()
                },
            )
            .1
            .is_some()
        );

        let mut ws_plan = make_plan("plan-ws-ok", "seed-ws", 4, 32, &eff);
        ws_plan.generator_id = "gen.sort_props ".into();
        ws_plan.locked_at = plan.locked_at + Duration::minutes(2);
        st.lock_plan_before_launch(ws_plan.clone()).unwrap();
        let (out, err) = st.record_run(
            "plan-ws-ok",
            SampleRun {
                run_id: "r-ws-pass".into(),
                shard_id: "1".into(),
                seed: "seed-ws".into(),
                draws: vec!["1".into(), "2".into(), "3".into(), "4".into()],
                actual_samples: Counter(4),
                actual_bound: Counter(32),
                passed: true,
                executed_at: Some(ws_plan.locked_at + Duration::minutes(1)),
                ..Default::default()
            },
        );
        assert!(err.is_some() && out.blocked_by_prior_failure);

        for (name, field) in [
            ("distribution", 0),
            ("draw_rule", 1),
            ("seed_policy", 2),
        ] {
            let mut p = make_plan(&format!("plan-mut-{name}"), "seed-mut", 4, 32, &eff);
            match field {
                0 => p.distribution = "constant_empty".into(),
                1 => p.draw_rule = "fixed_zero".into(),
                _ => p.seed_policy = "fixed".into(),
            }
            assert!(
                st.lock_plan_before_launch(p).is_err(),
                "expected mutable {name} rejected"
            );
        }

        // Pre-lock executed_at rejected.
        assert!(
            st.record_run(
                "plan-1",
                SampleRun {
                    run_id: "r-prelock".into(),
                    shard_id: "0".into(),
                    seed: "seed-1".into(),
                    draws: vec!["a".into(), "b".into(), "c".into(), "d".into()],
                    actual_samples: Counter(4),
                    actual_bound: Counter(32),
                    passed: true,
                    executed_at: Some(plan.locked_at - Duration::seconds(1)),
                    ..Default::default()
                },
            )
            .1
            .is_some()
        );

        // Duplicate run_id rejected.
        assert!(
            st.record_run(
                "plan-1",
                SampleRun {
                    run_id: "r-fail-canon".into(),
                    shard_id: "0".into(),
                    seed: "seed-1".into(),
                    draws: vec!["a".into(), "b".into(), "c".into(), "d".into()],
                    actual_samples: Counter(4),
                    actual_bound: Counter(32),
                    passed: true,
                    executed_at: Some(plan.locked_at + Duration::minutes(3)),
                    ..Default::default()
                },
            )
            .1
            .is_some()
        );
    }

    #[test]
    fn p1_11_hardening() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            let real_dir = dir.path().join("real");
            fs::create_dir_all(&real_dir).unwrap();
            let sym_parent = dir.path().join("sym_parent");
            std::os::unix::fs::symlink(&real_dir, &sym_parent).unwrap();
            assert!(SampleStore::open(Some(sym_parent.join("new_store.json"))).is_err());
        }

        let bad_schema = dir.path().join("bad_schema.json");
        fs::write(
            &bad_schema,
            br#"{"schema_version":"","plans":[],"runs":[],"failures":[]}"#,
        )
        .unwrap();
        assert!(SampleStore::open(Some(&bad_schema)).is_err());

        let store_path = dir.path().join("shared.json");
        let s1 = SampleStore::open(Some(&store_path)).unwrap();
        let s2 = SampleStore::open(Some(&store_path)).unwrap();
        let eff = sha256_hex(b"cross-proc");
        let plan = make_plan("plan-x", "seed-x", 2, 10, &eff);
        s1.lock_plan_before_launch(plan.clone()).unwrap();
        assert!(
            s1.record_run(
                "plan-x",
                SampleRun {
                    run_id: "r-x-fail".into(),
                    shard_id: "0".into(),
                    seed: "seed-x".into(),
                    draws: vec!["a".into(), "b".into()],
                    actual_samples: Counter(2),
                    actual_bound: Counter(10),
                    passed: false,
                    failure_reason: "boom".into(),
                    executed_at: Some(plan.locked_at + Duration::minutes(1)),
                    ..Default::default()
                },
            )
            .1
            .is_some()
        );
        let fails = s2.failures_for("gen.sort_props", &eff);
        assert_eq!(fails.len(), 1);
        assert_eq!(fails[0].run_id, "r-x-fail");
    }
}
