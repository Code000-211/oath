//! Phase 4 multi-group partial retry orchestration within shared global budgets (R34).

use crate::scheduler::{AttemptState, GroupKey, GroupScheduler};
use oath_core::types::{
    DomainVerdict, GateStatus, NullableError, OathError, ObservedCase, RunResult,
    REASON_AUTHORITATIVE_CONFLICT, REASON_DUPLICATE_TERMINAL_EVENT, REASON_INCOMPLETE_EXECUTION,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_REQUIRED_CASE_FAILED,
    REASON_ZERO_TEST_SUITE,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;

/// Finite non-zero default when callers omit `MultiGroupConfig::global_worker_budget`.
pub const DEFAULT_GLOBAL_WORKER_BUDGET: usize = 1024;

/// Declares one independent execution group for R34.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndependentGroup {
    pub id: String,
    pub profile: String,
    pub purpose: String,
    pub effective_input_digest: String,
    pub subject_ids: Vec<String>,
    pub dependencies: Vec<String>,
}

/// Preserves the complete, closed record of one whole-group attempt.
#[derive(Debug, Clone)]
pub struct AttemptRecord {
    pub run_id: String,
    pub attempt_number: usize,
    pub state: AttemptState,
    pub infra_fault: bool,
    pub infra_fault_reason: String,
    pub domain_verdict: DomainVerdict,
    pub observed_cases: Vec<ObservedCase>,
    pub execution_error: NullableError,
}

/// Summarizes the authoritative execution outcome for one group.
/// Partial results are NEVER stitched across attempts: `observed_cases` always comes
/// strictly from `final_attempt`.
#[derive(Debug, Clone)]
pub struct GroupExecOutcome {
    pub group_id: String,
    pub attempt_count: usize,
    pub attempts: Vec<AttemptRecord>,
    pub final_attempt: Option<AttemptRecord>,
    pub status: GateStatus,
    pub reason_code: String,
    pub domain_verdict: DomainVerdict,
    pub observed_cases: Vec<ObservedCase>,
    pub execution_error: NullableError,
    pub retried: bool,
}

/// Configures shared global budgets for `MultiGroupExecutor`.
#[derive(Debug, Clone, Default)]
pub struct MultiGroupConfig {
    pub project_id: String,
    pub max_workers: usize,
    pub max_total_infra_retries: usize,
    pub max_retries_per_group: usize,
    pub global_worker_budget: isize,
    pub persist_path: Option<PathBuf>,
}

/// Aggregates outcomes across all predeclared independent groups.
#[derive(Debug, Clone)]
pub struct MultiGroupReport {
    pub groups: BTreeMap<String, GroupExecOutcome>,
    pub retained_groups: Vec<String>,
    pub retried_groups: Vec<String>,
    pub failed_groups: Vec<String>,
    pub inconclusive_groups: Vec<String>,
    pub total_infra_retries_used: usize,
    pub total_attempts_executed: usize,
    pub all_passed: bool,
    pub status: GateStatus,
    pub reason_code: String,
}

/// Orchestrates N predeclared independent groups within one shared global resource budget (R34).
pub struct MultiGroupExecutor {
    cfg: MultiGroupConfig,
    scheduler: GroupScheduler,
}

struct Semaphore {
    state: Mutex<usize>,
    cvar: Condvar,
}

impl Semaphore {
    fn new(permits: usize) -> Self {
        Self {
            state: Mutex::new(permits),
            cvar: Condvar::new(),
        }
    }

    fn acquire(&self, cancelled: &AtomicBool) -> bool {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if cancelled.load(Ordering::SeqCst) {
                return false;
            }
            if *avail > 0 {
                *avail -= 1;
                return true;
            }
            avail = self.cvar.wait(avail).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn release(&self) {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *avail += 1;
        self.cvar.notify_one();
    }
}

struct PermitGuard<'a>(&'a Semaphore);

impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl MultiGroupExecutor {
    /// Constructs a `MultiGroupExecutor` backed by `GroupScheduler` (persistent when
    /// `cfg.persist_path` is set).
    pub fn new(mut cfg: MultiGroupConfig) -> Result<Self, OathError> {
        if cfg.project_id.is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "project_id is required for MultiGroupExecutor",
                false,
            ));
        }
        if cfg.max_workers < 1 {
            cfg.max_workers = 1;
        }
        if cfg.global_worker_budget < 0 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "global_worker_budget must not be negative",
                false,
            ));
        }
        if cfg.global_worker_budget == 0 {
            cfg.global_worker_budget = DEFAULT_GLOBAL_WORKER_BUDGET as isize;
        }

        let per_group = if cfg.max_retries_per_group == 0 {
            cfg.max_total_infra_retries
        } else {
            cfg.max_retries_per_group
        };
        let scheduler = match &cfg.persist_path {
            Some(path) if !path.as_os_str().is_empty() => {
                GroupScheduler::new_persistent(path, per_group, cfg.global_worker_budget as usize)?
            }
            _ => GroupScheduler::new(per_group, cfg.global_worker_budget as usize),
        };
        Ok(Self { cfg, scheduler })
    }

    /// Executes every predeclared group concurrently within `cfg.max_workers`.
    pub fn run<F>(
        &self,
        groups: &[IndependentGroup],
        runner_fn: F,
    ) -> Result<MultiGroupReport, OathError>
    where
        F: Fn(&IndependentGroup, &str, usize) -> Result<Option<RunResult>, OathError> + Sync,
    {
        let never_cancelled = AtomicBool::new(false);
        self.run_with_cancel(&never_cancelled, groups, runner_fn)
    }

    /// Executes every predeclared group concurrently with cooperative cancellation.
    ///
    /// When a group encounters a proven transient infrastructure fault, that failed
    /// attempt is closed and preserved, and ONLY that group is repeated in full
    /// (never stitching partial results across attempts) within `cfg.max_total_infra_retries`.
    /// Genuine domain failures are NEVER retried and remain binding.
    /// Duplicate requests observe the recorded authoritative outcome WITHOUT re-executing `runner_fn`.
    pub fn run_with_cancel<F>(
        &self,
        cancelled: &AtomicBool,
        groups: &[IndependentGroup],
        runner_fn: F,
    ) -> Result<MultiGroupReport, OathError>
    where
        F: Fn(&IndependentGroup, &str, usize) -> Result<Option<RunResult>, OathError> + Sync,
    {
        if groups.is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_ZERO_TEST_SUITE,
                "at least one independent group is required",
                false,
            ));
        }
        let mut seen = BTreeSet::new();
        for g in groups {
            if g.id.is_empty() || g.effective_input_digest.is_empty() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    "every independent group requires non-empty id and effective_input_digest",
                    false,
                ));
            }
            if !seen.insert(g.id.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_DUPLICATE_TERMINAL_EVENT,
                    format!("duplicate independent group ID {:?}", g.id),
                    false,
                ));
            }
        }

        let per_group_max = if self.cfg.max_retries_per_group == 0 {
            self.cfg.max_total_infra_retries
        } else {
            self.cfg.max_retries_per_group
        };
        let sem = Semaphore::new(self.cfg.max_workers);
        let global_retries = AtomicU64::new(0);
        let total_attempts = AtomicU64::new(0);
        let outcomes = Mutex::new(BTreeMap::new());

        thread::scope(|scope| {
            for g in groups {
                let sem_ref = &sem;
                let retries_ref = &global_retries;
                let attempts_ref = &total_attempts;
                let outcomes_ref = &outcomes;
                let fn_ref = &runner_fn;
                scope.spawn(move || {
                    let outcome = self.run_one_group(
                        cancelled,
                        g,
                        sem_ref,
                        per_group_max,
                        retries_ref,
                        attempts_ref,
                        fn_ref,
                    );
                    outcomes_ref
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(g.id.clone(), outcome);
                });
            }
        });

        let outcomes = outcomes
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
        let mut report = MultiGroupReport {
            groups: BTreeMap::new(),
            retained_groups: Vec::new(),
            retried_groups: Vec::new(),
            failed_groups: Vec::new(),
            inconclusive_groups: Vec::new(),
            total_infra_retries_used: global_retries.load(Ordering::SeqCst) as usize,
            total_attempts_executed: total_attempts.load(Ordering::SeqCst) as usize,
            all_passed: true,
            status: GateStatus::Eligible,
            reason_code: REASON_OK.to_string(),
        };

        for (id, oc) in &outcomes {
            if oc.retried {
                report.retried_groups.push(id.clone());
            }
            match oc.status {
                GateStatus::Eligible => {
                    if !oc.retried {
                        report.retained_groups.push(id.clone());
                    }
                }
                GateStatus::Failed => {
                    report.all_passed = false;
                    report.failed_groups.push(id.clone());
                }
                _ => {
                    report.all_passed = false;
                    report.inconclusive_groups.push(id.clone());
                }
            }
        }

        if !report.failed_groups.is_empty() {
            report.status = GateStatus::Failed;
            report.reason_code = REASON_REQUIRED_CASE_FAILED.to_string();
        } else if !report.inconclusive_groups.is_empty() {
            report.status = GateStatus::Inconclusive;
            report.reason_code = REASON_INFRA_FAULT.to_string();
            for id in &report.inconclusive_groups {
                if let Some(oc) = outcomes.get(id)
                    && !oc.reason_code.is_empty()
                {
                    report.reason_code = oc.reason_code.clone();
                    break;
                }
            }
        }

        report.groups = outcomes;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_one_group<F>(
        &self,
        cancelled: &AtomicBool,
        g: &IndependentGroup,
        sem: &Semaphore,
        per_group_max: usize,
        global_retries: &AtomicU64,
        total_attempts: &AtomicU64,
        runner_fn: &F,
    ) -> GroupExecOutcome
    where
        F: Fn(&IndependentGroup, &str, usize) -> Result<Option<RunResult>, OathError>,
    {
        let key = GroupKey {
            project_id: self.cfg.project_id.clone(),
            effective_input_digest: g.effective_input_digest.clone(),
            profile: g.profile.clone(),
            purpose: g.purpose.clone(),
            group: g.id.clone(),
        };
        let mut out = GroupExecOutcome {
            group_id: g.id.clone(),
            attempt_count: 0,
            attempts: Vec::new(),
            final_attempt: None,
            status: GateStatus::Inconclusive,
            reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
            domain_verdict: DomainVerdict::Unknown,
            observed_cases: Vec::new(),
            execution_error: NullableError::some("not_executed"),
            retried: false,
        };

        let mut attempt_num = 1usize;
        let mut run_id = format!("{}-a{attempt_num}", g.id);
        let (planned_run_id, dup) =
            match self
                .scheduler
                .plan(key.clone(), &run_id, "multi-group-executor")
            {
                Ok(pair) => pair,
                Err(err) => {
                    let (status, reason, _) =
                        err.gate_details(GateStatus::Failed, REASON_REQUIRED_CASE_FAILED);
                    out.status = status;
                    out.reason_code = reason.to_string();
                    out.execution_error = NullableError::some(err.to_string());
                    return out;
                }
            };
        // Duplicate request: observe the registered/authoritative outcome WITHOUT re-executing runner_fn.
        if dup {
            return self.observe_existing_outcome(&key, &g.id, &planned_run_id);
        }

        let mut retries_used = 0usize;
        loop {
            if !sem.acquire(cancelled) {
                out.status = GateStatus::Inconclusive;
                out.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
                out.execution_error = NullableError::some("context_cancelled");
                return out;
            }

            total_attempts.fetch_add(1, Ordering::SeqCst);
            let run_outcome = {
                let _permit = PermitGuard(sem);
                runner_fn(g, &run_id, attempt_num)
            };

            let mut res = match run_outcome {
                Ok(Some(r)) => r,
                Ok(None) => default_run_result(&run_id, "nil_run_result"),
                Err(err) => default_run_result(&run_id, &err.to_string()),
            };
            res.run_id = run_id.clone();

            if let Err(err) = self.scheduler.complete_attempt(&key, &run_id, &res) {
                let (status, reason, _) =
                    err.gate_details(GateStatus::Inconclusive, REASON_AUTHORITATIVE_CONFLICT);
                out.status = status;
                out.reason_code = reason.to_string();
                out.domain_verdict = DomainVerdict::Unknown;
                out.observed_cases.clear();
                out.execution_error = NullableError::some(err.to_string());
                return out;
            }

            let snap = self.scheduler.snapshot(&key);
            let mut state = AttemptState::Inconclusive;
            let mut auth_res = res.clone();
            if let Some(snap) = snap
                && let Some(a) = snap.attempts.iter().find(|a| a.run_id == run_id)
            {
                state = a.state;
                if let Some(r) = &a.result {
                    auth_res = r.clone();
                }
            }

            let rec = AttemptRecord {
                run_id: run_id.clone(),
                attempt_number: attempt_num,
                state,
                infra_fault: auth_res.infra_fault,
                infra_fault_reason: auth_res.infra_fault_reason.clone(),
                domain_verdict: auth_res.domain_verdict,
                observed_cases: auth_res.observed_cases.clone(),
                execution_error: auth_res.execution_error.clone(),
            };
            out.attempts.push(rec.clone());
            out.attempt_count = out.attempts.len();
            out.final_attempt = Some(rec);
            out.domain_verdict = auth_res.domain_verdict;
            // NEVER stitch partial results across attempts.
            out.observed_cases = auth_res.observed_cases;
            out.execution_error = auth_res.execution_error;

            match state {
                AttemptState::Succeeded => {
                    out.status = GateStatus::Eligible;
                    out.reason_code = REASON_OK.to_string();
                    return out;
                }
                AttemptState::DomainFailed => {
                    // Genuine domain failures are NEVER retried as infrastructure faults.
                    out.status = GateStatus::Failed;
                    out.reason_code = REASON_REQUIRED_CASE_FAILED.to_string();
                    return out;
                }
                AttemptState::InfraFailed => {
                    if retries_used >= per_group_max
                        || !reserve_global_retry(
                            global_retries,
                            self.cfg.max_total_infra_retries as u64,
                        )
                    {
                        out.status = GateStatus::Inconclusive;
                        out.reason_code = REASON_INFRA_FAULT.to_string();
                        return out;
                    }
                    let next_attempt = attempt_num + 1;
                    let next_run_id = format!("{}-a{next_attempt}", g.id);
                    if self
                        .scheduler
                        .retry_infra_fault(&key, &run_id, &next_run_id, "multi-group-executor")
                        .is_err()
                    {
                        global_retries.fetch_sub(1, Ordering::SeqCst);
                        out.status = GateStatus::Inconclusive;
                        out.reason_code = REASON_INFRA_FAULT.to_string();
                        return out;
                    }
                    if let Some(last) = out.attempts.last_mut() {
                        last.state = AttemptState::Superseded;
                    }
                    out.retried = true;
                    retries_used += 1;
                    attempt_num = next_attempt;
                    run_id = next_run_id;
                }
                _ => {
                    // Timeouts and unknown/incomplete executions are never retried as infra faults.
                    out.status = GateStatus::Inconclusive;
                    out.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
                    return out;
                }
            }
        }
    }

    fn observe_existing_outcome(
        &self,
        key: &GroupKey,
        group_id: &str,
        planned_run_id: &str,
    ) -> GroupExecOutcome {
        let mut out = GroupExecOutcome {
            group_id: group_id.to_string(),
            attempt_count: 0,
            attempts: Vec::new(),
            final_attempt: None,
            status: GateStatus::Inconclusive,
            reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
            domain_verdict: DomainVerdict::Unknown,
            observed_cases: Vec::new(),
            execution_error: NullableError::some("duplicate_observed"),
            retried: false,
        };
        let Some(snap) = self.scheduler.snapshot(key) else {
            return out;
        };

        for a in &snap.attempts {
            let mut rec = AttemptRecord {
                run_id: a.run_id.clone(),
                attempt_number: a.attempt_number,
                state: a.state,
                infra_fault: false,
                infra_fault_reason: String::new(),
                domain_verdict: DomainVerdict::Unknown,
                observed_cases: Vec::new(),
                execution_error: NullableError::absent(),
            };
            if let Some(r) = &a.result {
                rec.infra_fault = r.infra_fault;
                rec.infra_fault_reason = r.infra_fault_reason.clone();
                rec.domain_verdict = r.domain_verdict;
                rec.observed_cases = r.observed_cases.clone();
                rec.execution_error = r.execution_error.clone();
            }
            out.attempts.push(rec);
        }
        out.attempt_count = out.attempts.len();
        if out.attempt_count > 1 {
            out.retried = true;
        }

        let target_idx = out
            .attempts
            .iter()
            .position(|a| a.run_id == planned_run_id)
            .or_else(|| {
                if !snap.active_run_id.is_empty() {
                    out.attempts
                        .iter()
                        .position(|a| a.run_id == snap.active_run_id)
                } else {
                    None
                }
            });
        let Some(idx) = target_idx else {
            return out;
        };
        let target = out.attempts[idx].clone();
        out.domain_verdict = target.domain_verdict;
        out.observed_cases = target.observed_cases.clone();
        out.execution_error = target.execution_error.clone();
        let target_state = target.state;
        out.final_attempt = Some(target);

        let (status, reason) = match target_state {
            AttemptState::Succeeded => (GateStatus::Eligible, REASON_OK),
            AttemptState::DomainFailed => (GateStatus::Failed, REASON_REQUIRED_CASE_FAILED),
            AttemptState::InfraFailed => (GateStatus::Inconclusive, REASON_INFRA_FAULT),
            AttemptState::FrozenConflict => {
                (GateStatus::Inconclusive, REASON_AUTHORITATIVE_CONFLICT)
            }
            _ => (GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION),
        };
        out.status = status;
        out.reason_code = reason.to_string();
        out
    }
}

fn default_run_result(run_id: &str, err_code: &str) -> RunResult {
    RunResult {
        run_id: run_id.to_string(),
        exit_code: 0,
        timed_out: false,
        stream_truncated: false,
        stream_closed_cleanly: false,
        infra_fault: false,
        infra_fault_reason: String::new(),
        environment_digest: String::new(),
        invocation_digest: String::new(),
        command_digest: String::new(),
        raw_stdout: Vec::new(),
        raw_stderr: Vec::new(),
        observed_cases: Vec::new(),
        case_claim_links: Vec::new(),
        unmapped_claims: Vec::new(),
        execution_error: NullableError::some(err_code),
        domain_verdict: DomainVerdict::Unknown,
    }
}

fn reserve_global_retry(counter: &AtomicU64, limit: u64) -> bool {
    loop {
        let cur = counter.load(Ordering::SeqCst);
        if cur >= limit {
            return false;
        }
        if counter
            .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::jcs::sha256_hex;
    use oath_core::types::{CaseOutcomeStatus, Counter};
    use tempfile::TempDir;

    fn make_case(id: &str, status: CaseOutcomeStatus) -> ObservedCase {
        ObservedCase {
            id: id.to_string(),
            package: String::new(),
            test: String::new(),
            leaf: String::new(),
            purpose: String::new(),
            status,
            duration_ms: Counter(0),
            terminal_count: Counter(1),
            platform: String::new(),
            independent: true,
            event_id: String::new(),
            diagnostic: String::new(),
        }
    }

    #[test]
    fn ten_groups_one_infra_fault() {
        let groups: Vec<IndependentGroup> = (0..10)
            .map(|i| IndependentGroup {
                id: format!("group-{i:02}"),
                profile: "go-default".into(),
                purpose: "ci-gate".into(),
                effective_input_digest: format!("digest-{i:02}"),
                subject_ids: vec![format!("pkg/{i:02}")],
                dependencies: Vec::new(),
            })
            .collect();

        let exec = MultiGroupExecutor::new(MultiGroupConfig {
            project_id: "proj-oath".into(),
            max_workers: 4,
            max_total_infra_retries: 2,
            ..MultiGroupConfig::default()
        })
        .unwrap();

        let calls = Mutex::new(BTreeMap::<String, usize>::new());
        let in_flight = AtomicU64::new(0);
        let max_seen = AtomicU64::new(0);

        let report = exec
            .run(&groups, |g, run_id, attempt| {
                let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(cur, Ordering::SeqCst);
                *calls.lock().unwrap().entry(g.id.clone()).or_default() += 1;

                let res = if g.id == "group-07" && attempt == 1 {
                    let mut r = default_run_result(run_id, "runner_evicted");
                    r.infra_fault = true;
                    r.infra_fault_reason = "transient_runner_eviction".into();
                    r.observed_cases =
                        vec![make_case("STITCHED_FROM_ATTEMPT_1", CaseOutcomeStatus::Pass)];
                    r
                } else {
                    let mut r = default_run_result(run_id, "unused");
                    r.stream_closed_cleanly = true;
                    r.domain_verdict = DomainVerdict::Pass;
                    r.execution_error = NullableError::null();
                    r.observed_cases = vec![
                        make_case(&format!("{}:full-case-1", g.id), CaseOutcomeStatus::Pass),
                        make_case(&format!("{}:full-case-2", g.id), CaseOutcomeStatus::Pass),
                    ];
                    r
                };
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Ok(Some(res))
            })
            .unwrap();

        assert!(report.all_passed && report.status == GateStatus::Eligible);
        assert!(max_seen.load(Ordering::SeqCst) <= 4);
        assert_eq!(report.total_infra_retries_used, 1);
        assert_eq!(report.total_attempts_executed, 11);
        assert_eq!(report.retained_groups.len(), 9);
        assert_eq!(report.retried_groups, vec!["group-07"]);

        let calls = calls.into_inner().unwrap();
        for i in 0..10 {
            let gid = format!("group-{i:02}");
            assert_eq!(calls[&gid], if gid == "group-07" { 2 } else { 1 });
        }

        let g7 = &report.groups["group-07"];
        assert_eq!(g7.attempt_count, 2);
        assert_eq!(g7.attempts[0].state, AttemptState::Superseded);
        assert_eq!(g7.attempts[1].state, AttemptState::Succeeded);
        assert!(!g7
            .observed_cases
            .iter()
            .any(|c| c.id == "STITCHED_FROM_ATTEMPT_1"));
        assert_eq!(g7.observed_cases.len(), 2);
    }

    #[test]
    fn duplicate_observes_recorded_without_reexecution() {
        let tmp = TempDir::new().unwrap();
        let persist_path = tmp.path().join("sched.json");
        let groups = vec![IndependentGroup {
            id: "g1".into(),
            profile: "go".into(),
            purpose: "ci".into(),
            effective_input_digest: sha256_hex(b"g1"),
            subject_ids: vec!["a".into()],
            dependencies: Vec::new(),
        }];

        let exec1 = MultiGroupExecutor::new(MultiGroupConfig {
            project_id: "proj-oath".into(),
            max_workers: 1,
            global_worker_budget: 5,
            persist_path: Some(persist_path.clone()),
            ..MultiGroupConfig::default()
        })
        .unwrap();
        let calls1 = AtomicU64::new(0);
        let rep1 = exec1
            .run(&groups, |_g, run_id, _a| {
                calls1.fetch_add(1, Ordering::SeqCst);
                let mut r = default_run_result(run_id, "unused");
                r.domain_verdict = DomainVerdict::Pass;
                r.execution_error = NullableError::null();
                r.observed_cases = vec![make_case("TestOnce", CaseOutcomeStatus::Pass)];
                Ok(Some(r))
            })
            .unwrap();
        assert_eq!(rep1.status, GateStatus::Eligible);
        assert_eq!(calls1.load(Ordering::SeqCst), 1);

        let exec2 = MultiGroupExecutor::new(MultiGroupConfig {
            project_id: "proj-oath".into(),
            max_workers: 1,
            global_worker_budget: 5,
            persist_path: Some(persist_path),
            ..MultiGroupConfig::default()
        })
        .unwrap();
        let calls2 = AtomicU64::new(0);
        let rep2 = exec2
            .run(&groups, |_g, run_id, _a| {
                calls2.fetch_add(1, Ordering::SeqCst);
                let mut r = default_run_result(run_id, "unused");
                r.domain_verdict = DomainVerdict::Fail;
                r.execution_error = NullableError::null();
                Ok(Some(r))
            })
            .unwrap();
        assert_eq!(calls2.load(Ordering::SeqCst), 0);
        assert_eq!(rep2.status, GateStatus::Eligible);
        assert_eq!(rep2.groups["g1"].domain_verdict, DomainVerdict::Pass);
    }

    #[test]
    fn global_worker_budget_and_never_retries_domain_failure() {
        assert!(MultiGroupExecutor::new(MultiGroupConfig {
            project_id: "p".into(),
            global_worker_budget: -1,
            ..MultiGroupConfig::default()
        })
        .is_err());

        let groups = vec![
            IndependentGroup {
                id: "g-pass".into(),
                profile: "go".into(),
                purpose: "ci".into(),
                effective_input_digest: "d-pass".into(),
                subject_ids: vec!["a".into()],
                dependencies: Vec::new(),
            },
            IndependentGroup {
                id: "g-fail".into(),
                profile: "go".into(),
                purpose: "ci".into(),
                effective_input_digest: "d-fail".into(),
                subject_ids: vec!["b".into()],
                dependencies: Vec::new(),
            },
            IndependentGroup {
                id: "g-timeout".into(),
                profile: "go".into(),
                purpose: "ci".into(),
                effective_input_digest: "d-to".into(),
                subject_ids: vec!["c".into()],
                dependencies: Vec::new(),
            },
        ];

        let exec = MultiGroupExecutor::new(MultiGroupConfig {
            project_id: "proj-oath".into(),
            max_workers: 3,
            max_total_infra_retries: 5,
            global_worker_budget: 10,
            ..MultiGroupConfig::default()
        })
        .unwrap();

        let report = exec
            .run(&groups, |g, run_id, _a| {
                let r = match g.id.as_str() {
                    "g-fail" => {
                        let mut r = default_run_result(run_id, "unused");
                        r.infra_fault = true; // DomainVerdict::Fail NEVER retries!
                        r.domain_verdict = DomainVerdict::Fail;
                        r.execution_error = NullableError::null();
                        r.observed_cases = vec![make_case("TestBad", CaseOutcomeStatus::Fail)];
                        r
                    }
                    "g-timeout" => {
                        let mut r = default_run_result(run_id, "timeout");
                        r.timed_out = true;
                        r.infra_fault = true; // Timeouts are NEVER relabeled as infra faults!
                        r.domain_verdict = DomainVerdict::Timeout;
                        r
                    }
                    _ => {
                        let mut r = default_run_result(run_id, "unused");
                        r.domain_verdict = DomainVerdict::Pass;
                        r.execution_error = NullableError::null();
                        r.observed_cases = vec![make_case("TestGood", CaseOutcomeStatus::Pass)];
                        r
                    }
                };
                Ok(Some(r))
            })
            .unwrap();

        assert_eq!(report.total_infra_retries_used, 0);
        assert_eq!(report.groups["g-fail"].attempt_count, 1);
        assert_eq!(report.groups["g-fail"].status, GateStatus::Failed);
        assert_eq!(report.groups["g-timeout"].attempt_count, 1);
        assert_eq!(report.groups["g-timeout"].status, GateStatus::Inconclusive);
    }
}
