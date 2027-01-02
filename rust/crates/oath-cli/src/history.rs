//! `oath history` — read-only inspection of durable R43 blocked GateEvaluation
//! history (`--binding-store`) and R44 persistent domain failures (`--scheduler-state`).

use crate::flags::FlagSet;
use crate::helpers::{emit_json, gate_err_details, log_diag, short_hex};
use oath_core::{
    safe_reason_code, DomainVerdict, ExitCode, GateEvaluation, GateStatus,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_POLICY_VIOLATION,
};
use oath_publish::load_binding_store_snapshot;
use oath_runner::scheduler::{load_scheduler_snapshot, AttemptState};
use serde::Serialize;
use std::io::Write;

const DEFAULT_HISTORY_LIMIT: i64 = 50;
const MAX_HISTORY_LIMIT: i64 = 1000;

#[derive(Debug, Serialize)]
struct HistoryPersistentFailure {
    project_id: String,
    effective_input_digest: String,
    originating_run_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related_run_ids: Vec<String>,
    #[serde(skip_serializing_if = "is_zero_i32")]
    digest_version: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    originating_commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    migrated_from_digest: String,
}

#[derive(Debug, Serialize)]
struct HistoryAttemptSummary {
    run_id: String,
    attempt_number: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    owner: String,
    state: AttemptState,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_verdict: Option<DomainVerdict>,
    #[serde(skip_serializing_if = "is_false")]
    timed_out: bool,
    #[serde(skip_serializing_if = "is_false")]
    infra_fault: bool,
}

#[derive(Debug, Serialize)]
struct HistorySchedulerGroup {
    project_id: String,
    effective_input_digest: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    profile: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    purpose: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    active_run_id: String,
    #[serde(skip_serializing_if = "is_false")]
    frozen: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    freeze_reason: String,
    #[serde(skip_serializing_if = "is_false")]
    persistent_domain_fail: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    authoritative_verdict: Option<DomainVerdict>,
    #[serde(skip_serializing_if = "is_zero_i32")]
    infra_retries_used: i32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attempts: Vec<HistoryAttemptSummary>,
}

#[derive(Debug, Serialize)]
struct HistorySummary {
    scope: &'static str,
    status: GateStatus,
    reason: String,
    total_evaluations: usize,
    returned: usize,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    evaluations: Vec<GateEvaluation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    persistent_failures: Vec<HistoryPersistentFailure>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scheduler_groups: Vec<HistorySchedulerGroup>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

pub fn cmd_history<W1: Write, W2: Write>(
    args: &[String],
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let flags = match FlagSet::new("history")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("binding-store", "")
        .string_flag("scheduler-state", "")
        .string_flag("ref", "")
        .string_flag("base", "")
        .string_flag("candidate", "")
        .string_flag("status", "")
        .int_flag("limit", DEFAULT_HISTORY_LIMIT)
        .parse(args)
    {
        Ok(f) => f,
        Err(err) => {
            let _ = writeln!(stderr, "oath: {err}");
            return ExitCode::Incomplete.as_i32();
        }
    };

    let json_out = flags.get_bool("json");
    let quiet = flags.get_bool("quiet");
    if !flags.positional.is_empty() {
        log_diag(
            stderr,
            quiet,
            &format!("history rejects positional arguments: {:?}", flags.positional),
        );
        return emit_history_error(
            json_out,
            quiet,
            stdout,
            stderr,
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
    }

    let limit = flags.get_int("limit");
    if limit <= 0 || limit > MAX_HISTORY_LIMIT {
        log_diag(
            stderr,
            quiet,
            &format!("--limit must be between 1 and {MAX_HISTORY_LIMIT}, got {limit}"),
        );
        return emit_history_error(
            json_out,
            quiet,
            stdout,
            stderr,
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );
    }
    let limit = limit as usize;

    let bs_path = flags.get_string("binding-store").trim();
    let sched_path = flags.get_string("scheduler-state").trim();
    if bs_path.is_empty() && sched_path.is_empty() {
        log_diag(
            stderr,
            quiet,
            "at least one of --binding-store or --scheduler-state is required",
        );
        return emit_history_error(
            json_out,
            quiet,
            stdout,
            stderr,
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );
    }

    let ref_want = flags.get_string("ref").trim();
    let base_want = flags.get_string("base").trim();
    let cand_want = flags.get_string("candidate").trim();
    let status_want = flags.get_string("status").trim();

    let mut summary = HistorySummary {
        scope: "history",
        status: GateStatus::Eligible,
        reason: REASON_OK.to_string(),
        total_evaluations: 0,
        returned: 0,
        truncated: false,
        evaluations: Vec::new(),
        persistent_failures: Vec::new(),
        scheduler_groups: Vec::new(),
    };

    if !bs_path.is_empty() {
        let (all_evals, _) = match load_binding_store_snapshot(std::path::Path::new(bs_path)) {
            Ok(v) => v,
            Err(err) => {
                let (st, rc, _) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("read --binding-store {bs_path:?}: {err}"),
                );
                return emit_history_error(json_out, quiet, stdout, stderr, st, &rc);
            }
        };
        let mut filtered: Vec<GateEvaluation> = all_evals
            .into_iter()
            .filter(|ev| {
                (ref_want.is_empty() || ev.target_ref == ref_want)
                    && (base_want.is_empty() || ev.base_commit == base_want)
                    && (cand_want.is_empty() || ev.candidate_commit == cand_want)
                    && (status_want.is_empty() || ev.status.as_str() == status_want)
            })
            .collect();
        summary.total_evaluations = filtered.len();
        if filtered.len() > limit {
            summary.truncated = true;
            let start = filtered.len() - limit;
            filtered = filtered.split_off(start);
        }
        summary.returned = filtered.len();
        summary.evaluations = filtered;
    }

    if !sched_path.is_empty() {
        let (records, pfs) = match load_scheduler_snapshot(sched_path) {
            Ok(v) => v,
            Err(err) => {
                let (st, rc, _) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("read --scheduler-state {sched_path:?}: {err}"),
                );
                return emit_history_error(json_out, quiet, stdout, stderr, st, &rc);
            }
        };

        for pf in pfs {
            summary.persistent_failures.push(HistoryPersistentFailure {
                project_id: pf.project_id,
                effective_input_digest: pf.effective_input_digest,
                originating_run_id: pf.originating_run_id,
                related_run_ids: pf.related_run_ids,
                digest_version: pf.digest_version,
                originating_commit: pf.originating_commit,
                migrated_from_digest: pf.migrated_from_digest,
            });
        }

        for rec in records {
            let freeze_reason = if rec.freeze_reason.is_empty() {
                String::new()
            } else {
                safe_reason_code(&rec.freeze_reason).to_string()
            };
            let attempts = rec
                .attempts
                .into_iter()
                .map(|a| {
                    let (domain_verdict, timed_out, infra_fault) = match a.result {
                        Some(res) => (Some(res.domain_verdict), res.timed_out, res.infra_fault),
                        None => (None, false, false),
                    };
                    HistoryAttemptSummary {
                        run_id: a.run_id,
                        attempt_number: a.attempt_number as i32,
                        owner: a.owner,
                        state: a.state,
                        domain_verdict,
                        timed_out,
                        infra_fault,
                    }
                })
                .collect();
            let authoritative_verdict = rec
                .authoritative_verdict
                .filter(|v| !v.as_str().is_empty());
            summary.scheduler_groups.push(HistorySchedulerGroup {
                project_id: rec.key.project_id,
                effective_input_digest: rec.key.effective_input_digest,
                profile: rec.key.profile,
                purpose: rec.key.purpose,
                group: rec.key.group,
                active_run_id: rec.active_run_id,
                frozen: rec.frozen,
                freeze_reason,
                persistent_domain_fail: rec.persistent_domain_fail,
                authoritative_verdict,
                infra_retries_used: rec.infra_retries_used as i32,
                attempts,
            });
        }
    }

    if json_out {
        if let Err(err) = emit_json(stdout, &summary) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
        return ExitCode::Success.as_i32();
    }

    if !quiet {
        let _ = writeln!(
            stdout,
            "history: evaluations={}/{} persistent_failures={} scheduler_groups={}",
            summary.returned,
            summary.total_evaluations,
            summary.persistent_failures.len(),
            summary.scheduler_groups.len()
        );
        for ev in &summary.evaluations {
            let base_short = short_hex(&ev.base_commit, 12);
            let cand_short = short_hex(&ev.candidate_commit, 12);
            let ts = ev.evaluated_at.format("%Y-%m-%dT%H:%M:%SZ");
            let mut line = format!(
                "  {ts}  status={} reason={} ref={} {base_short}..{cand_short} findings={}",
                ev.status,
                ev.reason_code,
                ev.target_ref,
                ev.findings.as_ref().map_or(0, Vec::len)
            );
            if !ev.audit_record_digest.is_empty() {
                line.push_str(" audit=");
                line.push_str(short_hex(&ev.audit_record_digest, 12));
            }
            let _ = writeln!(stdout, "{line}");
        }
        for pf in &summary.persistent_failures {
            let _ = writeln!(
                stdout,
                "  persistent_failure project={} input={} run={}",
                pf.project_id,
                short_hex(&pf.effective_input_digest, 12),
                pf.originating_run_id
            );
        }
    }
    ExitCode::Success.as_i32()
}

fn emit_history_error<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    status: GateStatus,
    reason: &str,
) -> i32 {
    let safe_reason = safe_reason_code(reason).to_string();
    if json_out {
        let sum = HistorySummary {
            scope: "history",
            status,
            reason: safe_reason,
            total_evaluations: 0,
            returned: 0,
            truncated: false,
            evaluations: Vec::new(),
            persistent_failures: Vec::new(),
            scheduler_groups: Vec::new(),
        };
        if let Err(err) = emit_json(stdout, &sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let _ = writeln!(stdout, "history: status={status} reason={safe_reason}");
    }
    status.exit_code().as_i32()
}
