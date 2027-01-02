//! `oath attempt` — capture, list, or rebuild local Git attempt checkpoints.

use crate::flags::FlagSet;
use crate::helpers::{emit_json, gate_err_details, log_diag};
use git_core::GitSession;
use oath_core::{
    safe_reason_code, ExitCode, GateStatus, REASON_BASELINE_UNAVAILABLE, REASON_INFRA_FAULT,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_POLICY_VIOLATION,
};
use oath_publish::attempt::{
    AttemptError, CaptureOptions, CheckpointManager, CheckpointRecord, DerivedIndex,
};
use serde::Serialize;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Serialize)]
struct AttemptSummary {
    scope: &'static str,
    action: &'static str,
    status: GateStatus,
    reason: String,
    retryable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    workspace: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    base_commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    index_path: String,
    #[serde(skip_serializing_if = "is_zero_usize")]
    count: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    rebuilt_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint: Option<CheckpointRecord>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    checkpoints: Vec<CheckpointRecord>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn attempt_err_details(err: &AttemptError) -> (GateStatus, String, bool) {
    let (st, rc, retry) = err.gate_status_and_reason();
    (st, safe_reason_code(rc).to_string(), retry)
}

pub fn cmd_attempt<W1: Write, W2: Write>(
    args: &[String],
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let flags = match FlagSet::new("attempt")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("repo", ".")
        .string_flag("base", "")
        .string_flag("workspace", "")
        .string_flag("index", "")
        .bool_flag("rebuild", false)
        .bool_flag("list", false)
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
    let repo_dir = flags.get_string("repo");
    let base_rev = flags.get_string("base");
    let workspace = flags.get_string("workspace");
    let index_path = flags.get_string("index");
    let rebuild = flags.get_bool("rebuild");
    let list = flags.get_bool("list");

    if !flags.positional.is_empty() {
        log_diag(
            stderr,
            quiet,
            &format!("unexpected positional arguments: {:?}", flags.positional),
        );
        return emit_attempt_result(
            json_out,
            quiet,
            stdout,
            stderr,
            AttemptSummary {
                scope: "attempt",
                action: "invalid",
                status: GateStatus::PolicyViolation,
                reason: REASON_POLICY_VIOLATION.to_string(),
                retryable: false,
                workspace: String::new(),
                base_commit: String::new(),
                index_path: String::new(),
                count: 0,
                rebuilt_count: 0,
                checkpoint: None,
                checkpoints: Vec::new(),
            },
        );
    }

    if rebuild && list {
        log_diag(stderr, quiet, "specify at most one of --rebuild or --list");
        return emit_attempt_result(
            json_out,
            quiet,
            stdout,
            stderr,
            AttemptSummary {
                scope: "attempt",
                action: "invalid",
                status: GateStatus::Inconclusive,
                reason: REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string(),
                retryable: false,
                workspace: String::new(),
                base_commit: String::new(),
                index_path: String::new(),
                count: 0,
                rebuilt_count: 0,
                checkpoint: None,
                checkpoints: Vec::new(),
            },
        );
    }

    let action = if rebuild {
        "rebuild"
    } else if list {
        "list"
    } else {
        "capture"
    };

    let session = match GitSession::open(repo_dir) {
        Ok(s) => s,
        Err(err) => {
            log_diag(stderr, quiet, &format!("open repo: {err}"));
            return emit_attempt_result(
                json_out,
                quiet,
                stdout,
                stderr,
                AttemptSummary {
                    scope: "attempt",
                    action,
                    status: GateStatus::Inconclusive,
                    reason: REASON_INFRA_FAULT.to_string(),
                    retryable: true,
                    workspace: String::new(),
                    base_commit: String::new(),
                    index_path: String::new(),
                    count: 0,
                    rebuilt_count: 0,
                    checkpoint: None,
                    checkpoints: Vec::new(),
                },
            );
        }
    };

    let idx: Option<Arc<DerivedIndex>> = if !index_path.trim().is_empty() {
        match DerivedIndex::new(index_path, Duration::from_secs(5)) {
            Ok(i) => Some(Arc::new(i)),
            Err(err) => {
                let (st, rc, retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("open derived index {index_path:?}: {err}"),
                );
                return emit_attempt_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    AttemptSummary {
                        scope: "attempt",
                        action,
                        status: st,
                        reason: rc,
                        retryable: retry,
                        workspace: String::new(),
                        base_commit: String::new(),
                        index_path: index_path.to_string(),
                        count: 0,
                        rebuilt_count: 0,
                        checkpoint: None,
                        checkpoints: Vec::new(),
                    },
                );
            }
        }
    } else {
        None
    };

    let mgr = match CheckpointManager::new(session.repo_root(), idx.clone()) {
        Ok(m) => m,
        Err(err) => {
            let (st, rc, retry) = attempt_err_details(&err);
            log_diag(stderr, quiet, &format!("open checkpoint manager: {err}"));
            return emit_attempt_result(
                json_out,
                quiet,
                stdout,
                stderr,
                AttemptSummary {
                    scope: "attempt",
                    action,
                    status: st,
                    reason: rc,
                    retryable: retry,
                    workspace: String::new(),
                    base_commit: String::new(),
                    index_path: index_path.to_string(),
                    count: 0,
                    rebuilt_count: 0,
                    checkpoint: None,
                    checkpoints: Vec::new(),
                },
            );
        }
    };

    let code = if rebuild {
        if idx.is_none() {
            log_diag(stderr, quiet, "--rebuild requires --index <path>");
            emit_attempt_result(
                json_out,
                quiet,
                stdout,
                stderr,
                AttemptSummary {
                    scope: "attempt",
                    action,
                    status: GateStatus::Inconclusive,
                    reason: REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string(),
                    retryable: false,
                    workspace: String::new(),
                    base_commit: String::new(),
                    index_path: String::new(),
                    count: 0,
                    rebuilt_count: 0,
                    checkpoint: None,
                    checkpoints: Vec::new(),
                },
            )
        } else {
            match mgr.rebuild_index() {
                Ok(rebuilt) => emit_attempt_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    AttemptSummary {
                        scope: "attempt",
                        action,
                        status: GateStatus::Eligible,
                        reason: REASON_OK.to_string(),
                        retryable: false,
                        workspace: String::new(),
                        base_commit: String::new(),
                        index_path: index_path.to_string(),
                        count: 0,
                        rebuilt_count: rebuilt,
                        checkpoint: None,
                        checkpoints: Vec::new(),
                    },
                ),
                Err(err) => {
                    let (st, rc, retry) = attempt_err_details(&err);
                    log_diag(stderr, quiet, &format!("rebuild index: {err}"));
                    emit_attempt_result(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        AttemptSummary {
                            scope: "attempt",
                            action,
                            status: st,
                            reason: rc,
                            retryable: retry,
                            workspace: String::new(),
                            base_commit: String::new(),
                            index_path: index_path.to_string(),
                            count: 0,
                            rebuilt_count: 0,
                            checkpoint: None,
                            checkpoints: Vec::new(),
                        },
                    )
                }
            }
        }
    } else if list {
        match mgr.list_from_refs(workspace.trim()) {
            Ok(recs) => {
                let count = recs.len();
                emit_attempt_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    AttemptSummary {
                        scope: "attempt",
                        action,
                        status: GateStatus::Eligible,
                        reason: REASON_OK.to_string(),
                        retryable: false,
                        workspace: workspace.to_string(),
                        base_commit: String::new(),
                        index_path: index_path.to_string(),
                        count,
                        rebuilt_count: 0,
                        checkpoint: None,
                        checkpoints: recs,
                    },
                )
            }
            Err(err) => {
                let (st, rc, retry) = attempt_err_details(&err);
                log_diag(stderr, quiet, &format!("list checkpoints: {err}"));
                emit_attempt_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    AttemptSummary {
                        scope: "attempt",
                        action,
                        status: st,
                        reason: rc,
                        retryable: retry,
                        workspace: workspace.to_string(),
                        base_commit: String::new(),
                        index_path: index_path.to_string(),
                        count: 0,
                        rebuilt_count: 0,
                        checkpoint: None,
                        checkpoints: Vec::new(),
                    },
                )
            }
        }
    } else {
        let ws = if workspace.trim().is_empty() {
            "default"
        } else {
            workspace.trim()
        };
        let base_ref = if base_rev.trim().is_empty() {
            "HEAD"
        } else {
            base_rev.trim()
        };
        match session.resolve_rev_cli(base_ref) {
            Err(err) => {
                log_diag(stderr, quiet, &format!("resolve base {base_ref:?}: {err}"));
                emit_attempt_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    AttemptSummary {
                        scope: "attempt",
                        action,
                        status: GateStatus::Inconclusive,
                        reason: REASON_BASELINE_UNAVAILABLE.to_string(),
                        retryable: false,
                        workspace: ws.to_string(),
                        base_commit: String::new(),
                        index_path: index_path.to_string(),
                        count: 0,
                        rebuilt_count: 0,
                        checkpoint: None,
                        checkpoints: Vec::new(),
                    },
                )
            }
            Ok(base_oid) => {
                let base_hex = base_oid.to_hex_string();
                match mgr.capture(ws, &base_hex, CaptureOptions::default()) {
                    Ok(rec) => emit_attempt_result(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        AttemptSummary {
                            scope: "attempt",
                            action,
                            status: GateStatus::Eligible,
                            reason: REASON_OK.to_string(),
                            retryable: false,
                            workspace: ws.to_string(),
                            base_commit: base_hex,
                            index_path: index_path.to_string(),
                            count: 1,
                            rebuilt_count: 0,
                            checkpoint: Some(rec),
                            checkpoints: Vec::new(),
                        },
                    ),
                    Err(err) => {
                        let (st, rc, retry) = attempt_err_details(&err);
                        log_diag(stderr, quiet, &format!("capture checkpoint: {err}"));
                        emit_attempt_result(
                            json_out,
                            quiet,
                            stdout,
                            stderr,
                            AttemptSummary {
                                scope: "attempt",
                                action,
                                status: st,
                                reason: rc,
                                retryable: retry,
                                workspace: ws.to_string(),
                                base_commit: base_hex,
                                index_path: index_path.to_string(),
                                count: 0,
                                rebuilt_count: 0,
                                checkpoint: None,
                                checkpoints: Vec::new(),
                            },
                        )
                    }
                }
            }
        }
    };

    if let Some(i) = idx {
        let _ = i.close();
    }
    code
}

fn emit_attempt_result<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    sum: AttemptSummary,
) -> i32 {
    if json_out {
        if let Err(err) = emit_json(stdout, &sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let _ = write!(
            stdout,
            "attempt ({}): status={} reason={}",
            sum.action, sum.status, sum.reason
        );
        if let Some(cp) = &sum.checkpoint {
            let _ = write!(stdout, " oid={}", cp.commit_oid);
        } else if sum.action == "rebuild" {
            let _ = write!(stdout, " rebuilt={}", sum.rebuilt_count);
        } else if sum.action == "list" {
            let _ = write!(stdout, " count={}", sum.count);
        }
        let _ = writeln!(stdout);
    }
    sum.status.exit_code().as_i32()
}
