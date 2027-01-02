//! `oath formal` — verify Lean 4.37+ audits, SMT proofs/models, and roundtrip queries.

use crate::flags::FlagSet;
use crate::helpers::{
    emit_json, gate_err_details, is_path_inside_dir, load_allowed_signers, log_diag,
    read_file_bounded, MAX_INPUT_FILE_BYTES,
};
use chrono::Utc;
use git_core::GitSession;
use oath_core::spec::{generate_roundtrip_queries, RoundtripInput, RoundtripQueries};
use oath_core::{
    safe_reason_code, DomainVerdict, ExitCode, GateStatus, OathError, REASON_BASELINE_UNAVAILABLE,
    REASON_INCOMPLETE_EXECUTION, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK,
    REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED,
};
use oath_evidence::{decode_strict_json, format_allowed_signers_lines};
use oath_gate::formal::lean::{
    audit as lean_audit, default_permitted_axioms, parse_lean_version, AuditReport, AuditSpec,
    LeanPolicy, MIN_LEAN_VERSION,
};
use oath_gate::formal::smt::{
    evaluate_sat_model, int_val, verify_unsat, bool_val, SATResult, SMTResult, UNSATProofEvidence,
    Value as SmtValue,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

#[derive(Debug, Serialize)]
struct FormalSummary {
    scope: &'static str,
    action: &'static str,
    status: GateStatus,
    reason: String,
    retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lean: Option<AuditReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    smt_unsat: Option<SMTResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    smt_sat: Option<SATResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roundtrip: Option<RoundtripQueries>,
}

impl FormalSummary {
    fn simple(action: &'static str, status: GateStatus, reason: &str, retryable: bool) -> Self {
        Self {
            scope: "formal",
            action,
            status,
            reason: safe_reason_code(reason).to_string(),
            retryable,
            lean: None,
            smt_unsat: None,
            smt_sat: None,
            roundtrip: None,
        }
    }
}

pub fn cmd_formal<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let flags = match FlagSet::new("formal")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("lean", "")
        .string_flag("allowed-signers", "")
        .string_flag("repo", "")
        .string_flag("base", "")
        .string_flag("smt-unsat", "")
        .bool_flag("require-replay", true)
        .string_flag("smt-sat-formula", "")
        .string_flag("smt-sat-model", "")
        .string_flag("smt-sat-status", "")
        .string_list_flag("smt-sat-premise")
        .string_flag("roundtrip", "")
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
            &format!("unexpected positional arguments: {:?}", flags.positional),
        );
        return emit_formal_result(
            json_out,
            quiet,
            stdout,
            stderr,
            FormalSummary::simple(
                "invalid",
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                false,
            ),
        );
    }

    let lean_path = flags.get_string("lean");
    let smt_unsat_path = flags.get_string("smt-unsat");
    let smt_sat_formula = flags.get_string("smt-sat-formula");
    let roundtrip_path = flags.get_string("roundtrip");

    let modes = (!lean_path.is_empty()) as u8
        + (!smt_unsat_path.is_empty()) as u8
        + (!smt_sat_formula.is_empty()) as u8
        + (!roundtrip_path.is_empty()) as u8;

    if modes != 1 {
        log_diag(
            stderr,
            quiet,
            "specify exactly one of --lean, --smt-unsat, --smt-sat-formula, or --roundtrip",
        );
        return emit_formal_result(
            json_out,
            quiet,
            stdout,
            stderr,
            FormalSummary::simple(
                "invalid",
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                false,
            ),
        );
    }

    if !lean_path.is_empty() {
        let raw = match read_file_bounded(lean_path, MAX_INPUT_FILE_BYTES) {
            Ok(b) => b,
            Err(err) => {
                log_diag(stderr, quiet, &format!("read --lean {lean_path:?}: {err}"));
                return emit_formal_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    FormalSummary::simple(
                        "lean",
                        GateStatus::Inconclusive,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        false,
                    ),
                );
            }
        };
        let mut audit_spec: AuditSpec = match decode_strict_json(&raw) {
            Ok(s) => s,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(stderr, quiet, &format!("decode Lean audit input: {err}"));
                return emit_formal_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    FormalSummary::simple("lean", st, &rc, retry),
                );
            }
        };

        // P0-12: Unconditionally reject embedded allowed_signers_raw inside untrusted --lean JSON.
        if !audit_spec
            .challenge_auth
            .allowed_signers_raw
            .iter()
            .all(|b| b.is_ascii_whitespace())
        {
            log_diag(
                stderr,
                quiet,
                "embedded allowed_signers_raw inside --lean JSON is forbidden; pass --allowed-signers or --repo + --base",
            );
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple(
                    "lean",
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    false,
                ),
            );
        }

        // NEW-P0-02: Unconditionally reject caller-supplied challenge_auth.now.
        if audit_spec.challenge_auth.now.is_some() {
            log_diag(
                stderr,
                quiet,
                "embedded challenge_auth.now inside --lean JSON is forbidden; verifier wall clock is enforced",
            );
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple(
                    "lean",
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    false,
                ),
            );
        }
        audit_spec.challenge_auth.now = Some(Utc::now());

        // P0-12: Reject weakened/non-default policy inside untrusted --lean JSON.
        if let Err(err) = reject_untrusted_lean_policy(&raw, &audit_spec.policy) {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            log_diag(
                stderr,
                quiet,
                &format!("untrusted embedded Lean policy rejected: {err}"),
            );
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple("lean", st, &rc, retry),
            );
        }
        audit_spec.policy = strict_default_lean_policy();

        let signers_path = flags.get_string("allowed-signers").trim();
        let repo_dir = flags.get_string("repo").trim();
        let base_rev = flags.get_string("base").trim();

        let trusted_signers_raw: Vec<u8> = if !signers_path.is_empty() {
            if !repo_dir.is_empty() && is_path_inside_dir(signers_path, repo_dir) {
                log_diag(
                    stderr,
                    quiet,
                    &format!(
                        "--allowed-signers must not reside inside candidate repository {repo_dir:?}"
                    ),
                );
                return emit_formal_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    FormalSummary::simple(
                        "lean",
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        false,
                    ),
                );
            }
            match read_file_bounded(signers_path, MAX_INPUT_FILE_BYTES) {
                Ok(b) => b,
                Err(err) => {
                    log_diag(
                        stderr,
                        quiet,
                        &format!("read --allowed-signers {signers_path:?}: {err}"),
                    );
                    return emit_formal_result(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        FormalSummary::simple(
                            "lean",
                            GateStatus::Inconclusive,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            false,
                        ),
                    );
                }
            }
        } else if !repo_dir.is_empty() && !base_rev.is_empty() {
            let session = match GitSession::open(repo_dir) {
                Ok(s) => s,
                Err(err) => {
                    log_diag(stderr, quiet, &format!("open repo {repo_dir:?}: {err}"));
                    return emit_formal_result(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        FormalSummary::simple(
                            "lean",
                            GateStatus::Inconclusive,
                            REASON_INFRA_FAULT,
                            true,
                        ),
                    );
                }
            };
            let base_oid = match session.resolve_rev_cli(base_rev) {
                Ok(o) => o.to_hex_string(),
                Err(err) => {
                    log_diag(
                        stderr,
                        quiet,
                        &format!("resolve protected base {base_rev:?}: {err}"),
                    );
                    return emit_formal_result(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        FormalSummary::simple(
                            "lean",
                            GateStatus::Inconclusive,
                            REASON_BASELINE_UNAVAILABLE,
                            false,
                        ),
                    );
                }
            };
            let loaded = match load_allowed_signers(
                Some(&session),
                &base_oid,
                "",
                oath_core::DeploymentMode::Enforced,
            ) {
                Ok(s) => s,
                Err(err) => {
                    let (st, rc, retry) = gate_err_details(
                        &err,
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    );
                    log_diag(
                        stderr,
                        quiet,
                        &format!("load allowed_signers from protected base {base_oid}: {err}"),
                    );
                    return emit_formal_result(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        FormalSummary::simple("lean", st, &rc, retry),
                    );
                }
            };
            format_allowed_signers_lines(&loaded)
        } else {
            log_diag(
                stderr,
                quiet,
                "oath formal --lean requires --allowed-signers or --repo + --base for trusted signers",
            );
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple(
                    "lean",
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    false,
                ),
            );
        };

        if trusted_signers_raw
            .iter()
            .all(|b| b.is_ascii_whitespace())
        {
            log_diag(stderr, quiet, "loaded trusted allowed_signers is empty");
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple(
                    "lean",
                    GateStatus::PolicyViolation,
                    REASON_BASELINE_UNAVAILABLE,
                    false,
                ),
            );
        }
        audit_spec.challenge_auth.allowed_signers_raw = trusted_signers_raw;

        let (rep, err_opt) = lean_audit(&audit_spec);
        let mut sum = FormalSummary {
            scope: "formal",
            action: "lean",
            status: GateStatus::PolicyViolation,
            reason: REASON_POLICY_VIOLATION.to_string(),
            retryable: false,
            lean: Some(rep),
            smt_unsat: None,
            smt_sat: None,
            roundtrip: None,
        };
        if let Some(err) = err_opt {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            log_diag(stderr, quiet, &format!("lean audit failed: {err}"));
        } else if let Some(ref r) = sum.lean {
            if r.passed {
                sum.status = GateStatus::Eligible;
                sum.reason = REASON_OK.to_string();
            } else if !r.reason_code.is_empty() {
                sum.reason = safe_reason_code(&r.reason_code).to_string();
            }
        }
        return emit_formal_result(json_out, quiet, stdout, stderr, sum);
    }

    if !smt_unsat_path.is_empty() {
        let raw = match read_file_bounded(smt_unsat_path, MAX_INPUT_FILE_BYTES) {
            Ok(b) => b,
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("read --smt-unsat {smt_unsat_path:?}: {err}"),
                );
                return emit_formal_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    FormalSummary::simple(
                        "smt-unsat",
                        GateStatus::Inconclusive,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        false,
                    ),
                );
            }
        };
        let ev: UNSATProofEvidence = match decode_strict_json(&raw) {
            Ok(e) => e,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(stderr, quiet, &format!("decode SMT UNSAT input: {err}"));
                return emit_formal_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    FormalSummary::simple("smt-unsat", st, &rc, retry),
                );
            }
        };
        let (res, err_opt) = verify_unsat(&ev);
        let require_replay = flags.get_bool("require-replay");
        let mut sum = FormalSummary {
            scope: "formal",
            action: "smt-unsat",
            status: GateStatus::Failed,
            reason: REASON_REQUIRED_CASE_FAILED.to_string(),
            retryable: false,
            lean: None,
            smt_unsat: Some(res),
            smt_sat: None,
            roundtrip: None,
        };
        if let Some(err) = err_opt {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            log_diag(
                stderr,
                quiet,
                &format!("SMT UNSAT verification failed: {err}"),
            );
        } else if let Some(ref r) = sum.smt_unsat
            && r.domain_verdict == DomainVerdict::Pass
        {
            if require_replay && r.replay_status != "replayed" {
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                log_diag(
                    stderr,
                    quiet,
                    &format!(
                        "SMT UNSAT proof replay_status={:?} is not replayed (pass --require-replay=false for advisory inspection)",
                        r.replay_status
                    ),
                );
            } else {
                sum.status = GateStatus::Eligible;
                sum.reason = safe_reason_code(&r.reason_code).to_string();
            }
        }
        return emit_formal_result(json_out, quiet, stdout, stderr, sum);
    }

    if !smt_sat_formula.is_empty() {
        let model_path = flags.get_string("smt-sat-model").trim();
        let sat_status = flags.get_string("smt-sat-status").trim();
        if model_path.is_empty() || sat_status.is_empty() {
            log_diag(
                stderr,
                quiet,
                "--smt-sat-formula requires --smt-sat-model and --smt-sat-status",
            );
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple(
                    "smt-sat",
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    false,
                ),
            );
        }
        let raw_model = match read_file_bounded(model_path, MAX_INPUT_FILE_BYTES) {
            Ok(b) => b,
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("read --smt-sat-model {model_path:?}: {err}"),
                );
                return emit_formal_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    FormalSummary::simple(
                        "smt-sat",
                        GateStatus::Inconclusive,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        false,
                    ),
                );
            }
        };
        let model = match decode_strict_smt_model(&raw_model) {
            Ok(m) => m,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(stderr, quiet, &format!("decode SMT SAT model: {err}"));
                return emit_formal_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    FormalSummary::simple("smt-sat", st, &rc, retry),
                );
            }
        };
        let premises = flags.get_list("smt-sat-premise");
        let (res, err_opt) = evaluate_sat_model(smt_sat_formula, &model, premises, sat_status);
        let mut sum = FormalSummary {
            scope: "formal",
            action: "smt-sat",
            status: GateStatus::Failed,
            reason: REASON_REQUIRED_CASE_FAILED.to_string(),
            retryable: false,
            lean: None,
            smt_unsat: None,
            smt_sat: Some(res),
            roundtrip: None,
        };
        if let Some(err) = err_opt {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            log_diag(stderr, quiet, &format!("SMT SAT evaluation failed: {err}"));
        } else if let Some(ref r) = sum.smt_sat {
            if r.domain_verdict == DomainVerdict::Pass {
                sum.status = GateStatus::Eligible;
                sum.reason = REASON_OK.to_string();
            } else if !r.reason_code.is_empty() {
                sum.reason = safe_reason_code(&r.reason_code).to_string();
            }
        }
        return emit_formal_result(json_out, quiet, stdout, stderr, sum);
    }

    // --roundtrip
    let raw = match read_file_bounded(roundtrip_path, MAX_INPUT_FILE_BYTES) {
        Ok(b) => b,
        Err(err) => {
            log_diag(
                stderr,
                quiet,
                &format!("read --roundtrip {roundtrip_path:?}: {err}"),
            );
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple(
                    "roundtrip",
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    false,
                ),
            );
        }
    };
    let input: RoundtripInput = match decode_strict_json(&raw) {
        Ok(i) => i,
        Err(err) => {
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(stderr, quiet, &format!("decode roundtrip input: {err}"));
            return emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple("roundtrip", st, &rc, retry),
            );
        }
    };
    match generate_roundtrip_queries(&input) {
        Ok(q) => emit_formal_result(
            json_out,
            quiet,
            stdout,
            stderr,
            FormalSummary {
                scope: "formal",
                action: "roundtrip",
                status: GateStatus::Eligible,
                reason: REASON_OK.to_string(),
                retryable: false,
                lean: None,
                smt_unsat: None,
                smt_sat: None,
                roundtrip: Some(q),
            },
        ),
        Err(err) => {
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(
                stderr,
                quiet,
                &format!("roundtrip query generation failed: {err}"),
            );
            emit_formal_result(
                json_out,
                quiet,
                stdout,
                stderr,
                FormalSummary::simple("roundtrip", st, &rc, retry),
            )
        }
    }
}

fn strict_default_lean_policy() -> LeanPolicy {
    LeanPolicy {
        min_toolchain_version: MIN_LEAN_VERSION.to_string(),
        permitted_axioms: default_permitted_axioms(),
        permitted_attributes: Vec::new(),
        permitted_tactic_assumptions: Vec::new(),
        allow_partial_in_closure: false,
        allow_opaque_in_closure: false,
        allow_unsafe_in_closure: false,
        require_personal_sig: true,
    }
}

fn reject_untrusted_lean_policy(raw: &[u8], p: &LeanPolicy) -> Result<(), OathError> {
    let Ok(top) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return Ok(());
    };
    let Some(pol_val) = top.get("policy") else {
        return Ok(());
    };
    if pol_val.is_null() {
        return Ok(());
    }
    let Some(pol_obj) = pol_val.as_object() else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid embedded policy object",
            false,
        ));
    };
    if let Some(req) = pol_obj.get("require_personal_sig").and_then(|v| v.as_bool())
        && !req
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "embedded policy must not disable require_personal_sig",
            false,
        ));
    }
    if p.allow_partial_in_closure || p.allow_opaque_in_closure || p.allow_unsafe_in_closure {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "embedded policy must not allow partial/opaque/unsafe in theorem closure",
            false,
        ));
    }
    if !p.permitted_attributes.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "embedded policy must not permit restricted compiler attributes",
            false,
        ));
    }
    if !p.permitted_tactic_assumptions.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "embedded policy must not permit tactic assumptions",
            false,
        ));
    }
    let allowed: BTreeSet<String> = default_permitted_axioms().into_iter().collect();
    for ax in &p.permitted_axioms {
        if !allowed.contains(ax) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("embedded policy must not permit non-default axiom {ax:?}"),
                false,
            ));
        }
    }
    let min_ver_str = p.min_toolchain_version.trim();
    if !min_ver_str.is_empty()
        && min_ver_str != MIN_LEAN_VERSION
        && let Ok(min_ver) = parse_lean_version(MIN_LEAN_VERSION)
    {
        match parse_lean_version(min_ver_str) {
            Ok(got) => {
                if (got.major, got.minor, got.patch)
                    < (min_ver.major, min_ver.minor, min_ver.patch)
                {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        format!(
                            "embedded policy min_toolchain_version {min_ver_str:?} weakens {MIN_LEAN_VERSION}"
                        ),
                        false,
                    ));
                }
            }
            Err(_) => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "embedded policy min_toolchain_version {min_ver_str:?} weakens {MIN_LEAN_VERSION}"
                    ),
                    false,
                ));
            }
        }
    }
    Ok(())
}

fn decode_strict_smt_model(raw: &[u8]) -> Result<BTreeMap<String, SmtValue>, OathError> {
    let val: serde_json::Value = decode_strict_json(raw)?;
    let Some(obj) = val.as_object() else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "SMT model JSON must be an object",
            false,
        ));
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        match v {
            serde_json::Value::Bool(b) => {
                out.insert(k.clone(), bool_val(*b));
            }
            serde_json::Value::Number(num) => {
                if let Some(i) = num.as_i64() {
                    out.insert(k.clone(), int_val(i));
                } else {
                    let s = num.to_string();
                    if s.contains(['.', 'e', 'E']) {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!("SMT model variable {k:?} must be bool or integer, got {s:?}"),
                            false,
                        ));
                    }
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("SMT model integer variable {k:?} overflows i64: {s:?}"),
                        false,
                    ));
                }
            }
            other => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "SMT model variable {k:?} has unsupported type {other} (want bool or integer)"
                    ),
                    false,
                ));
            }
        }
    }
    Ok(out)
}

fn emit_formal_result<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    sum: FormalSummary,
) -> i32 {
    if json_out {
        if let Err(err) = emit_json(stdout, &sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let _ = writeln!(
            stdout,
            "formal ({}): status={} reason={}",
            sum.action, sum.status, sum.reason
        );
    }
    sum.status.exit_code().as_i32()
}
