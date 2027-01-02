//! `oath waive` — verify or sign a detached scoped Waiver DSSE envelope.

use crate::flags::FlagSet;
use crate::helpers::{
    emit_json, gate_err_details, load_allowed_signers, load_dsse_envelope_file,
    load_ed25519_private_key, log_diag, read_file_bounded, statement_has_subject_sha256,
    write_file_atomic, DEFAULT_TARGET_REF, MAX_INPUT_FILE_BYTES,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use git_core::GitSession;
use oath_core::{
    canonicalize_json, parse_policy, safe_reason_code, DeploymentMode, ExitCode, GateStatus,
    InTotoStatement, InTotoSubject, Policy, Waiver, IN_TOTO_STATEMENT_TYPE_V1,
    PREDICATE_TYPE_WAIVER, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_WAIVER_INVALID,
    SCHEMA_VERSION_WAIVER, SSHSIG_NAMESPACE_WAIVER,
};
use oath_evidence::{
    decode_strict_json, sign_statement, validate_waiver, validate_waiver_crypto_context,
    validate_waiver_structure, verify_envelope_quorum, ALLOWED_WAIVER_ROLES,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;

#[derive(Debug, Serialize)]
struct WaiveSummary {
    scope: &'static str,
    mode: DeploymentMode,
    status: GateStatus,
    reason: String,
    retryable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    waiver_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    signer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    out_path: String,
}

impl WaiveSummary {
    fn simple(status: GateStatus, reason: &str) -> Self {
        Self {
            scope: "waive",
            mode: DeploymentMode::Observe,
            status,
            reason: safe_reason_code(reason).to_string(),
            retryable: false,
            waiver_id: String::new(),
            signer: String::new(),
            out_path: String::new(),
        }
    }
}

pub fn cmd_waive<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let flags = match FlagSet::new("waive")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("verify", "")
        .bool_flag("create", false)
        .string_flag("key", "")
        .string_flag("key-id", "")
        .string_flag("out", "")
        .string_flag("repo", "")
        .string_flag("allowed-signers", "")
        .string_flag("policy", "")
        .string_flag("waiver-id", "")
        .string_flag("project", "")
        .string_flag("ref", DEFAULT_TARGET_REF)
        .string_flag("base", "")
        .string_flag("candidate", "")
        .string_flag("tree", "")
        .string_flag("diff", "")
        .string_flag("old-policy", "")
        .string_flag("new-policy", "")
        .string_flag("old-spec", "")
        .string_flag("new-spec", "")
        .string_flag("permitted-change", "")
        .string_flag("reason", "")
        .string_flag("signer-id", "")
        .string_flag("signer-role", "maintainer")
        .string_flag("personal-proof-ref", "")
        .string_flag("expires", "")
        .bool_flag("one-use", true)
        .string_list_flag("affected-control")
        .string_list_flag("affected-case")
        .string_list_flag("quorum-signer")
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
    let verify_path = flags.get_string("verify");
    let create = flags.get_bool("create");

    if verify_path.is_empty() == !create {
        log_diag(
            stderr,
            quiet,
            "specify exactly one of --verify <file> or --create",
        );
        return emit_waive_result(
            json_out,
            quiet,
            stdout,
            stderr,
            WaiveSummary::simple(GateStatus::Inconclusive, REASON_INVALID_SIGNATURE_OR_SCHEMA),
        );
    }

    let now = Utc::now();
    let policy_path = flags.get_string("policy");
    let pol: Option<Policy> = if !policy_path.is_empty() {
        let raw_pol = match read_file_bounded(policy_path, MAX_INPUT_FILE_BYTES) {
            Ok(b) => b,
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("read --policy {policy_path:?}: {err}"),
                );
                return emit_waive_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    WaiveSummary::simple(
                        GateStatus::Inconclusive,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    ),
                );
            }
        };
        match parse_policy(&raw_pol) {
            Ok(p) => Some(p),
            Err(err) => {
                let (st, rc, _) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("parse --policy {policy_path:?}: {err}"),
                );
                return emit_waive_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    WaiveSummary::simple(st, &rc),
                );
            }
        }
    } else {
        None
    };

    let base_oid = flags.get_string("base");
    let cand_oid = flags.get_string("candidate");
    let tree_oid = flags.get_string("tree");
    let diff_digest = flags.get_string("diff");
    let old_spec = flags.get_string("old-spec");
    let new_spec = flags.get_string("new-spec");
    let old_policy = flags.get_string("old-policy");
    let new_policy = flags.get_string("new-policy");

    if !verify_path.is_empty() {
        let repo_dir = flags.get_string("repo");
        let session = if !repo_dir.is_empty() {
            GitSession::open(repo_dir).ok()
        } else {
            None
        };
        let allowed = match load_allowed_signers(
            session.as_ref(),
            base_oid,
            flags.get_string("allowed-signers"),
            DeploymentMode::Observe,
        ) {
            Ok(s) => s,
            Err(err) => {
                let (st, rc, _) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(stderr, quiet, &format!("load allowed_signers: {err}"));
                return emit_waive_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    WaiveSummary::simple(st, &rc),
                );
            }
        };
        if allowed.is_empty() {
            log_diag(stderr, quiet, "no allowed_signers available to verify waiver");
            return emit_waive_result(
                json_out,
                quiet,
                stdout,
                stderr,
                WaiveSummary::simple(GateStatus::Inconclusive, REASON_INVALID_SIGNATURE_OR_SCHEMA),
            );
        }
        let env = match load_dsse_envelope_file(verify_path) {
            Ok(e) => e,
            Err(err) => {
                let (st, rc, _) =
                    gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
                log_diag(stderr, quiet, &format!("load waiver envelope: {err}"));
                return emit_waive_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    WaiveSummary::simple(st, &rc),
                );
            }
        };
        let min_quorum = pol
            .as_ref()
            .map_or(1usize, |p| (p.required_review_quorum.0 as usize).max(1));
        let waiver_roles = &["maintainer", "publisher", "owner", "security"];
        let (stmt, signers) = match verify_envelope_quorum(
            &env,
            SSHSIG_NAMESPACE_WAIVER,
            &allowed,
            waiver_roles,
            min_quorum,
            now,
        ) {
            Ok(v) => v,
            Err(err) => {
                let (st, rc, _) =
                    gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
                log_diag(stderr, quiet, &format!("verify waiver envelope: {err}"));
                return emit_waive_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    WaiveSummary::simple(st, &rc),
                );
            }
        };
        if stmt.predicate_type != PREDICATE_TYPE_WAIVER {
            log_diag(
                stderr,
                quiet,
                &format!("unexpected waiver predicateType {:?}", stmt.predicate_type),
            );
            return emit_waive_result(
                json_out,
                quiet,
                stdout,
                stderr,
                WaiveSummary::simple(GateStatus::PolicyViolation, REASON_WAIVER_INVALID),
            );
        }
        let pred_bytes = serde_json::to_vec(&stmt.predicate).unwrap_or_default();
        let pred_canon = canonicalize_json(&pred_bytes).unwrap_or(pred_bytes);
        let pred_hex = hex::encode(Sha256::digest(&pred_canon));
        if !statement_has_subject_sha256(&stmt, &pred_hex) {
            log_diag(
                stderr,
                quiet,
                "waiver envelope subject does not bind waiver payload digest",
            );
            return emit_waive_result(
                json_out,
                quiet,
                stdout,
                stderr,
                WaiveSummary::simple(GateStatus::PolicyViolation, REASON_WAIVER_INVALID),
            );
        }
        let w: Waiver = match decode_strict_json(&pred_canon) {
            Ok(w) => w,
            Err(err) => {
                let (st, rc, _) =
                    gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
                log_diag(stderr, quiet, &format!("decode waiver predicate: {err}"));
                return emit_waive_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    WaiveSummary::simple(st, &rc),
                );
            }
        };
        if let Err(err) = validate_waiver_structure(&w, now) {
            let (st, rc, _) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
            log_diag(stderr, quiet, &format!("validate waiver structure: {err}"));
            let mut sum = WaiveSummary::simple(st, &rc);
            sum.waiver_id = w.waiver_id;
            return emit_waive_result(json_out, quiet, stdout, stderr, sum);
        }
        let matched_principal = signers
            .iter()
            .find(|s| s.principal == w.signer_id && s.role.eq_ignore_ascii_case(&w.signer_role))
            .map(|s| s.principal.clone());
        let Some(principal) = matched_principal else {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "waiver signer_id {:?} (role {:?}) not matched by verified cryptographic signer",
                    w.signer_id, w.signer_role
                ),
            );
            let mut sum =
                WaiveSummary::simple(GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
            sum.waiver_id = w.waiver_id;
            return emit_waive_result(json_out, quiet, stdout, stderr, sum);
        };
        if let Some(p) = pol.as_ref()
            && (!base_oid.is_empty()
                || !cand_oid.is_empty()
                || !tree_oid.is_empty()
                || !diff_digest.is_empty())
            && let Err(err) = validate_waiver_crypto_context(
                &w,
                p,
                base_oid,
                cand_oid,
                tree_oid,
                diff_digest,
                old_spec,
                new_spec,
                new_policy,
                &signers,
                now,
            )
        {
            let (st, rc, _) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
            log_diag(stderr, quiet, &format!("validate waiver scope: {err}"));
            let mut sum = WaiveSummary::simple(st, &rc);
            sum.waiver_id = w.waiver_id;
            return emit_waive_result(json_out, quiet, stdout, stderr, sum);
        }
        return emit_waive_result(
            json_out,
            quiet,
            stdout,
            stderr,
            WaiveSummary {
                scope: "waive",
                mode: DeploymentMode::Observe,
                status: GateStatus::Eligible,
                reason: REASON_OK.to_string(),
                retryable: false,
                waiver_id: w.waiver_id,
                signer: principal,
                out_path: String::new(),
            },
        );
    }

    // --create mode
    let key_spec = flags.get_string("key");
    let key_id = flags.get_string("key-id");
    let out_path = flags.get_string("out");
    let waiver_id = flags.get_string("waiver-id");

    if key_spec.is_empty()
        || waiver_id.is_empty()
        || base_oid.is_empty()
        || cand_oid.is_empty()
        || tree_oid.is_empty()
        || diff_digest.is_empty()
    {
        log_diag(
            stderr,
            quiet,
            "--create requires --key, --waiver-id, --base, --candidate, --tree, and --diff",
        );
        return emit_waive_result(
            json_out,
            quiet,
            stdout,
            stderr,
            WaiveSummary::simple(GateStatus::Inconclusive, REASON_WAIVER_INVALID),
        );
    }

    let priv_key = match load_ed25519_private_key(key_spec) {
        Ok(k) => k,
        Err(err) => {
            log_diag(stderr, quiet, &format!("load private key: {err}"));
            return emit_waive_result(
                json_out,
                quiet,
                stdout,
                stderr,
                WaiveSummary::simple(GateStatus::Inconclusive, REASON_INVALID_SIGNATURE_OR_SCHEMA),
            );
        }
    };

    let expires_str = flags.get_string("expires");
    let expires_at = if expires_str.is_empty() {
        now + ChronoDuration::hours(24)
    } else {
        match DateTime::parse_from_rfc3339(expires_str) {
            Ok(dt) => dt.with_timezone(&Utc),
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("parse --expires {expires_str:?}: {err}"),
                );
                return emit_waive_result(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    WaiveSummary::simple(
                        GateStatus::Inconclusive,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    ),
                );
            }
        }
    };

    let proj = if !flags.get_string("project").is_empty() {
        flags.get_string("project").to_string()
    } else {
        pol.as_ref()
            .map(|p| p.project_id.clone())
            .unwrap_or_default()
    };
    let op = if !old_policy.is_empty() {
        old_policy.to_string()
    } else {
        pol.as_ref().map(|p| p.digest.clone()).unwrap_or_default()
    };
    let np = if !new_policy.is_empty() {
        new_policy.to_string()
    } else {
        op.clone()
    };
    let ospec = if !old_spec.is_empty() {
        old_spec.to_string()
    } else {
        "none".to_string()
    };
    let nspec = if !new_spec.is_empty() {
        new_spec.to_string()
    } else {
        ospec.clone()
    };

    let role = flags.get_string("signer-role").trim().to_string();
    let role_lower = role.to_ascii_lowercase();
    if !ALLOWED_WAIVER_ROLES.contains(&role_lower.as_str()) {
        log_diag(
            stderr,
            quiet,
            &format!("waiver cannot be signed by role {role:?}"),
        );
        return emit_waive_result(
            json_out,
            quiet,
            stdout,
            stderr,
            WaiveSummary::simple(GateStatus::PolicyViolation, REASON_WAIVER_INVALID),
        );
    }

    let signer_id = flags.get_string("signer-id").to_string();
    let mut q_signers: Vec<String> = flags.get_list("quorum-signer").to_vec();
    if q_signers.is_empty() && !signer_id.is_empty() {
        q_signers.push(signer_id.clone());
    }
    let affected_cases = flags.get_list("affected-case").to_vec();
    let affected_controls = flags.get_list("affected-control").to_vec();

    let w = Waiver {
        schema_version: SCHEMA_VERSION_WAIVER.to_string(),
        waiver_id: waiver_id.to_string(),
        project_id: proj,
        target_ref: flags.get_string("ref").to_string(),
        base_commit: base_oid.to_string(),
        candidate_commit: cand_oid.to_string(),
        tree_digest: tree_oid.to_string(),
        diff_digest: diff_digest.to_string(),
        old_policy_digest: op,
        new_policy_digest: np,
        old_spec_digest: ospec,
        new_spec_digest: nspec,
        affected_cases: if affected_cases.is_empty() {
            None
        } else {
            Some(affected_cases)
        },
        affected_controls: if affected_controls.is_empty() {
            None
        } else {
            Some(affected_controls)
        },
        permitted_change: flags.get_string("permitted-change").to_string(),
        reason: flags.get_string("reason").to_string(),
        signer_id: signer_id.clone(),
        signer_role: role,
        personal_proof_ref: flags.get_string("personal-proof-ref").to_string(),
        quorum_signers: if q_signers.is_empty() {
            None
        } else {
            Some(q_signers)
        },
        expires_at: Some(expires_at),
        one_use: flags.get_bool("one-use"),
        distinct_from_meaning: true,
    };

    if let Some(p) = pol.as_ref()
        && let Err(err) = validate_waiver(&w, p, base_oid, cand_oid, tree_oid, diff_digest, now)
    {
        let (st, rc, _) =
            gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
        log_diag(stderr, quiet, &format!("waiver rejected by policy: {err}"));
        let mut sum = WaiveSummary::simple(st, &rc);
        sum.waiver_id = w.waiver_id;
        return emit_waive_result(json_out, quiet, stdout, stderr, sum);
    }

    let pred_raw = match serde_json::to_vec(&w) {
        Ok(b) => b,
        Err(err) => {
            log_diag(stderr, quiet, &format!("marshal waiver: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    };
    let pred_canon = match canonicalize_json(&pred_raw) {
        Ok(b) => b,
        Err(err) => {
            log_diag(stderr, quiet, &format!("canonicalize waiver: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    };
    let subj_hex = hex::encode(Sha256::digest(&pred_canon));
    let pred_canon_str = String::from_utf8(pred_canon).map_err(|e| e.to_string()).unwrap_or_default();
    let pred_raw_val = serde_json::value::RawValue::from_string(pred_canon_str).unwrap_or_else(|_| {
        serde_json::value::RawValue::from_string("{}".to_string()).unwrap()
    });
    let mut digest_map = BTreeMap::new();
    digest_map.insert("sha256".to_string(), subj_hex);
    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: w.waiver_id.clone(),
            digest: digest_map,
        }],
        predicate_type: PREDICATE_TYPE_WAIVER.to_string(),
        predicate: pred_raw_val,
    };

    let env = match sign_statement(&stmt, SSHSIG_NAMESPACE_WAIVER, key_id, &priv_key) {
        Ok(e) => e,
        Err(err) => {
            let (st, rc, _) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(stderr, quiet, &format!("sign waiver envelope: {err}"));
            let mut sum = WaiveSummary::simple(st, &rc);
            sum.waiver_id = w.waiver_id;
            return emit_waive_result(json_out, quiet, stdout, stderr, sum);
        }
    };

    let env_raw = match serde_json::to_vec_pretty(&env) {
        Ok(b) => b,
        Err(err) => {
            log_diag(stderr, quiet, &format!("marshal waiver envelope: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    };

    if !out_path.is_empty() {
        let mut with_nl = env_raw;
        with_nl.push(b'\n');
        if let Err(err) = write_file_atomic(out_path, &with_nl, 0o600) {
            log_diag(stderr, quiet, &format!("write --out {out_path:?}: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !json_out {
        let _ = writeln!(stdout, "{}", String::from_utf8_lossy(&env_raw));
        return ExitCode::Success.as_i32();
    }

    emit_waive_result(
        json_out,
        quiet,
        stdout,
        stderr,
        WaiveSummary {
            scope: "waive",
            mode: DeploymentMode::Observe,
            status: GateStatus::Eligible,
            reason: REASON_OK.to_string(),
            retryable: false,
            waiver_id: w.waiver_id,
            signer: w.signer_id,
            out_path: out_path.to_string(),
        },
    )
}

fn emit_waive_result<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    sum: WaiveSummary,
) -> i32 {
    if json_out {
        if let Err(err) = emit_json(stdout, &sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let _ = write!(stdout, "waive: status={} reason={}", sum.status, sum.reason);
        if !sum.waiver_id.is_empty() {
            let _ = write!(stdout, " id={}", sum.waiver_id);
        }
        let _ = writeln!(stdout);
    }
    sum.status.exit_code().as_i32()
}
