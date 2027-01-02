//! Port of `cmd/oath/gate.go`: unified Promotion Gate evaluator (B1 observation
//! and B2 enforced), strict protected-B policy/trust-root/inventory anchoring,
//! DSSE outcome & waiver verification, live GitHub PR assignments, R43 durable
//! evaluation history, R44 read-only scheduler blocking, and R52 audit quarantine.

use crate::flags::FlagSet;
use crate::helpers::{
    build_manifest_at_hex, compute_spec_digest, compute_view_digest, configured_required_signers,
    default_platform, emit_json, gate_err_details, git_err_to_oath, is_path_inside_dir,
    list_json_files_sorted, load_allowed_signers, load_dsse_envelope_file, load_ed25519_private_key,
    load_oracles, load_protected_policy, log_diag, read_blob_at_hex, read_file_bounded, short_hex,
    sign_admission_receipt_envelope, statement_has_subject_sha256, write_file_atomic,
    DEFAULT_TARGET_REF, MAX_INPUT_FILE_BYTES, POLICY_REL_PATH,
};
use crate::publish::EvidenceEnvelopeVerifier;
use chrono::{DateTime, Utc};
use git_core::{DiffBackendPolicy, GitSession};
use oath_core::enrollment::verify_and_bind_regression_pointer_for_policy;
use oath_core::jcs::{canonical_json_and_sha256, validate_strict_json_no_case_collisions};
use oath_core::manifest::compute_tree_content_canonical;
use oath_core::{
    normalize_diff, parse_policy, safe_reason_code, validate_enrollment, AssignmentSnapshot,
    AssignmentState, AuthoritativeView, CLISummary, CaseOutcomeStatus, DeploymentMode,
    DiagnosticFinding, DomainVerdict, EnrollmentRequest, ExitCode, GateEvaluation, GateStatus,
    ImplOutcomePayload, Inventory, IsolationProperties, IsolationTier, NullableError, OathError,
    OpenDecision, OpenObligation, Policy, RunSpec, SignerIdentity, SubjectKind, VerifierOutcome,
    Waiver, PREDICATE_TYPE_VERIFIER_OUTCOME, PREDICATE_TYPE_WAIVER, REASON_ASSIGNMENT_INVALID,
    REASON_ASSIGNMENT_MISSING, REASON_AUTHORITATIVE_CONFLICT, REASON_BASELINE_UNAVAILABLE,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_HARD_FLOOR_VIOLATION, REASON_INCOMPLETE_EXECUTION,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OBSERVABLE_INPUTS_MISMATCH,
    REASON_ORACLE_NOT_QUALIFIED, REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED,
    REASON_UNVERIFIED_ISOLATION, REASON_WAIVER_INVALID, SCHEMA_VERSION_GATE_EVALUATION,
    SCHEMA_VERSION_VERIFIER_OUTCOME, SSHSIG_NAMESPACE_VERIFIER, SSHSIG_NAMESPACE_WAIVER,
};
use oath_evidence::{
    decode_strict_json, sanitize_gate_evaluation, validate_audit_dir_path,
    validate_verifier_outcome, verify_envelope, verify_envelope_quorum, write_audit_entry,
    DEFAULT_AUDIT_RETENTION, DEFAULT_MAX_AUDIT_BYTES,
};
use oath_gate::{
    verify_assignment_approval_proof, Evaluator, GateInput, GateOutput, Resolver, Store,
};
use oath_publish::{BindingStore, GitHubClient, TransitionAssignmentOptions};
use oath_runner::adapter::gotest::{Adapter as GoTestAdapterImpl, GoTestParseOptions};
use oath_runner::{
    is_case_platform_exempt, load_scheduler_snapshot, GroupRecord, PersistentFailureRecord,
    Supervisor,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

#[derive(Default)]
struct GatePersistConfig {
    binding_store: Option<BindingStore>,
    audit_dir: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct GateAuditCaseDiag {
    pub id: String,
    pub status: CaseOutcomeStatus,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub diagnostic: String,
}

#[derive(Debug, Clone, Serialize)]
struct GateAuditOutcomeDiag {
    run_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    verifier_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    profile: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    purpose: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    domain_verdict: String,
    complete: bool,
    execution_error: NullableError,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    failed_cases: Vec<GateAuditCaseDiag>,
}

#[derive(Debug, Clone, Serialize)]
struct GateAuditPayload {
    schema_version: &'static str,
    scope: &'static str,
    mode: DeploymentMode,
    #[serde(skip_serializing_if = "String::is_empty")]
    eval_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    project_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    target_ref: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    base_commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    candidate_commit: String,
    status: GateStatus,
    reason_code: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    diagnostic_message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prohibited_findings: Vec<DiagnosticFinding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    review_reasons: Vec<OpenDecision>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    touched_controls: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    touched_specs: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    escaping_symlinks: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    platform_collisions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    open_obligations: Vec<OpenObligation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    open_decisions: Vec<OpenDecision>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    findings: Vec<DiagnosticFinding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    outcome_diagnostics: Vec<GateAuditOutcomeDiag>,
    evaluated_at: DateTime<Utc>,
}

fn default_profile_or_fallback(pol: &Policy) -> String {
    if !pol.default_profile.trim().is_empty() {
        pol.default_profile.clone()
    } else if let Some(first) = pol
        .required_profiles
        .as_ref()
        .and_then(|v| v.first())
        .filter(|s| !s.trim().is_empty())
    {
        first.clone()
    } else {
        "go-core".to_string()
    }
}

pub(crate) fn write_gate_audit_record<T: Serialize>(
    audit_dir: &str,
    reason_code: &str,
    payload: &T,
) -> Result<String, OathError> {
    if audit_dir.trim().is_empty() {
        return Ok(String::new());
    }
    let mut raw = serde_json::to_vec_pretty(payload).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("marshal audit payload: {e}"),
            false,
        )
    })?;
    raw.push(b'\n');
    let rec = write_audit_entry(
        audit_dir,
        &raw,
        Some(DEFAULT_MAX_AUDIT_BYTES),
        reason_code,
        DEFAULT_AUDIT_RETENTION,
    )?;
    Ok(rec.integrity_digest)
}

pub(crate) fn load_assignments(path: &str) -> Result<(AssignmentSnapshot, Resolver), OathError> {
    let raw = read_file_bounded(path, MAX_INPUT_FILE_BYTES).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("read --assignments {path:?}: {e}"),
            false,
        )
    })?;
    validate_strict_json_no_case_collisions(&raw)?;
    let peek: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&raw).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid assignments JSON: {e}"),
            false,
        )
    })?;
    if peek.contains_key("authoritative_lookup") {
        let snap: AssignmentSnapshot = decode_strict_json(&raw)?;
        return Ok((snap, Resolver::new(None)));
    }
    let store = Store::open(Some(Path::new(path)))?;
    let sum = Sha256::digest(&raw);
    let snap = store.snapshot(format!("snap-{}", hex::encode(&sum[..8])), &[]);
    Ok((snap, Resolver::new(Some(Arc::new(store)))))
}

pub fn cmd_gate<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let platform_default = default_platform();
    let parsed = match FlagSet::new("gate")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("mode", DeploymentMode::Observe.as_str())
        .string_flag("repo", ".")
        .string_flag("ref", "")
        .string_flag("base", "")
        .string_flag("candidate", "")
        .string_flag("policy", "")
        .string_flag("inventory", "")
        .string_flag("assignments", "")
        .string_flag("outcomes-dir", "")
        .string_flag("allowed-signers", "")
        .string_flag("waivers-dir", "")
        .string_flag("oracles", "")
        .string_flag("binding-store", "")
        .string_flag("scheduler-state", "")
        .string_flag("audit-dir", "")
        .bool_flag("consume-waivers", false)
        .string_flag("expected-observable-digest", "")
        .string_flag("gotest-json", "")
        .bool_flag("run-tests", false)
        .bool_flag("no-cache", false)
        .string_flag("out-receipt", "")
        .string_flag("receipt-key", "")
        .string_flag("receipt-key-id", "")
        .string_flag("regression-pointer", "")
        .string_flag("out-eval", "")
        .string_flag("platform", &platform_default)
        .string_flag("live-head", "")
        .string_flag("github-owner", "")
        .string_flag("github-repo", "")
        .int_flag("github-pr", 0)
        .string_flag("github-api-url", "")
        .string_flag("github-token-env", "GITHUB_TOKEN")
        .string_flag("out-assignments", "")
        .bool_flag("baseline-ran-on-b", false)
        .bool_flag("baseline-lost", false)
        .bool_flag("baseline-timed-out", false)
        .bool_flag("new-area", false)
        .bool_flag("has-predecessor", false)
        .string_flag("impossibility-evidence", "")
        .parse(args)
    {
        Ok(p) => p,
        Err(err) => {
            if err != "help" {
                let _ = writeln!(stderr, "oath: {err}");
            }
            return ExitCode::Incomplete.as_i32();
        }
    };

    let json_out = parsed.get_bool("json");
    let quiet = parsed.get_bool("quiet");
    let mode_flag = parsed.get_string("mode");
    let repo_dir = parsed.get_string("repo");
    let ref_flag = parsed.get_string("ref");
    let base_rev = parsed.get_string("base");
    let cand_rev = parsed.get_string("candidate");
    let policy_path = parsed.get_string("policy");
    let inventory_path = parsed.get_string("inventory");
    let assignments_path = parsed.get_string("assignments");
    let outcomes_dir = parsed.get_string("outcomes-dir");
    let signers_path = parsed.get_string("allowed-signers");
    let waivers_dir = parsed.get_string("waivers-dir");
    let oracles_path = parsed.get_string("oracles");
    let binding_store_path = parsed.get_string("binding-store");
    let scheduler_state_path = parsed.get_string("scheduler-state");
    let audit_dir = parsed.get_string("audit-dir");
    let consume_waivers = parsed.get_bool("consume-waivers");
    let expected_obs_digest = parsed.get_string("expected-observable-digest");
    let gotest_json_path = parsed.get_string("gotest-json");
    let run_tests = parsed.get_bool("run-tests");
    let no_cache = parsed.get_bool("no-cache");
    let out_receipt = parsed.get_string("out-receipt");
    let receipt_key_spec = parsed.get_string("receipt-key");
    let receipt_key_id = parsed.get_string("receipt-key-id");
    let regression_ptr_path = parsed.get_string("regression-pointer");
    let out_eval = parsed.get_string("out-eval");
    let platform_flag = parsed.get_string("platform");
    let live_head_flag = parsed.get_string("live-head");
    let gh_owner = parsed.get_string("github-owner");
    let gh_repo = parsed.get_string("github-repo");
    let gh_pr = parsed.get_int("github-pr");
    let gh_api_url = parsed.get_string("github-api-url");
    let gh_token_env = parsed.get_string("github-token-env");
    let out_assignments = parsed.get_string("out-assignments");
    let baseline_ran_on_b = parsed.get_bool("baseline-ran-on-b");
    let baseline_lost = parsed.get_bool("baseline-lost");
    let baseline_timed_out = parsed.get_bool("baseline-timed-out");
    let new_area = parsed.get_bool("new-area");
    let has_predecessor = parsed.get_bool("has-predecessor");
    let impossibility_evidence = parsed.get_string("impossibility-evidence");

    let mut persist_cfg = GatePersistConfig::default();

    let mode = match mode_flag {
        "B1" => DeploymentMode::Observe,
        "B2" => DeploymentMode::Enforced,
        other => {
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                DeploymentMode::Observe,
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                false,
                "",
                "",
                "",
                "",
                "",
                "",
                out_eval,
                Vec::new(),
                &format!("invalid --mode {other:?} (must be B1 or B2)"),
            );
        }
    };

    let now = Utc::now();

    let session = match GitSession::open(repo_dir) {
        Ok(s) => s,
        Err(err) => {
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                true,
                "",
                ref_flag,
                base_rev,
                cand_rev,
                "",
                "",
                out_eval,
                Vec::new(),
                &format!("open repo: {err}"),
            );
        }
    };

    // Validate optional separate R52 raw audit directory strictly outside the repo working tree.
    let trimmed_audit = audit_dir.trim();
    if !trimmed_audit.is_empty() {
        if is_path_inside_dir(trimmed_audit, session.repo_root()) {
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                false,
                "",
                ref_flag,
                base_rev,
                cand_rev,
                "",
                "",
                out_eval,
                Vec::new(),
                &format!(
                    "--audit-dir {trimmed_audit:?} must be outside repository working tree {:?} (R52)",
                    session.repo_root()
                ),
            );
        }
        if let Err(v_err) = validate_audit_dir_path(trimmed_audit) {
            let (st, rc, retry) =
                gate_err_details(&v_err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                "",
                ref_flag,
                base_rev,
                cand_rev,
                "",
                "",
                out_eval,
                Vec::new(),
                &format!("invalid --audit-dir {trimmed_audit:?}: {v_err}"),
            );
        }
        persist_cfg.audit_dir = trimmed_audit.to_string();
    }

    let cand_ref = if cand_rev.is_empty() {
        "HEAD"
    } else {
        cand_rev
    };
    let cand_oid_obj = match session.resolve_rev_cli(cand_ref) {
        Ok(o) => o,
        Err(err) => {
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                GateStatus::Inconclusive,
                REASON_BASELINE_UNAVAILABLE,
                false,
                "",
                ref_flag,
                base_rev,
                "",
                "",
                "",
                out_eval,
                Vec::new(),
                &format!("resolve candidate {cand_ref:?}: {err}"),
            );
        }
    };
    let cand_oid = cand_oid_obj.to_hex_string();

    let mut target_ref = if ref_flag.is_empty() {
        DEFAULT_TARGET_REF.to_string()
    } else {
        ref_flag.to_string()
    };

    let base_oid_obj = if !base_rev.is_empty() {
        match session.resolve_rev_cli(base_rev) {
            Ok(o) => o,
            Err(err) => {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::Inconclusive,
                    REASON_BASELINE_UNAVAILABLE,
                    false,
                    "",
                    &target_ref,
                    "",
                    &cand_oid,
                    "",
                    "",
                    out_eval,
                    Vec::new(),
                    &format!("resolve base {base_rev:?}: {err}"),
                );
            }
        }
    } else {
        match session.resolve_rev_cli(&target_ref) {
            Ok(o) => o,
            Err(err) => {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::Inconclusive,
                    REASON_BASELINE_UNAVAILABLE,
                    false,
                    "",
                    &target_ref,
                    "",
                    &cand_oid,
                    "",
                    "",
                    out_eval,
                    Vec::new(),
                    &format!("resolve base from target ref {target_ref:?}: {err}"),
                );
            }
        }
    };
    let base_oid = base_oid_obj.to_hex_string();

    // Strictly load policy from protected base B (never allowing candidate policy to authorize itself — R01).
    let (pol, pol_source) = match load_protected_policy(&session, &base_oid, policy_path, mode) {
        Ok(p) => p,
        Err(err) => {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::Inconclusive, REASON_BASELINE_UNAVAILABLE);
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                "",
                &target_ref,
                &base_oid,
                &cand_oid,
                "",
                "",
                out_eval,
                Vec::new(),
                &format!("load policy: {err}"),
            );
        }
    };
    if pol_source == "bootstrap" {
        log_diag(
            stderr,
            quiet,
            "using explicit bootstrap --policy in mode B1 (no .oath/policy.json on B)",
        );
    }
    if ref_flag.is_empty() && !pol.target_ref.is_empty() {
        target_ref = pol.target_ref.clone();
    }

    // Open optional durable BindingStore early for consumed-waiver checks (P0-12) and R43 history.
    let mut consumed_waiver_ids: HashSet<String> = HashSet::new();
    if !binding_store_path.is_empty() {
        match BindingStore::open(binding_store_path) {
            Ok(bs) => {
                consumed_waiver_ids = bs
                    .loaded_consumed_waivers()
                    .into_iter()
                    .filter_map(|(k, v)| if v { Some(k) } else { None })
                    .collect();
                persist_cfg.binding_store = Some(bs);
            }
            Err(err) => {
                let (st, rc, mut retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                if st == GateStatus::Inconclusive && rc == REASON_INFRA_FAULT {
                    retry = true;
                }
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    "",
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("open --binding-store {binding_store_path:?}: {err}"),
                );
            }
        }
    }

    // Build canonical source manifests for C and B, then diff B -> C (P1-17).
    let cand_manifest =
        match build_manifest_at_hex(&session, &cand_oid, pol.allow_submodules, pol.allow_lfs) {
            Ok(m) => m,
            Err(err) => {
                let (st, rc, retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    "",
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("build candidate source manifest: {err}"),
                );
            }
        };
    let base_manifest =
        match build_manifest_at_hex(&session, &base_oid, pol.allow_submodules, pol.allow_lfs) {
            Ok(m) => m,
            Err(err) => {
                let (st, rc, retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("build base source manifest: {err}"),
                );
            }
        };

    let base_snap = match session.open_commit(base_oid_obj) {
        Ok(s) => s,
        Err(err) => {
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                true,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("open base commit B: {err}"),
            );
        }
    };
    let cand_snap = match session.open_commit(cand_oid_obj) {
        Ok(s) => s,
        Err(err) => {
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                true,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("open candidate commit C: {err}"),
            );
        }
    };
    let diff_report = match session.diff_trees(
        base_snap.tree_oid,
        cand_snap.tree_oid,
        DiffBackendPolicy::Auto,
    ) {
        Ok(r) => r,
        Err(err) => {
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                true,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("diff tree B -> C: {err}"),
            );
        }
    };
    let diff_entries = match normalize_diff(&diff_report.entries) {
        Ok(n) => n.wire_entries,
        Err(err) => {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("normalize diff B -> C: {err}"),
            );
        }
    };

    // Parse candidate policy if .oath/policy.json changed on C (P0-12 & P0-R2 hard floor protection).
    let mut proposed_policy_digest = pol.digest.clone();
    let mut proposed_policy: Option<Policy> = None;
    match read_blob_at_hex(&session, &cand_oid, POLICY_REL_PATH) {
        Ok(Some(cand_pol_raw)) => {
            let cand_pol = match parse_policy(&cand_pol_raw) {
                Ok(p) => p,
                Err(parse_err) => {
                    let (st, rc, retry) = gate_err_details(
                        &parse_err,
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    );
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("parse candidate .oath/policy.json: {parse_err}"),
                    );
                }
            };
            if !cand_pol.digest.is_empty() {
                proposed_policy_digest = cand_pol.digest.clone();
            }
            if cand_pol.digest != pol.digest {
                proposed_policy = Some(cand_pol);
            }
        }
        Ok(None) => {
            if pol_source == "base" {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::PolicyViolation,
                    REASON_HARD_FLOOR_VIOLATION,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    "candidate deleted protected .oath/policy.json (hard floors cannot be removed)",
                );
            }
        }
        Err(cand_pol_err) => {
            let (st, rc, retry) = gate_err_details(
                &cand_pol_err,
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
            );
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!(
                    "read candidate .oath/policy.json failed (symlink or invalid object): {cand_pol_err}"
                ),
            );
        }
    }

    let parent_spec_digest = compute_spec_digest(Some(&pol), Some(&base_manifest));
    let cand_spec_digest = compute_spec_digest(Some(&pol), Some(&cand_manifest));

    // Load optional read-only --scheduler-state strictly as a BLOCKING source ONLY (R44).
    let mut sched_records: Vec<GroupRecord> = Vec::new();
    let mut sched_persistent_failures: Vec<PersistentFailureRecord> = Vec::new();
    let mut sched_load_err: Option<OathError> = None;
    let trimmed_sched = scheduler_state_path.trim();
    if !trimmed_sched.is_empty() {
        match load_scheduler_snapshot(trimmed_sched) {
            Ok((recs, pfs)) => {
                sched_records = recs;
                sched_persistent_failures = pfs;
            }
            Err(s_err) => {
                let (st, rc, _) =
                    gate_err_details(&s_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                if st == GateStatus::PolicyViolation {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        false,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!(
                            "read --scheduler-state {trimmed_sched:?} (read-only blocking source): {s_err}"
                        ),
                    );
                }
                sched_load_err = Some(s_err);
            }
        }
    }

    let mut view = AuthoritativeView {
        mode: "git_only".to_string(),
        base_commit: base_oid.clone(),
        ..AuthoritativeView::default()
    };
    view.view_digest = compute_view_digest(&view);

    // Load allowed_signers AND .oath/revocations strictly from protected B (P0-01).
    let allowed_signers =
        match load_allowed_signers(Some(&session), &base_oid, signers_path, mode) {
            Ok(s) => s,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("load allowed_signers: {err}"),
                );
            }
        };
    let req_signers = configured_required_signers(&allowed_signers);

    // Load qualified OracleControl records from .oath/oracles.json on B or --oracles (P0-15).
    let oracle_controls = match load_oracles(Some(&session), &base_oid, oracles_path, mode) {
        Ok(o) => o,
        Err(err) => {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_ORACLE_NOT_QUALIFIED);
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("load oracles: {err}"),
            );
        }
    };

    // Load optional DSSE-signed RegressionSetPointer and bind into AuthoritativeView (P1-06).
    if !regression_ptr_path.is_empty() {
        let ptr_env = match load_dsse_envelope_file(regression_ptr_path) {
            Ok(e) => e,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("load --regression-pointer {regression_ptr_path:?}: {err}"),
                );
            }
        };
        let verifier = EvidenceEnvelopeVerifier;
        match verify_and_bind_regression_pointer_for_policy(
            Some(&ptr_env),
            &verifier,
            &allowed_signers,
            &view,
            Some(&pol),
            Some(now),
        ) {
            Ok(bound) => view = bound.view,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("verify --regression-pointer {regression_ptr_path:?}: {err}"),
                );
            }
        }
    }

    if mode == DeploymentMode::Enforced && (!gotest_json_path.is_empty() || run_tests) {
        return emit_gate_early_with_persist(
            &persist_cfg,
            json_out,
            quiet,
            stdout,
            stderr,
            mode,
            GateStatus::PolicyViolation,
            REASON_UNVERIFIED_ISOLATION,
            false,
            &pol.project_id,
            &target_ref,
            &base_oid,
            &cand_oid,
            &cand_manifest.tree_oid,
            &pol.digest,
            out_eval,
            Vec::new(),
            "--gotest-json and --run-tests are not permitted as enforced B2 evidence; provide signed Tier 2+ DSSE envelopes via --outcomes-dir",
        );
    }

    // Load accepted inventory strictly anchored to protected base B (P0-4).
    if !inventory_path.is_empty() && is_path_inside_dir(inventory_path, session.repo_root()) {
        return emit_gate_early_with_persist(
            &persist_cfg,
            json_out,
            quiet,
            stdout,
            stderr,
            mode,
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            false,
            &pol.project_id,
            &target_ref,
            &base_oid,
            &cand_oid,
            &cand_manifest.tree_oid,
            &pol.digest,
            out_eval,
            Vec::new(),
            &format!(
                "--inventory {inventory_path:?} must not point inside repository working tree {:?} (P0-4)",
                session.repo_root()
            ),
        );
    }

    let mut accepted_inv = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: pol.default_profile.clone(),
        platform: platform_flag.to_string(),
        ..Inventory::default()
    };
    let mut has_base_inventory = false;
    let mut inv_loaded = false;

    match read_blob_at_hex(&session, &base_oid, ".oath/inventory.json") {
        Ok(Some(base_inv_raw)) => {
            has_base_inventory = true;
            if !inventory_path.is_empty() && mode == DeploymentMode::Enforced {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!(
                        "--inventory override rejected in Mode B2 because protected base {base_oid} commits .oath/inventory.json (P0-4)"
                    ),
                );
            }
            if inventory_path.is_empty() || mode == DeploymentMode::Enforced {
                match decode_strict_json::<Inventory>(&base_inv_raw) {
                    Ok(inv) => {
                        inv_loaded = !inv.cases.is_empty();
                        accepted_inv = inv;
                    }
                    Err(err) => {
                        let (st, rc, retry) = gate_err_details(
                            &err,
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        );
                        return emit_gate_early_with_persist(
                            &persist_cfg,
                            json_out,
                            quiet,
                            stdout,
                            stderr,
                            mode,
                            st,
                            &rc,
                            retry,
                            &pol.project_id,
                            &target_ref,
                            &base_oid,
                            &cand_oid,
                            &cand_manifest.tree_oid,
                            &pol.digest,
                            out_eval,
                            Vec::new(),
                            &format!("decode protected .oath/inventory.json on base {base_oid}: {err}"),
                        );
                    }
                }
            }
        }
        Ok(None) => {}
        Err(base_inv_err) => {
            let (st, rc, retry) = gate_err_details(
                &base_inv_err,
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
            );
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!(
                    "read protected .oath/inventory.json on base {base_oid} failed: {base_inv_err}"
                ),
            );
        }
    }
    if !inventory_path.is_empty() && (!has_base_inventory || mode != DeploymentMode::Enforced) {
        let raw_inv = match read_file_bounded(inventory_path, MAX_INPUT_FILE_BYTES) {
            Ok(b) => b,
            Err(err) => {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("read --inventory {inventory_path:?}: {err}"),
                );
            }
        };
        match decode_strict_json::<Inventory>(&raw_inv) {
            Ok(inv) => {
                inv_loaded = !inv.cases.is_empty();
                accepted_inv = inv;
            }
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("decode --inventory {inventory_path:?}: {err}"),
                );
            }
        }
    }

    // Hardened 3-path profile enrollment validation (R13/R14, P1-8).
    let imp_ev = impossibility_evidence.trim();
    let has_enroll_flags = baseline_ran_on_b
        || baseline_lost
        || baseline_timed_out
        || new_area
        || has_predecessor
        || !imp_ev.is_empty();
    if baseline_ran_on_b && (new_area || baseline_lost || baseline_timed_out || !imp_ev.is_empty())
    {
        return emit_gate_early_with_persist(
            &persist_cfg,
            json_out,
            quiet,
            stdout,
            stderr,
            mode,
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            false,
            &pol.project_id,
            &target_ref,
            &base_oid,
            &cand_oid,
            &cand_manifest.tree_oid,
            &pol.digest,
            out_eval,
            Vec::new(),
            "contradictory R13/R14 enrollment flags: --baseline-ran-on-b cannot be combined with --new-area, --baseline-lost, --baseline-timed-out, or --impossibility-evidence",
        );
    }
    if has_base_inventory && (new_area || !imp_ev.is_empty()) {
        return emit_gate_early_with_persist(
            &persist_cfg,
            json_out,
            quiet,
            stdout,
            stderr,
            mode,
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            false,
            &pol.project_id,
            &target_ref,
            &base_oid,
            &cand_oid,
            &cand_manifest.tree_oid,
            &pol.digest,
            out_eval,
            Vec::new(),
            "enrollment flag --new-area/--impossibility-evidence invalid: protected base B already commits .oath/inventory.json",
        );
    }
    if baseline_ran_on_b && !inv_loaded {
        return emit_gate_early_with_persist(
            &persist_cfg,
            json_out,
            quiet,
            stdout,
            stderr,
            mode,
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
            false,
            &pol.project_id,
            &target_ref,
            &base_oid,
            &cand_oid,
            &cand_manifest.tree_oid,
            &pol.digest,
            out_eval,
            Vec::new(),
            "--baseline-ran-on-b requires a non-empty baseline inventory on protected base B or external starting inventory",
        );
    }
    if has_enroll_flags {
        let enroll_req = EnrollmentRequest {
            profile: default_profile_or_fallback(&pol),
            root_manifest_absent_on_b: new_area && !has_base_inventory,
            has_predecessor_or_history: has_predecessor || has_base_inventory,
            has_inherited_obligations: has_predecessor || has_base_inventory,
            baseline_lost,
            technical_impossibility: !imp_ev.is_empty(),
            impossibility_evidence: imp_ev.to_string(),
            baseline_ran_on_b: baseline_ran_on_b && inv_loaded,
            baseline_timed_out,
            independent_inventory: if inv_loaded {
                Some(accepted_inv.clone())
            } else {
                None
            },
            candidate_derived_list: false,
            migration_mapped_and_auth: false,
        };
        if let Err(enr_err) = validate_enrollment(&enroll_req) {
            let (st, rc, retry) =
                gate_err_details(&enr_err, GateStatus::Inconclusive, REASON_BASELINE_UNAVAILABLE);
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("profile enrollment blocked (R13/R14): {enr_err}"),
            );
        }
    }

    // Load assignment snapshot (from --assignments file OR live GitHub PR review API).
    let want_gh_assign = !gh_owner.trim().is_empty() || !gh_repo.trim().is_empty() || gh_pr > 0;
    if !assignments_path.is_empty() && want_gh_assign {
        return emit_gate_early_with_persist(
            &persist_cfg,
            json_out,
            quiet,
            stdout,
            stderr,
            mode,
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            false,
            &pol.project_id,
            &target_ref,
            &base_oid,
            &cand_oid,
            &cand_manifest.tree_oid,
            &pol.digest,
            out_eval,
            Vec::new(),
            "cannot combine --assignments with --github-owner/--github-repo/--github-pr",
        );
    }

    let (snap, resolver) = if !assignments_path.is_empty() {
        let (loaded_snap, loaded_resolver) = match load_assignments(assignments_path) {
            Ok(res) => res,
            Err(err) => {
                let (st, rc, retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_ASSIGNMENT_INVALID);
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("load --assignments {assignments_path:?}: {err}"),
                );
            }
        };
        if mode == DeploymentMode::Enforced
            && let Some(recs) = loaded_snap.assignments.as_deref()
        {
            for rec in recs {
                if matches!(
                    rec.state,
                    AssignmentState::Approved
                        | AssignmentState::ReturnedToParent
                        | AssignmentState::Withdrawn
                        | AssignmentState::Superseded
                ) && let Err(proof_err) =
                    verify_assignment_approval_proof(rec, &allowed_signers, now)
                {
                    let (st, rc, retry) = gate_err_details(
                        &proof_err,
                        GateStatus::PolicyViolation,
                        REASON_ASSIGNMENT_INVALID,
                    );
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!(
                            "verify assignment authorization_proof for {:?}: {proof_err}",
                            rec.key.change_id
                        ),
                    );
                }
            }
        }
        (loaded_snap, loaded_resolver)
    } else if want_gh_assign {
        let mut gh_client = GitHubClient::new(gh_owner.trim(), gh_repo.trim())
            .with_token(std::env::var(gh_token_env.trim()).unwrap_or_default());
        if !gh_api_url.trim().is_empty() {
            gh_client = gh_client.with_base_url(gh_api_url.trim());
        }
        let opts = TransitionAssignmentOptions {
            project_id: pol.project_id.clone(),
            parent_spec_digest: parent_spec_digest.clone(),
        };
        let (gh_snap, gh_err) = gh_client.fetch_pull_request_assignments_for_transition(
            gh_pr.max(0) as u64,
            &target_ref,
            &base_oid,
            &cand_oid,
            &allowed_signers,
            &opts,
        );
        if let Some(err) = gh_err {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::Inconclusive, REASON_ASSIGNMENT_MISSING);
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("fetch GitHub PR #{gh_pr} assignments: {err}"),
            );
        }
        if !out_assignments.is_empty()
            && let Ok(mut raw_snap) = serde_json::to_vec_pretty(&gh_snap)
        {
            raw_snap.push(b'\n');
            let _ = write_file_atomic(out_assignments, &raw_snap, 0o600);
        }
        if mode == DeploymentMode::Enforced
            && pol.require_personal_sig
            && let Some(recs) = gh_snap.assignments.as_deref()
        {
            for rec in recs {
                if matches!(
                    rec.state,
                    AssignmentState::Approved
                        | AssignmentState::ReturnedToParent
                        | AssignmentState::Withdrawn
                        | AssignmentState::Superseded
                ) && let Err(proof_err) =
                    verify_assignment_approval_proof(rec, &allowed_signers, now)
                {
                    let (st, rc, retry) = gate_err_details(
                        &proof_err,
                        GateStatus::PolicyViolation,
                        REASON_ASSIGNMENT_INVALID,
                    );
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!(
                            "verify GitHub assignment personal signature for {:?}: {proof_err}",
                            rec.key.change_id
                        ),
                    );
                }
            }
        }
        (gh_snap, Resolver::new(None))
    } else {
        (
            AssignmentSnapshot {
                authoritative_lookup: false,
                ..AssignmentSnapshot::default()
            },
            Resolver::new(None),
        )
    };

    // Load and cryptographically verify DSSE VerifierOutcome envelopes from --outcomes-dir.
    let mut outcomes: Vec<Option<VerifierOutcome>> = Vec::new();
    let mut verified_signers: HashMap<String, SignerIdentity> = HashMap::new();
    if !outcomes_dir.is_empty() {
        let files = match list_json_files_sorted(outcomes_dir) {
            Ok(f) => f,
            Err(err) => {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("list --outcomes-dir {outcomes_dir:?}: {err}"),
                );
            }
        };
        for fp in files {
            let env = match load_dsse_envelope_file(&fp) {
                Ok(e) => e,
                Err(err) => {
                    let (st, rc, retry) = gate_err_details(
                        &err,
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    );
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("invalid outcome envelope {fp:?}: {err}"),
                    );
                }
            };
            let (stmt, signer) = match verify_envelope(
                &env,
                SSHSIG_NAMESPACE_VERIFIER,
                &allowed_signers,
                &["verifier", "publisher"],
            ) {
                Ok(res) => res,
                Err(err) => {
                    let (st, rc, retry) = gate_err_details(
                        &err,
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    );
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("verify outcome envelope {fp:?}: {err}"),
                    );
                }
            };
            if stmt.predicate_type != PREDICATE_TYPE_VERIFIER_OUTCOME {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!(
                        "outcome envelope {fp:?} has unexpected predicateType {:?}",
                        stmt.predicate_type
                    ),
                );
            }
            let pred_bytes = stmt.predicate.get().as_bytes();
            let vo = match validate_verifier_outcome(pred_bytes, &pol.salt, expected_obs_digest) {
                Ok(v) => v,
                Err(err) => {
                    let (st, rc, retry) = gate_err_details(
                        &err,
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    );
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("validate verifier outcome {fp:?}: {err}"),
                    );
                }
            };
            let mut want_subject = vo.manifest_digest.clone();
            if vo.subject_kind == SubjectKind::Implementation {
                want_subject = cand_manifest.digest.clone();
                if vo.manifest_digest != cand_manifest.digest {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        GateStatus::PolicyViolation,
                        REASON_OBSERVABLE_INPUTS_MISMATCH,
                        false,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("outcome {fp:?} manifest_digest does not match candidate manifest"),
                    );
                }
            }
            if !statement_has_subject_sha256(&stmt, &want_subject) {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::PolicyViolation,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!(
                        "outcome envelope {fp:?} subject does not bind manifest sha256 {want_subject}"
                    ),
                );
            }
            verified_signers.insert(vo.run_id.clone(), signer);
            outcomes.push(Some(vo));
        }
    }

    // Optional raw --gotest-json or --run-tests (strictly advisory Tier 1 observation in B1).
    if !gotest_json_path.is_empty() || run_tests {
        let run_id = format!("b1-obs-{}", now.timestamp_nanos_opt().unwrap_or(0));
        let pre_decl = pol.pre_declared_platform_map.clone().unwrap_or_default();
        let run_res = if !gotest_json_path.is_empty() {
            let mut f = match File::open(gotest_json_path) {
                Ok(f) => f,
                Err(err) => {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        false,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("open --gotest-json {gotest_json_path:?}: {err}"),
                    );
                }
            };
            let adp = GoTestAdapterImpl::new();
            let parse_res = match adp.parse_stream(
                &mut f,
                &GoTestParseOptions {
                    platform: platform_flag.to_string(),
                    purpose: "b1_observation".to_string(),
                    independent_observer: false,
                    pre_declared_platforms: pre_decl.clone(),
                    ..GoTestParseOptions::default()
                },
            ) {
                Ok(r) if r.stream_valid => r,
                _ => {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        false,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("parse --gotest-json {gotest_json_path:?} failed"),
                    );
                }
            };
            let mut verdict = DomainVerdict::Pass;
            if !parse_res.build_failed_pkgs.is_empty()
                || !parse_res.early_exit_pkgs.is_empty()
                || parse_res.zero_case_suite
                || !parse_res.duplicate_cases.is_empty()
            {
                verdict = DomainVerdict::Fail;
            }
            for oc in &parse_res.observed_cases {
                if oc.status == CaseOutcomeStatus::Pass {
                    continue;
                }
                if oc.status == CaseOutcomeStatus::Skip
                    && is_case_platform_exempt(&oc.id, platform_flag, &pre_decl)
                {
                    continue;
                }
                verdict = DomainVerdict::Fail;
                break;
            }
            Some(oath_core::RunResult {
                run_id,
                exit_code: 0,
                timed_out: false,
                stream_truncated: false,
                stream_closed_cleanly: true,
                infra_fault: false,
                infra_fault_reason: String::new(),
                environment_digest: String::new(),
                invocation_digest: String::new(),
                command_digest: String::new(),
                raw_stdout: Vec::new(),
                raw_stderr: Vec::new(),
                observed_cases: parse_res.observed_cases,
                case_claim_links: parse_res.case_claim_links,
                unmapped_claims: parse_res.unmapped_claims,
                execution_error: NullableError::null(),
                domain_verdict: verdict,
            })
        } else {
            let iso_dir = match tempfile::Builder::new()
                .prefix("oath-gate-run-")
                .tempdir()
            {
                Ok(d) => d,
                Err(err) => {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        true,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("create isolated checkout dir: {err}"),
                    );
                }
            };
            if let Err(mat_err) = session.materialize_isolated_checkout(cand_oid_obj, iso_dir.path())
            {
                let oerr = git_err_to_oath(mat_err);
                let (st, rc, retry) =
                    gate_err_details(&oerr, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    st,
                    &rc,
                    retry,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("materialize candidate {cand_oid}: {oerr}"),
                );
            }
            let sup = Supervisor::new(Arc::new(GoTestAdapterImpl::new()));
            let spec = RunSpec {
                project_id: pol.project_id.clone(),
                run_id,
                shard_id: "obs-0".to_string(),
                work_dir: iso_dir.path().to_string_lossy().to_string(),
                command: String::new(),
                args: Vec::new(),
                allowed_env: BTreeMap::new(),
                platform: platform_flag.to_string(),
                profile: pol.default_profile.clone(),
                purpose: "b1_observation".to_string(),
                group: "observation".to_string(),
                trust_domain: "local-observation".to_string(),
                isolation_tier: IsolationTier::Tier1,
                isolation_props: IsolationProperties::default(),
                no_cache,
                build_cache_dir: String::new(),
                timeout_ms: 5 * 60 * 1000,
                max_output_bytes: 0,
                expected_packages: Vec::new(),
                expected_scope: Vec::new(),
                pre_declared_platforms: pre_decl,
                claim_mappings: BTreeMap::new(),
            };
            match sup.run_go_test(&spec, &["./...".to_string()]) {
                Ok(r) => Some(r),
                Err(err) => {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        true,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("run tests: {err}"),
                    );
                }
            }
        };

        if let Some(rr) = run_res {
            outcomes.push(Some(VerifierOutcome {
                schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
                project_id: pol.project_id.clone(),
                subject_kind: SubjectKind::Implementation,
                manifest_digest: cand_manifest.digest.clone(),
                purpose: "b1_observation".to_string(),
                group: "observation".to_string(),
                obligation_revision: "observation".to_string(),
                dependency_manifest_digest: cand_manifest.digest.clone(),
                policy_digest: pol.digest.clone(),
                spec_identity: cand_spec_digest.clone(),
                trust_epoch: pol.trust_epoch,
                salt: pol.salt.clone(),
                observable_inputs_digest: cand_manifest.digest.clone(),
                run_id: rr.run_id,
                shard_id: "obs-0".to_string(),
                verifier_id: "local-gotest-advisory".to_string(),
                verifier_binary_digest: rr.command_digest.clone(),
                checker_id: "gotest".to_string(),
                checker_digest: rr.command_digest,
                invocation_digest: rr.invocation_digest,
                environment_digest: rr.environment_digest,
                platform: platform_flag.to_string(),
                profile: pol.default_profile.clone(),
                actual_isolation_tier: IsolationTier::Tier1,
                actual_isolation_props: IsolationProperties::default(),
                trust_domain: "local-observation".to_string(),
                evidence_kind: "go_test_json".to_string(),
                coverage_mode: String::new(),
                toolchain_constraint: String::new(),
                proof_format: String::new(),
                oracle_independence: "candidate_self".to_string(),
                independent_observer: false,
                complete: true,
                bounds: oath_core::Counter(0),
                seed: String::new(),
                replay_status: "not_applicable".to_string(),
                observed_assumptions: None,
                permitted_assumptions: None,
                observed_axioms: None,
                permitted_axioms: None,
                domain_verdict: rr.domain_verdict,
                execution_error: rr.execution_error,
                design: None,
                implementation: Some(ImplOutcomePayload {
                    producing_commit: cand_oid.clone(),
                    candidate_tree: cand_manifest.tree_oid.clone(),
                    source_manifest: cand_manifest.clone(),
                    tested_object_digest: cand_manifest.digest.clone(),
                    build_provenance_digest: String::new(),
                    effective_config_digest: pol.digest.clone(),
                    observable_git_inputs: None,
                    expected_scope: None,
                    observed_cases: Some(rr.observed_cases),
                    case_claim_links: None,
                }),
            }));
        }
    }

    // Load and cryptographically verify detached DSSE Waiver envelopes from --waivers-dir (P0-12).
    let mut waivers: Vec<Option<Waiver>> = Vec::new();
    let mut verified_waiver_signers: HashMap<String, Vec<SignerIdentity>> = HashMap::new();
    if !waivers_dir.is_empty() {
        let files = match list_json_files_sorted(waivers_dir) {
            Ok(f) => f,
            Err(err) => {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("list --waivers-dir {waivers_dir:?}: {err}"),
                );
            }
        };
        let min_quorum = pol.required_review_quorum.0.max(1) as usize;
        let waiver_roles = &["maintainer", "publisher", "owner", "security"];
        for fp in files {
            let env = match load_dsse_envelope_file(&fp) {
                Ok(e) => e,
                Err(err) => {
                    let (st, rc, retry) =
                        gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("invalid waiver envelope {fp:?}: {err}"),
                    );
                }
            };
            let (stmt, signers) = match verify_envelope_quorum(
                &env,
                SSHSIG_NAMESPACE_WAIVER,
                &allowed_signers,
                waiver_roles,
                min_quorum,
                now,
            ) {
                Ok(res) => res,
                Err(err) => {
                    let (st, rc, retry) =
                        gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("verify waiver envelope {fp:?}: {err}"),
                    );
                }
            };
            if stmt.predicate_type != PREDICATE_TYPE_WAIVER {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::PolicyViolation,
                    REASON_WAIVER_INVALID,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!(
                        "waiver envelope {fp:?} has unexpected predicateType {:?}",
                        stmt.predicate_type
                    ),
                );
            }
            let pred_bytes = stmt.predicate.get().as_bytes();
            let pred_hex = hex::encode(Sha256::digest(pred_bytes));
            if !statement_has_subject_sha256(&stmt, &pred_hex) {
                return emit_gate_early_with_persist(
                    &persist_cfg,
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    mode,
                    GateStatus::PolicyViolation,
                    REASON_WAIVER_INVALID,
                    false,
                    &pol.project_id,
                    &target_ref,
                    &base_oid,
                    &cand_oid,
                    &cand_manifest.tree_oid,
                    &pol.digest,
                    out_eval,
                    Vec::new(),
                    &format!("waiver envelope {fp:?} subject does not bind waiver payload digest"),
                );
            }
            let w: Waiver = match decode_strict_json(pred_bytes) {
                Ok(w) => w,
                Err(err) => {
                    let (st, rc, retry) =
                        gate_err_details(&err, GateStatus::PolicyViolation, REASON_WAIVER_INVALID);
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        st,
                        &rc,
                        retry,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("decode waiver payload {fp:?}: {err}"),
                    );
                }
            };
            verified_waiver_signers.insert(w.waiver_id.clone(), signers);
            waivers.push(Some(w));
        }
    }

    // Determine live head for staleness check (P1-17).
    let mut live_head = live_head_flag.to_string();
    if live_head.is_empty() {
        match session.resolve_rev_cli(&target_ref) {
            Ok(ref_oid_obj) => {
                let ref_oid = ref_oid_obj.to_hex_string();
                if ref_oid != base_oid {
                    live_head = ref_oid;
                }
            }
            Err(ref_err) => {
                if mode == DeploymentMode::Enforced {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        GateStatus::Inconclusive,
                        REASON_BASELINE_UNAVAILABLE,
                        true,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!("resolve live target ref {target_ref:?}: {ref_err}"),
                    );
                }
            }
        }
    }

    let ev = Evaluator::new(Some(resolver));
    let mut out = ev.evaluate(&GateInput {
        mode,
        scope: "gate".to_string(),
        project_id: pol.project_id.clone(),
        target_ref: target_ref.clone(),
        base_commit: base_oid.clone(),
        candidate_commit: cand_oid.clone(),
        live_head_commit: live_head,
        view: view.clone(),
        live_view_digest: view.view_digest.clone(),
        policy: Some(pol.clone()),
        proposed_policy,
        proposed_policy_digest: proposed_policy_digest.clone(),
        parent_spec_digest: parent_spec_digest.clone(),
        candidate_spec_digest: cand_spec_digest.clone(),
        detached_spec_digest: String::new(),
        expected_observable_digest: expected_obs_digest.to_string(),
        source_manifest: Some(cand_manifest.clone()),
        diff: diff_entries,
        assignment_snapshot: snap,
        accepted_inventory: accepted_inv,
        signed_requirements: Inventory::default(),
        authorized_renames: BTreeMap::new(),
        authorized_retires: BTreeMap::new(),
        approved_additions: Vec::new(),
        oracle_controls,
        verifier_outcomes: outcomes.clone(),
        verified_signers,
        configured_required_signers: req_signers,
        waivers,
        verified_waiver_signers,
        consumed_waiver_ids,
        platform: platform_flag.to_string(),
        cross_job_import_used: false,
        cross_job_provenance_ok: false,
        selective_reuse_used: false,
        selective_reuse_proven: false,
        now,
    });

    // P1-8 / R13-R14: Never allow Mode B2 to admit StatusEligible without inventory or enrollment.
    if mode == DeploymentMode::Enforced
        && out.status == GateStatus::Eligible
        && !has_base_inventory
        && !inv_loaded
        && !has_enroll_flags
    {
        let enroll_req = EnrollmentRequest {
            profile: default_profile_or_fallback(&pol),
            root_manifest_absent_on_b: false,
            has_predecessor_or_history: false,
            has_inherited_obligations: false,
            baseline_lost: false,
            technical_impossibility: false,
            impossibility_evidence: String::new(),
            baseline_ran_on_b: false,
            baseline_timed_out: false,
            independent_inventory: None,
            candidate_derived_list: false,
            migration_mapped_and_auth: false,
        };
        if let Err(enr_err) = validate_enrollment(&enroll_req) {
            let (st, rc, retry) =
                gate_err_details(&enr_err, GateStatus::Inconclusive, REASON_BASELINE_UNAVAILABLE);
            return emit_gate_early_with_persist(
                &persist_cfg,
                json_out,
                quiet,
                stdout,
                stderr,
                mode,
                st,
                &rc,
                retry,
                &pol.project_id,
                &target_ref,
                &base_oid,
                &cand_oid,
                &cand_manifest.tree_oid,
                &pol.digest,
                out_eval,
                Vec::new(),
                &format!("profile enrollment blocked (R13/R14): {enr_err}"),
            );
        }
    }

    // R44 read-only blocking enforcement from --scheduler-state (NEVER grants admission!).
    if !trimmed_sched.is_empty()
        && out.status != GateStatus::PolicyViolation
        && out.status != GateStatus::Stale
    {
        let ensure_eval = |out: &mut GateOutput| {
            if out.evaluation.is_none() {
                let id_input = format!(
                    "{}|{target_ref}|{base_oid}|{cand_oid}|sched-block|{}",
                    pol.project_id,
                    now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
                );
                let id_sum = Sha256::digest(id_input.as_bytes());
                out.evaluation = Some(GateEvaluation {
                    schema_version: SCHEMA_VERSION_GATE_EVALUATION.to_string(),
                    eval_id: format!("eval-{}", hex::encode(&id_sum[..12])),
                    project_id: pol.project_id.clone(),
                    target_ref: target_ref.clone(),
                    base_commit: base_oid.clone(),
                    candidate_commit: cand_oid.clone(),
                    candidate_tree: cand_manifest.tree_oid.clone(),
                    view: view.clone(),
                    status: out.status,
                    reason_code: out.reason_code.clone(),
                    retryable: out.retryable,
                    active_policy_digest: pol.digest.clone(),
                    expected_spec_digest: parent_spec_digest.clone(),
                    actual_spec_digest: cand_spec_digest.clone(),
                    existing_outcome_digests: None,
                    open_obligations: None,
                    open_decisions: None,
                    findings: None,
                    audit_record_digest: String::new(),
                    evaluated_at: now,
                });
            }
        };

        if let Some(ref s_err) = sched_load_err {
            if out.status != GateStatus::Failed {
                log_diag(
                    stderr,
                    quiet,
                    &format!("read --scheduler-state {trimmed_sched:?} failed (blocking admission): {s_err}"),
                );
                out.status = GateStatus::Inconclusive;
                out.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
                out.exit_code = ExitCode::Incomplete.as_i32();
                out.receipt = None;
                ensure_eval(&mut out);
                let ev_obj = out.evaluation.as_mut().unwrap();
                ev_obj.status = GateStatus::Inconclusive;
                ev_obj.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
                ev_obj.retryable = false;
                ev_obj
                    .open_obligations
                    .get_or_insert_with(Vec::new)
                    .push(OpenObligation {
                        id: "scheduler_state".to_string(),
                        kind: "scheduler_state_unavailable".to_string(),
                        reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                        detail: "required_scheduler_state_unavailable".to_string(),
                    });
                let f = DiagnosticFinding {
                    reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                    case_id: String::new(),
                    path: String::new(),
                    retryable: false,
                    counterexample: String::new(),
                };
                let mut findings = ev_obj.findings.take().unwrap_or_default();
                findings.insert(0, f);
                ev_obj.findings = Some(findings.clone());
                out.findings = findings.clone();
                out.cli_summary.status = GateStatus::Inconclusive;
                out.cli_summary.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                out.cli_summary.retryable = false;
                out.cli_summary.receipt_hash.clear();
                out.cli_summary.findings = Some(findings);
            }
        } else {
            let cand_tree_content_digest = match compute_tree_content_canonical(&cand_manifest) {
                Ok((_, d)) => d,
                Err(tree_err) => {
                    return emit_gate_early_with_persist(
                        &persist_cfg,
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        mode,
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        true,
                        &pol.project_id,
                        &target_ref,
                        &base_oid,
                        &cand_oid,
                        &cand_manifest.tree_oid,
                        &pol.digest,
                        out_eval,
                        Vec::new(),
                        &format!(
                            "compute candidate tree content digest for --scheduler-state check: {tree_err}"
                        ),
                    );
                }
            };
            let mut matched_v2_pf: Option<&PersistentFailureRecord> = None;
            let mut unresolved_legacy_pf: Option<&PersistentFailureRecord> = None;
            for pf in &sched_persistent_failures {
                if pf.project_id != pol.project_id {
                    continue;
                }
                if pf.digest_version < 2
                    || pf.tree_content_digest.is_empty()
                    || pf.policy_digest.is_empty()
                    || pf.spec_identity.is_empty()
                {
                    if unresolved_legacy_pf.is_none() {
                        unresolved_legacy_pf = Some(pf);
                    }
                    continue;
                }
                if matches_gate_persistent_failure(
                    pf,
                    &pol,
                    &cand_tree_content_digest,
                    &cand_spec_digest,
                    platform_flag,
                ) {
                    matched_v2_pf = Some(pf);
                    break;
                }
            }

            if let Some(pf) = matched_v2_pf {
                let ob = OpenObligation {
                    id: pf.originating_run_id.clone(),
                    kind: "persistent_domain_failure".to_string(),
                    reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                    detail: format!("originating_run_id={}", pf.originating_run_id),
                };
                if out.status != GateStatus::Failed {
                    out.status = GateStatus::Failed;
                    out.reason_code = REASON_REQUIRED_CASE_FAILED.to_string();
                    out.exit_code = ExitCode::Failed.as_i32();
                    out.receipt = None;
                    ensure_eval(&mut out);
                    let ev_obj = out.evaluation.as_mut().unwrap();
                    ev_obj.status = GateStatus::Failed;
                    ev_obj.reason_code = REASON_REQUIRED_CASE_FAILED.to_string();
                    ev_obj.retryable = false;
                    ev_obj.open_obligations.get_or_insert_with(Vec::new).push(ob);
                    let f = DiagnosticFinding {
                        reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                        case_id: pf.originating_run_id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    };
                    let mut findings = ev_obj.findings.take().unwrap_or_default();
                    findings.insert(0, f);
                    ev_obj.findings = Some(findings.clone());
                    out.findings = findings.clone();
                    out.cli_summary.status = GateStatus::Failed;
                    out.cli_summary.reason = REASON_REQUIRED_CASE_FAILED.to_string();
                    out.cli_summary.retryable = false;
                    out.cli_summary.case_id = pf.originating_run_id.clone();
                    out.cli_summary.receipt_hash.clear();
                    out.cli_summary.findings = Some(findings);
                } else if let Some(ev_obj) = out.evaluation.as_mut() {
                    let obs = ev_obj.open_obligations.get_or_insert_with(Vec::new);
                    if !obs.iter().any(|e| e.id == pf.originating_run_id) {
                        obs.push(ob);
                    }
                }
            } else if let Some(pf) = unresolved_legacy_pf
                && out.status != GateStatus::Failed
            {
                out.status = GateStatus::Inconclusive;
                out.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
                out.exit_code = ExitCode::Incomplete.as_i32();
                out.receipt = None;
                ensure_eval(&mut out);
                let ev_obj = out.evaluation.as_mut().unwrap();
                ev_obj.status = GateStatus::Inconclusive;
                ev_obj.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
                ev_obj.retryable = false;
                ev_obj
                    .open_obligations
                    .get_or_insert_with(Vec::new)
                    .push(OpenObligation {
                        id: pf.originating_run_id.clone(),
                        kind: "legacy_persistent_failure".to_string(),
                        reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                        detail: format!(
                            "unresolved_legacy_v1_originating_run_id={}",
                            pf.originating_run_id
                        ),
                    });
                let f = DiagnosticFinding {
                    reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                    case_id: pf.originating_run_id.clone(),
                    path: String::new(),
                    retryable: false,
                    counterexample: String::new(),
                };
                let mut findings = ev_obj.findings.take().unwrap_or_default();
                findings.insert(0, f);
                ev_obj.findings = Some(findings.clone());
                out.findings = findings.clone();
                out.cli_summary.status = GateStatus::Inconclusive;
                out.cli_summary.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                out.cli_summary.retryable = false;
                out.cli_summary.case_id = pf.originating_run_id.clone();
                out.cli_summary.receipt_hash.clear();
                out.cli_summary.findings = Some(findings);
            } else if out.status == GateStatus::Eligible {
                let commit_group = format!("commit:{cand_oid}");
                for rec in &sched_records {
                    if !rec.frozen || rec.key.project_id != pol.project_id {
                        continue;
                    }
                    if rec.key.group != commit_group && rec.key.group.starts_with("commit:") {
                        continue;
                    }
                    let mut freeze_rc = safe_reason_code(&rec.freeze_reason).to_string();
                    if freeze_rc == REASON_POLICY_VIOLATION && rec.freeze_reason.is_empty() {
                        freeze_rc = REASON_AUTHORITATIVE_CONFLICT.to_string();
                    }
                    out.status = GateStatus::Inconclusive;
                    out.reason_code = freeze_rc.clone();
                    out.exit_code = ExitCode::Incomplete.as_i32();
                    out.receipt = None;
                    ensure_eval(&mut out);
                    let ev_obj = out.evaluation.as_mut().unwrap();
                    ev_obj.status = GateStatus::Inconclusive;
                    ev_obj.reason_code = freeze_rc.clone();
                    ev_obj.retryable = false;
                    ev_obj
                        .open_obligations
                        .get_or_insert_with(Vec::new)
                        .push(OpenObligation {
                            id: rec.active_run_id.clone(),
                            kind: "frozen_execution_group".to_string(),
                            reason_code: freeze_rc.clone(),
                            detail: format!("originating_run_id={}", rec.active_run_id),
                        });
                    let f = vec![DiagnosticFinding {
                        reason_code: freeze_rc.clone(),
                        case_id: rec.active_run_id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    }];
                    ev_obj.findings = Some(f.clone());
                    out.findings = f.clone();
                    out.cli_summary.status = GateStatus::Inconclusive;
                    out.cli_summary.reason = freeze_rc;
                    out.cli_summary.retryable = false;
                    out.cli_summary.case_id = rec.active_run_id.clone();
                    out.cli_summary.receipt_hash.clear();
                    out.cli_summary.findings = Some(f);
                    break;
                }
            }
        }
    }

    let mut summary = out.cli_summary.clone();

    if out.status == GateStatus::Eligible
        && let Some(rec) = out.receipt.as_mut()
    {
        if rec.proposed_policy_digest.is_empty() {
            rec.proposed_policy_digest = proposed_policy_digest;
        }
        if consume_waivers
            && let Some(ref bs) = persist_cfg.binding_store
            && let Some(wrefs) = rec.waiver_refs.as_deref()
        {
            for wid in wrefs {
                if let Err(c_err) = bs.mark_waiver_consumed(wid) {
                    log_diag(
                        stderr,
                        quiet,
                        &format!("mark waiver {wid:?} consumed: {c_err}"),
                    );
                    return ExitCode::Incomplete.as_i32();
                }
            }
        }
        if let Ok((_, hash)) = canonical_json_and_sha256(&*rec) {
            summary.receipt_hash = hash;
        }
        if !out_receipt.is_empty() {
            let mut out_bytes = if !receipt_key_spec.is_empty() {
                let r_priv = match load_ed25519_private_key(receipt_key_spec) {
                    Ok(k) => k,
                    Err(k_err) => {
                        log_diag(stderr, quiet, &format!("load --receipt-key: {k_err}"));
                        return ExitCode::Incomplete.as_i32();
                    }
                };
                let env = match sign_admission_receipt_envelope(rec, receipt_key_id, &r_priv) {
                    Ok(e) => e,
                    Err(s_err) => {
                        log_diag(
                            stderr,
                            quiet,
                            &format!("sign admission receipt DSSE envelope: {s_err}"),
                        );
                        return ExitCode::Incomplete.as_i32();
                    }
                };
                match serde_json::to_vec_pretty(&env) {
                    Ok(b) => b,
                    Err(m_err) => {
                        log_diag(
                            stderr,
                            quiet,
                            &format!("marshal receipt DSSE envelope: {m_err}"),
                        );
                        return ExitCode::Incomplete.as_i32();
                    }
                }
            } else {
                match serde_json::to_vec_pretty(&*rec) {
                    Ok(b) => b,
                    Err(m_err) => {
                        log_diag(stderr, quiet, &format!("marshal receipt: {m_err}"));
                        return ExitCode::Incomplete.as_i32();
                    }
                }
            };
            out_bytes.push(b'\n');
            if let Err(w_err) = write_file_atomic(out_receipt, &out_bytes, 0o600) {
                log_diag(
                    stderr,
                    quiet,
                    &format!("write --out-receipt {out_receipt:?}: {w_err}"),
                );
                return ExitCode::Incomplete.as_i32();
            }
        }
    } else if out.evaluation.is_some() {
        let mut persist_status = out.status;
        let mut persist_reason = out.reason_code.clone();
        let mut persist_failed = false;

        if !persist_cfg.audit_dir.is_empty() {
            let audit_payload = build_gate_audit_payload(mode, &out, &outcomes);
            match write_gate_audit_record(&persist_cfg.audit_dir, &out.reason_code, &audit_payload)
            {
                Ok(audit_digest) => {
                    if let Some(ev_obj) = out.evaluation.as_mut() {
                        ev_obj.audit_record_digest = audit_digest;
                    }
                }
                Err(audit_err) => {
                    let (st, rc, _) =
                        gate_err_details(&audit_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                    log_diag(
                        stderr,
                        quiet,
                        &format!(
                            "write R52 audit record to --audit-dir {:?}: {audit_err}",
                            persist_cfg.audit_dir
                        ),
                    );
                    persist_failed = true;
                    if st == GateStatus::PolicyViolation {
                        persist_status = GateStatus::PolicyViolation;
                        persist_reason = rc;
                    } else if persist_status != GateStatus::PolicyViolation {
                        persist_status = GateStatus::Inconclusive;
                        persist_reason = rc;
                    }
                }
            }
        }

        // R52: Enforce identical sanitization across BindingStore, --out-eval, and stdout summary.
        let sanitized_eval = sanitize_gate_evaluation(out.evaluation.as_ref().unwrap());
        summary.findings = sanitized_eval.findings.clone();
        summary.case_id = sanitized_eval
            .findings
            .as_ref()
            .and_then(|f| f.first())
            .map(|f| f.case_id.clone())
            .unwrap_or_default();
        out.evaluation = Some(sanitized_eval);

        if !persist_failed
            && let Some(ref bs) = persist_cfg.binding_store
            && let Err(rec_err) = bs.record_evaluation(out.evaluation.as_ref().unwrap())
        {
            let (st, rc, _) =
                gate_err_details(&rec_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            log_diag(
                stderr,
                quiet,
                &format!("persist blocked GateEvaluation to --binding-store: {rec_err}"),
            );
            if st == GateStatus::PolicyViolation {
                persist_failed = true;
                persist_status = GateStatus::PolicyViolation;
                persist_reason = rc;
            } else if mode == DeploymentMode::Enforced {
                persist_failed = true;
                if persist_status != GateStatus::PolicyViolation {
                    persist_status = GateStatus::Inconclusive;
                    persist_reason = rc;
                }
            }
        }

        if persist_failed {
            summary.status = persist_status;
            summary.reason = safe_reason_code(&persist_reason).to_string();
            if persist_status == GateStatus::PolicyViolation {
                summary.case_id.clear();
                summary.findings = Some(vec![DiagnosticFinding {
                    reason_code: summary.reason.clone(),
                    case_id: String::new(),
                    path: String::new(),
                    retryable: false,
                    counterexample: String::new(),
                }]);
            }
            out.exit_code = persist_status.exit_code().as_i32();
        } else if !out_eval.is_empty() {
            let mut raw = match serde_json::to_vec_pretty(out.evaluation.as_ref().unwrap()) {
                Ok(b) => b,
                Err(m_err) => {
                    log_diag(stderr, quiet, &format!("marshal evaluation: {m_err}"));
                    return ExitCode::Incomplete.as_i32();
                }
            };
            raw.push(b'\n');
            if let Err(w_err) = write_file_atomic(out_eval, &raw, 0o600) {
                log_diag(
                    stderr,
                    quiet,
                    &format!("write --out-eval {out_eval:?}: {w_err}"),
                );
                return ExitCode::Incomplete.as_i32();
            }
        }
    }

    if json_out {
        if let Err(err) = emit_json(stdout, &summary) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let mut line = format!(
            "gate (mode={}): status={} reason={}",
            summary.mode.as_str(),
            summary.status,
            summary.reason
        );
        if !summary.case_id.is_empty() {
            line.push_str(&format!(" case={}", summary.case_id));
        }
        if !summary.receipt_hash.is_empty() {
            line.push_str(&format!(" receipt={}", short_hex(&summary.receipt_hash, 12)));
        }
        let _ = writeln!(stdout, "{line}");
    }
    out.exit_code
}

fn matches_gate_persistent_failure(
    pf: &PersistentFailureRecord,
    pol: &Policy,
    cand_tree_content_digest: &str,
    cand_spec_digest: &str,
    platform: &str,
) -> bool {
    if pf.digest_version < 2 || pf.project_id != pol.project_id {
        return false;
    }
    if pf.tree_content_digest.is_empty() || pf.tree_content_digest != cand_tree_content_digest {
        return false;
    }
    if pf.policy_digest.is_empty() || pf.policy_digest != pol.digest {
        return false;
    }
    if pf.spec_identity.is_empty() || pf.spec_identity != cand_spec_digest {
        return false;
    }
    if !pf.platform.is_empty() && !platform.is_empty() && pf.platform != platform {
        return false;
    }
    if !pf.profile.is_empty() {
        if let Some(req_profs) = pol.required_profiles.as_ref().filter(|v| !v.is_empty()) {
            if !req_profs.iter().any(|p| p == &pf.profile) && pf.profile != pol.default_profile {
                return false;
            }
        } else if !pol.default_profile.is_empty() && pf.profile != pol.default_profile {
            return false;
        }
    }
    if !pf.verifier_id.is_empty()
        && let Some(req_vers) = pol.required_verifiers.as_ref().filter(|v| !v.is_empty())
        && !req_vers.iter().any(|v| v == &pf.verifier_id)
    {
        return false;
    }
    true
}

fn build_gate_audit_payload(
    mode: DeploymentMode,
    out: &GateOutput,
    outcomes: &[Option<VerifierOutcome>],
) -> GateAuditPayload {
    let mut p = GateAuditPayload {
        schema_version: "oath.audit-payload/v1",
        scope: "gate",
        mode,
        eval_id: String::new(),
        project_id: String::new(),
        target_ref: String::new(),
        base_commit: String::new(),
        candidate_commit: String::new(),
        status: out.status,
        reason_code: safe_reason_code(&out.reason_code).to_string(),
        diagnostic_message: String::new(),
        prohibited_findings: Vec::new(),
        review_reasons: Vec::new(),
        touched_controls: Vec::new(),
        touched_specs: Vec::new(),
        escaping_symlinks: Vec::new(),
        platform_collisions: Vec::new(),
        open_obligations: Vec::new(),
        open_decisions: Vec::new(),
        findings: out.findings.clone(),
        outcome_diagnostics: Vec::new(),
        evaluated_at: Utc::now(),
    };
    if let Some(ev) = out.evaluation.as_ref() {
        p.eval_id = ev.eval_id.clone();
        p.project_id = ev.project_id.clone();
        p.target_ref = ev.target_ref.clone();
        p.base_commit = ev.base_commit.clone();
        p.candidate_commit = ev.candidate_commit.clone();
        p.open_obligations = ev.open_obligations.clone().unwrap_or_default();
        p.open_decisions = ev.open_decisions.clone().unwrap_or_default();
        p.evaluated_at = ev.evaluated_at;
    }
    if let Some(dc) = out.diff_class.as_ref() {
        p.prohibited_findings = dc.prohibited_findings.clone().unwrap_or_default();
        p.review_reasons = dc.review_reasons.clone().unwrap_or_default();
        p.touched_controls = dc.control_paths_touched.clone().unwrap_or_default();
        p.touched_specs = dc.spec_paths_touched.clone().unwrap_or_default();
        p.escaping_symlinks = dc.escaping_symlinks.clone().unwrap_or_default();
        p.platform_collisions = dc.platform_collisions.clone().unwrap_or_default();
    }
    for o in outcomes.iter().flatten() {
        let mut failed_cases = Vec::new();
        if let Some(impl_p) = o.implementation.as_ref()
            && let Some(obs) = impl_p.observed_cases.as_deref()
        {
            for oc in obs {
                if oc.status != CaseOutcomeStatus::Pass {
                    failed_cases.push(GateAuditCaseDiag {
                        id: oc.id.clone(),
                        status: oc.status,
                        diagnostic: oc.diagnostic.clone(),
                    });
                }
            }
        }
        if o.domain_verdict != DomainVerdict::Pass
            || !o.complete
            || !o.execution_error.is_explicit_null()
            || !failed_cases.is_empty()
        {
            p.outcome_diagnostics.push(GateAuditOutcomeDiag {
                run_id: o.run_id.clone(),
                verifier_id: o.verifier_id.clone(),
                profile: o.profile.clone(),
                purpose: o.purpose.clone(),
                domain_verdict: o.domain_verdict.as_str().to_string(),
                complete: o.complete,
                execution_error: o.execution_error.clone(),
                failed_cases,
            });
        }
    }
    p
}

#[allow(clippy::too_many_arguments)]
fn emit_gate_early_with_persist<W1: Write, W2: Write>(
    persist_cfg: &GatePersistConfig,
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    mode: DeploymentMode,
    mut status: GateStatus,
    reason: &str,
    retryable: bool,
    project_id: &str,
    target_ref: &str,
    base_oid: &str,
    cand_oid: &str,
    cand_tree: &str,
    policy_digest: &str,
    out_eval: &str,
    findings: Vec<DiagnosticFinding>,
    diag_msg: &str,
) -> i32 {
    log_diag(stderr, quiet, diag_msg);
    let mut safe_reason = safe_reason_code(reason).to_string();
    let final_findings = if findings.is_empty() {
        vec![DiagnosticFinding {
            reason_code: safe_reason.clone(),
            case_id: String::new(),
            path: String::new(),
            retryable,
            counterexample: String::new(),
        }]
    } else {
        findings
    };

    let now = Utc::now();
    let id_input = format!(
        "{project_id}|{target_ref}|{base_oid}|{cand_oid}|{status}|{safe_reason}|{}",
        now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
    );
    let id_sum = Sha256::digest(id_input.as_bytes());
    let eval_id = format!("eval-{}", hex::encode(&id_sum[..12]));

    let mut audit_digest = String::new();
    if !persist_cfg.audit_dir.is_empty() {
        let raw_payload = GateAuditPayload {
            schema_version: "oath.audit-payload/v1",
            scope: "gate",
            mode,
            eval_id: eval_id.clone(),
            project_id: project_id.to_string(),
            target_ref: target_ref.to_string(),
            base_commit: base_oid.to_string(),
            candidate_commit: cand_oid.to_string(),
            status,
            reason_code: safe_reason.clone(),
            diagnostic_message: diag_msg.to_string(),
            prohibited_findings: Vec::new(),
            review_reasons: Vec::new(),
            touched_controls: Vec::new(),
            touched_specs: Vec::new(),
            escaping_symlinks: Vec::new(),
            platform_collisions: Vec::new(),
            open_obligations: Vec::new(),
            open_decisions: Vec::new(),
            findings: final_findings.clone(),
            outcome_diagnostics: Vec::new(),
            evaluated_at: now,
        };
        match write_gate_audit_record(&persist_cfg.audit_dir, &safe_reason, &raw_payload) {
            Ok(d) => audit_digest = d,
            Err(audit_err) => {
                let (st, rc, _) =
                    gate_err_details(&audit_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!(
                        "write R52 audit record to --audit-dir {:?}: {audit_err}",
                        persist_cfg.audit_dir
                    ),
                );
                if st == GateStatus::PolicyViolation {
                    status = GateStatus::PolicyViolation;
                    safe_reason = rc;
                } else if status != GateStatus::PolicyViolation {
                    status = GateStatus::Inconclusive;
                    safe_reason = rc;
                }
            }
        }
    }

    let mut view = AuthoritativeView {
        mode: "git_only".to_string(),
        base_commit: base_oid.to_string(),
        ..AuthoritativeView::default()
    };
    view.view_digest = compute_view_digest(&view);

    let mut ev = sanitize_gate_evaluation(&GateEvaluation {
        schema_version: SCHEMA_VERSION_GATE_EVALUATION.to_string(),
        eval_id,
        project_id: project_id.to_string(),
        target_ref: target_ref.to_string(),
        base_commit: base_oid.to_string(),
        candidate_commit: cand_oid.to_string(),
        candidate_tree: cand_tree.to_string(),
        view,
        status,
        reason_code: safe_reason.clone(),
        retryable,
        active_policy_digest: policy_digest.to_string(),
        expected_spec_digest: String::new(),
        actual_spec_digest: String::new(),
        existing_outcome_digests: None,
        open_obligations: None,
        open_decisions: None,
        findings: Some(final_findings),
        audit_record_digest: audit_digest,
        evaluated_at: now,
    });

    if let Some(ref bs) = persist_cfg.binding_store
        && !project_id.trim().is_empty()
        && !target_ref.trim().is_empty()
        && !base_oid.trim().is_empty()
        && !cand_oid.trim().is_empty()
        && let Err(rec_err) = bs.record_evaluation(&ev)
    {
        let (st, rc, _) =
            gate_err_details(&rec_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
        log_diag(
            stderr,
            quiet,
            &format!("persist early GateEvaluation to --binding-store: {rec_err}"),
        );
        if st == GateStatus::PolicyViolation {
            status = GateStatus::PolicyViolation;
            safe_reason = rc;
            ev.status = status;
            ev.reason_code = safe_reason.clone();
            ev = sanitize_gate_evaluation(&ev);
        } else if mode == DeploymentMode::Enforced && status != GateStatus::PolicyViolation {
            status = GateStatus::Inconclusive;
            safe_reason = rc;
            ev.status = status;
            ev.reason_code = safe_reason.clone();
        }
    }

    if !out_eval.is_empty()
        && let Ok(mut raw) = serde_json::to_vec_pretty(&ev)
    {
        raw.push(b'\n');
        let _ = write_file_atomic(out_eval, &raw, 0o600);
    }

    let summary = CLISummary {
        scope: "gate".to_string(),
        mode,
        status,
        reason: safe_reason.clone(),
        case_id: String::new(),
        retryable,
        base_commit: base_oid.to_string(),
        candidate_commit: cand_oid.to_string(),
        selected_packages: None,
        full_scope: None,
        open_count: 0,
        findings: ev.findings,
        receipt_hash: String::new(),
    };
    if json_out {
        if let Err(err) = emit_json(stdout, &summary) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let _ = writeln!(
            stdout,
            "gate (mode={}): status={status} reason={safe_reason}",
            mode.as_str()
        );
    }
    status.exit_code().as_i32()
}
