//! Port of `cmd/oath/attest.go`: Tier-2 `bwrap` hermetic sandbox execution,
//! out-of-sandbox DSSE attestation, persistent `GroupScheduler` coalescing and
//! dead-owner recovery, R44 commit-SHA-decoupled persistent domain failures,
//! R62 verified outcome reuse, and R52 audit quarantine.

use crate::flags::{parse_go_duration_ms, FlagSet};
use crate::gate::{write_gate_audit_record, GateAuditCaseDiag};
use crate::helpers::{
    build_manifest_at_hex, compute_spec_digest, default_platform, emit_json, gate_err_details,
    is_allowed_package_arg, is_path_inside_dir, load_allowed_signers, load_ed25519_private_key,
    load_protected_policy, log_diag, read_blob_at_hex, read_file_bounded, short_hex,
    statement_has_subject_sha256, write_file_atomic, MAX_INPUT_FILE_BYTES,
};
use base64::Engine as _;
use chrono::Utc;
use ed25519_dalek::SigningKey;
use git_core::GitSession;
use oath_core::jcs::canonical_json_and_sha256;
use oath_core::manifest::compute_tree_content_canonical;
use oath_core::{
    safe_reason_code, Counter, DSSEEnvelope, DeploymentMode, DomainVerdict, ExitCode, GateStatus,
    InTotoStatement, Inventory, IsolationTier, NullableError, OathError, Policy, RunResult,
    SignerIdentity, SourceManifest, SubjectKind, VerifierOutcome, PREDICATE_TYPE_VERIFIER_OUTCOME,
    REASON_AUTHORITATIVE_CONFLICT, REASON_BASELINE_UNAVAILABLE, REASON_CACHE_ISOLATION_VIOLATION,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_INCOMPLETE_EXECUTION, REASON_INFRA_FAULT,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_POLICY_VIOLATION,
    REASON_REQUIRED_CASE_FAILED, REASON_SALT_MISMATCH, REASON_SPEC_MISMATCH,
    REASON_UNVERIFIED_ISOLATION, SSHSIG_NAMESPACE_VERIFIER,
};
use oath_evidence::{
    decode_strict_json, format_openssh_public_key, parse_openssh_public_key,
    read_private_json_file, validate_audit_dir_path, validate_verifier_outcome, verify_envelope,
    write_private_json_file,
};
use oath_runner::{
    acquire_run_execution_lock, local_host_id, try_probe_run_execution_stopped, AttemptState,
    ExecutionAttempt, GroupKey, GroupScheduler, PersistentFailureRecord,
};
use oath_verifier::{
    compute_expected_invocation_digests, default_resource_limits, AttestConfig, RunConfig,
    Tier2Launcher,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_ATTEST_WAIT_TIMEOUT_MS: u64 = 120_000;

#[derive(Debug, Clone, Serialize)]
struct AttestSummary {
    scope: &'static str,
    mode: DeploymentMode,
    status: GateStatus,
    reason: String,
    retryable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    project_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    base_commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    candidate: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    candidate_tree: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    manifest_digest: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    spec_identity: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    observable_inputs_digest: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    policy_digest: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    run_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    verifier_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    profile: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    purpose: String,
    #[serde(skip_serializing_if = "is_zero_tier")]
    actual_isolation_tier: u8,
    #[serde(skip_serializing_if = "String::is_empty")]
    domain_verdict: String,
    complete: bool,
    no_cache: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    reused: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    out_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    audit_record_digest: String,
}

fn is_zero_tier(v: &u8) -> bool {
    *v == 0
}

impl AttestSummary {
    fn base(no_cache: bool) -> Self {
        Self {
            scope: "attest",
            mode: DeploymentMode::Enforced,
            status: GateStatus::Inconclusive,
            reason: String::new(),
            retryable: false,
            project_id: String::new(),
            base_commit: String::new(),
            candidate: String::new(),
            candidate_tree: String::new(),
            manifest_digest: String::new(),
            spec_identity: String::new(),
            observable_inputs_digest: String::new(),
            policy_digest: String::new(),
            run_id: String::new(),
            verifier_id: String::new(),
            profile: String::new(),
            purpose: String::new(),
            actual_isolation_tier: 0,
            domain_verdict: String::new(),
            complete: false,
            no_cache,
            reused: false,
            out_path: String::new(),
            audit_record_digest: String::new(),
        }
    }
}

#[allow(dead_code)]
type LaunchHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
static ATTEST_LAUNCH_HOOK: Mutex<Option<LaunchHook>> = Mutex::new(None);

/// Test-only synchronized hook to observe exact sandbox launches without altering
/// production CLI behavior.
#[allow(dead_code)]
pub fn set_attest_launch_hook(hook: Option<LaunchHook>) -> Option<LaunchHook> {
    let mut guard = ATTEST_LAUNCH_HOOK.lock().unwrap_or_else(|e| e.into_inner());
    std::mem::replace(&mut *guard, hook)
}

fn run_attest_launch_hook(run_id: &str) {
    let hook = ATTEST_LAUNCH_HOOK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(f) = hook {
        f(run_id);
    }
}

fn new_attest_run_id(cand_oid: &str) -> String {
    let short_cand = short_hex(cand_oid, 12);
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let mut rnd = [0u8; 4];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut rnd);
    }
    format!("attest-{short_cand}-{nanos}-{}", hex::encode(rnd))
}

fn run_store_filename(run_id: &str) -> String {
    let sum = Sha256::digest(run_id.as_bytes());
    format!("run-{}.dsse.json", hex::encode(&sum[..16]))
}

pub fn cmd_attest<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let parsed = match FlagSet::new("attest")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("repo", ".")
        .string_flag("base", "")
        .string_flag("candidate", "")
        .string_flag("policy", "")
        .string_flag("key", "")
        .string_flag("key-id", "")
        .string_flag("verifier-id", "")
        .string_flag("profile", "")
        .string_flag("purpose", "")
        .string_flag("inventory", "")
        .string_flag("claim-map", "")
        .string_list_flag("expected-package")
        .string_list_flag("expected-scope")
        .string_flag("out", "")
        .string_flag("scheduler-state", "")
        .string_flag("wait-timeout", "120s")
        .string_flag("result-cache", "")
        .string_flag("audit-dir", "")
        .bool_flag("no-cache", false)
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
    let no_cache = parsed.get_bool("no-cache");
    let repo_dir = parsed.get_string("repo");
    let base_rev = parsed.get_string("base");
    let cand_rev = parsed.get_string("candidate");
    let policy_path = parsed.get_string("policy");
    let key_spec = parsed.get_string("key");
    let key_id = parsed.get_string("key-id");
    let verifier_id_flag = parsed.get_string("verifier-id");
    let profile_flag = parsed.get_string("profile");
    let purpose_flag = parsed.get_string("purpose");
    let inventory_path = parsed.get_string("inventory");
    let claim_map_path = parsed.get_string("claim-map");
    let expected_pkg_flags = parsed.get_list("expected-package");
    let expected_scope_flags = parsed.get_list("expected-scope");
    let out_path = parsed.get_string("out");
    let scheduler_state_path = parsed.get_string("scheduler-state");
    let wait_timeout_raw = parsed.get_string("wait-timeout");
    let result_cache_dir = parsed.get_string("result-cache");
    let audit_dir = parsed.get_string("audit-dir");

    let wait_timeout_ms = if parsed.is_set("wait-timeout") {
        match parse_go_duration_ms(wait_timeout_raw) {
            Ok(ms) => ms,
            Err(e) => {
                log_diag(stderr, quiet, &format!("invalid --wait-timeout: {e}"));
                return ExitCode::Incomplete.as_i32();
            }
        }
    } else {
        DEFAULT_ATTEST_WAIT_TIMEOUT_MS
    };
    if wait_timeout_ms == 0 {
        log_diag(
            stderr,
            quiet,
            &format!("--wait-timeout must be positive, got {wait_timeout_raw:?}"),
        );
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::Inconclusive;
        sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }
    let wait_timeout = Duration::from_millis(wait_timeout_ms);

    // P0-10: Enforce module-relative package arguments only.
    let packages = &parsed.positional;
    for pkg in packages {
        if let Err(err) = is_allowed_package_arg(pkg) {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            log_diag(stderr, quiet, &format!("invalid package argument: {err}"));
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    }

    if key_spec.trim().is_empty() {
        log_diag(
            stderr,
            quiet,
            "--key is required to sign the VerifierOutcome DSSE envelope outside the sandbox",
        );
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::Inconclusive;
        sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }
    let priv_key = match load_ed25519_private_key(key_spec) {
        Ok(k) => k,
        Err(err) => {
            log_diag(stderr, quiet, &format!("load signing key: {err}"));
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    let session = match GitSession::open(repo_dir) {
        Ok(s) => s,
        Err(err) => {
            log_diag(stderr, quiet, &format!("open repo: {err}"));
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_INFRA_FAULT.to_string();
            sum.retryable = true;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    let mut valid_audit_dir = String::new();
    let trimmed_audit = audit_dir.trim();
    if !trimmed_audit.is_empty() {
        if is_path_inside_dir(trimmed_audit, session.repo_root()) {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "--audit-dir {trimmed_audit:?} must be outside repository working tree {:?} (R52)",
                    session.repo_root()
                ),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_POLICY_VIOLATION.to_string();
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
        if let Err(v_err) = validate_audit_dir_path(trimmed_audit) {
            let (st, rc, retry) =
                gate_err_details(&v_err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            log_diag(
                stderr,
                quiet,
                &format!("invalid --audit-dir {trimmed_audit:?}: {v_err}"),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
        valid_audit_dir = trimmed_audit.to_string();
    }

    let mut valid_result_cache_dir = String::new();
    let trimmed_cache = result_cache_dir.trim();
    if !trimmed_cache.is_empty() {
        if is_path_inside_dir(trimmed_cache, session.repo_root()) {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "--result-cache {trimmed_cache:?} must be outside repository working tree {:?} (R62)",
                    session.repo_root()
                ),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_CACHE_ISOLATION_VIOLATION.to_string();
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
        if let Err(v_err) = validate_audit_dir_path(trimmed_cache) {
            let (st, rc, retry) = gate_err_details(
                &v_err,
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
            );
            log_diag(
                stderr,
                quiet,
                &format!("invalid --result-cache {trimmed_cache:?}: {v_err}"),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
        valid_result_cache_dir = trimmed_cache.to_string();
    }

    let cand_ref = if cand_rev.is_empty() {
        "HEAD"
    } else {
        cand_rev
    };
    let cand_oid_obj = match session.resolve_rev_cli(cand_ref) {
        Ok(o) => o,
        Err(err) => {
            log_diag(stderr, quiet, &format!("resolve candidate {cand_ref:?}: {err}"));
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_BASELINE_UNAVAILABLE.to_string();
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let cand_oid = cand_oid_obj.to_hex_string();

    let base_ref = if base_rev.is_empty() {
        crate::helpers::DEFAULT_TARGET_REF
    } else {
        base_rev
    };
    let base_oid_obj = match session.resolve_rev_cli(base_ref) {
        Ok(o) => o,
        Err(err) => {
            log_diag(stderr, quiet, &format!("resolve base {base_ref:?}: {err}"));
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_BASELINE_UNAVAILABLE.to_string();
            sum.candidate = cand_oid;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let base_oid = base_oid_obj.to_hex_string();

    // P1-11: Verify base B is an ancestor of candidate C (or exact equal when attesting B).
    if base_oid_obj != cand_oid_obj {
        match session.is_ancestor(base_oid_obj, cand_oid_obj) {
            Ok(true) => {}
            Ok(false) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("base {base_oid} is not an ancestor of candidate {cand_oid}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::PolicyViolation;
                sum.reason = REASON_SPEC_MISMATCH.to_string();
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            Err(anc_err) => {
                let oerr = crate::helpers::git_err_to_oath(anc_err);
                let (st, rc, retry) =
                    gate_err_details(&oerr, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("check base->candidate lineage: {oerr}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        }
    }

    // P0-10: Always load policy in ModeEnforced so .oath/policy.json MUST come from protected base B.
    let (pol, _) =
        match load_protected_policy(&session, &base_oid, policy_path, DeploymentMode::Enforced) {
            Ok(p) => p,
            Err(err) => {
                let (st, rc, retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_BASELINE_UNAVAILABLE);
                log_diag(stderr, quiet, &format!("load policy: {err}"));
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
    if pol.salt.trim().is_empty() {
        log_diag(
            stderr,
            quiet,
            "policy salt is empty; cannot attest replay-resistant outcome",
        );
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_SALT_MISMATCH.to_string();
        sum.project_id = pol.project_id;
        sum.base_commit = base_oid;
        sum.candidate = cand_oid;
        sum.policy_digest = pol.digest;
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }

    let cand_manifest =
        match build_manifest_at_hex(&session, &cand_oid, pol.allow_submodules, pol.allow_lfs) {
            Ok(m) => m,
            Err(err) => {
                let (st, rc, retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("build candidate source manifest: {err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.policy_digest = pol.digest;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
    let spec_identity = compute_spec_digest(Some(&pol), Some(&cand_manifest));

    let mut prof = profile_flag.trim().to_string();
    if prof.is_empty() {
        prof = pol.default_profile.clone();
    }
    if prof.is_empty() {
        prof = "go-core".to_string();
    }
    if let Some(req_profs) = pol.required_profiles.as_ref().filter(|v| !v.is_empty())
        && !req_profs.iter().any(|p| p == &prof)
    {
        log_diag(
            stderr,
            quiet,
            &format!("profile {prof:?} is not in policy required_profiles {req_profs:?}"),
        );
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        sum.project_id = pol.project_id;
        sum.base_commit = base_oid;
        sum.candidate = cand_oid;
        sum.policy_digest = pol.digest;
        sum.profile = prof;
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }

    let mut purp = purpose_flag.trim().to_string();
    if purp.is_empty() {
        purp = "contract".to_string();
    }

    let mut vid = verifier_id_flag.trim().to_string();
    if vid.is_empty() {
        vid = pol
            .required_verifiers
            .as_ref()
            .and_then(|v| v.first())
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "gotest-tier2".to_string());
    }
    if let Some(req_vers) = pol.required_verifiers.as_ref().filter(|v| !v.is_empty())
        && !req_vers.iter().any(|v| v == &vid)
    {
        log_diag(
            stderr,
            quiet,
            &format!("verifier-id {vid:?} is not in policy required_verifiers {req_vers:?}"),
        );
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        sum.project_id = pol.project_id;
        sum.base_commit = base_oid;
        sum.candidate = cand_oid;
        sum.policy_digest = pol.digest;
        sum.verifier_id = vid;
        sum.profile = prof;
        sum.purpose = purp;
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }

    let oracle_ind = if pol.hard_floors.oracle_independence.is_empty() {
        "protected_blackbox".to_string()
    } else {
        pol.hard_floors.oracle_independence.clone()
    };

    let mut run_id = new_attest_run_id(&cand_oid);

    let mut expected_packages: Vec<String> = Vec::new();
    let mut seen_pkg: BTreeSet<String> = BTreeSet::new();
    for p in expected_pkg_flags {
        let t = p.trim();
        if !t.is_empty() && seen_pkg.insert(t.to_string()) {
            expected_packages.push(t.to_string());
        }
    }

    let mut expected_scope: Vec<String> = Vec::new();
    let mut seen_case: BTreeSet<String> = BTreeSet::new();
    for sc in expected_scope_flags {
        let t = sc.trim();
        if !t.is_empty() && seen_case.insert(t.to_string()) {
            expected_scope.push(t.to_string());
        }
    }

    let mut claim_mappings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let merge_claims = |map: &mut BTreeMap<String, Vec<String>>, case_id: &str, claims: &[String]| {
        let cid = case_id.trim();
        if cid.is_empty() {
            return;
        }
        let entry = map.entry(cid.to_string()).or_default();
        for raw_c in claims {
            let c = raw_c.trim();
            if !c.is_empty() && !entry.iter().any(|x| x == c) {
                entry.push(c.to_string());
            }
        }
    };

    // Load accepted inventory strictly anchored to protected base B (P0-4).
    if !inventory_path.trim().is_empty() && is_path_inside_dir(inventory_path, session.repo_root())
    {
        log_diag(
            stderr,
            quiet,
            &format!(
                "--inventory {inventory_path:?} must not point inside repository working tree {:?} (P0-4)",
                session.repo_root()
            ),
        );
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        sum.project_id = pol.project_id;
        sum.base_commit = base_oid;
        sum.candidate = cand_oid;
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }
    if !claim_map_path.trim().is_empty() && is_path_inside_dir(claim_map_path, session.repo_root())
    {
        log_diag(
            stderr,
            quiet,
            &format!(
                "--claim-map {claim_map_path:?} must not point inside repository working tree {:?}",
                session.repo_root()
            ),
        );
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        sum.project_id = pol.project_id;
        sum.base_commit = base_oid;
        sum.candidate = cand_oid;
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }

    let mut inv_raw_bytes: Option<Vec<u8>> = None;
    let mut inv_source = String::new();
    match read_blob_at_hex(&session, &base_oid, ".oath/inventory.json") {
        Ok(Some(base_inv_raw)) => {
            if !inventory_path.trim().is_empty() {
                log_diag(
                    stderr,
                    quiet,
                    &format!(
                        "--inventory override rejected because protected base {base_oid} commits .oath/inventory.json (P0-4)"
                    ),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::PolicyViolation;
                sum.reason = REASON_POLICY_VIOLATION.to_string();
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            if base_inv_raw.iter().all(|b| b.is_ascii_whitespace()) {
                log_diag(
                    stderr,
                    quiet,
                    &format!("protected .oath/inventory.json on base {base_oid} is empty (R2-P2-1)"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::PolicyViolation;
                sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            inv_raw_bytes = Some(base_inv_raw);
            inv_source = format!(".oath/inventory.json@{base_oid}");
        }
        Ok(None) => {
            if !inventory_path.trim().is_empty() {
                match read_file_bounded(inventory_path, MAX_INPUT_FILE_BYTES) {
                    Ok(raw) => {
                        inv_raw_bytes = Some(raw);
                        inv_source = inventory_path.to_string();
                    }
                    Err(err) => {
                        log_diag(
                            stderr,
                            quiet,
                            &format!("read --inventory {inventory_path:?}: {err}"),
                        );
                        let mut sum = AttestSummary::base(no_cache);
                        sum.status = GateStatus::Inconclusive;
                        sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                        sum.project_id = pol.project_id;
                        sum.base_commit = base_oid;
                        sum.candidate = cand_oid;
                        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                    }
                }
            }
        }
        Err(base_inv_err) => {
            let (st, rc, retry) = gate_err_details(
                &base_inv_err,
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
            );
            log_diag(
                stderr,
                quiet,
                &format!(
                    "read protected .oath/inventory.json on base {base_oid} failed: {base_inv_err}"
                ),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.project_id = pol.project_id;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    }

    if let Some(raw_inv) = inv_raw_bytes.as_deref() {
        let inv: Inventory = match decode_strict_json(raw_inv) {
            Ok(i) => i,
            Err(dec_err) => {
                let (st, rc, retry) = gate_err_details(
                    &dec_err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("decode inventory {inv_source:?}: {dec_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        for c in &inv.cases {
            let cp = c.profile.trim();
            if !cp.is_empty() && cp != prof {
                continue;
            }
            let cid = c.id.trim();
            if !cid.is_empty() && seen_case.insert(cid.to_string()) {
                expected_scope.push(cid.to_string());
            }
            let suite = c.suite.trim();
            if !suite.is_empty() && suite != cid && seen_pkg.insert(suite.to_string()) {
                expected_packages.push(suite.to_string());
            }
            if let Some(cids) = c.claim_ids.as_deref()
                && !cids.is_empty()
            {
                merge_claims(&mut claim_mappings, &c.id, cids);
            }
        }
    }

    if !claim_map_path.trim().is_empty() {
        let raw_cm = match read_file_bounded(claim_map_path, MAX_INPUT_FILE_BYTES) {
            Ok(b) => b,
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("read --claim-map {claim_map_path:?}: {err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        let cm: BTreeMap<String, Vec<String>> = match decode_strict_json(&raw_cm) {
            Ok(m) => m,
            Err(dec_err) => {
                let (st, rc, retry) = gate_err_details(
                    &dec_err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("decode --claim-map {claim_map_path:?}: {dec_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        for (cid, claims) in &cm {
            merge_claims(&mut claim_mappings, cid, claims);
        }
    }

    // Canonicalize all input slices & maps BEFORE constructing attest_cfg / digests.
    let mut sorted_pkgs = packages.clone();
    sorted_pkgs.sort();
    let mut sorted_exp_pkgs = expected_packages;
    sorted_exp_pkgs.sort();
    let mut sorted_exp_scope = expected_scope;
    sorted_exp_scope.sort();
    let mut canon_claims: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, mut vals) in claim_mappings {
        vals.sort();
        canon_claims.insert(k, vals);
    }

    let go_test_args = if no_cache {
        vec!["-count=1".to_string()]
    } else {
        Vec::new()
    };
    let platform = default_platform();

    let mut attest_cfg = AttestConfig {
        run: RunConfig {
            project_id: pol.project_id.clone(),
            run_id: run_id.clone(),
            shard_id: String::new(),
            repo_dir: session.repo_root().to_path_buf(),
            commit_oid: cand_oid.clone(),
            source_dir: PathBuf::new(),
            packages: sorted_pkgs.clone(),
            go_test_args,
            allowed_env: BTreeMap::new(),
            read_only_mounts: BTreeMap::new(),
            platform: platform.clone(),
            profile: prof.clone(),
            purpose: purp.clone(),
            group: String::new(),
            trust_domain: String::new(),
            timeout: Duration::ZERO,
            max_output_bytes: 0,
            expected_packages: sorted_exp_pkgs.clone(),
            expected_scope: sorted_exp_scope.clone(),
            pre_declared_platforms: pol.pre_declared_platform_map.clone().unwrap_or_default(),
            claim_mappings: canon_claims.clone(),
        },
        git: Some(&session),
        allow_submodules: pol.allow_submodules,
        allow_lfs: pol.allow_lfs,
        obligation_revision: String::new(),
        dependency_manifest_digest: String::new(),
        policy_digest: pol.digest.clone(),
        spec_identity: spec_identity.clone(),
        trust_epoch: pol.trust_epoch,
        salt: pol.salt.clone(),
        verifier_id: vid.clone(),
        checker_id: String::new(),
        oracle_independence: oracle_ind.clone(),
        effective_config_digest: String::new(),
        bounds: Counter(0),
        replay_status: String::new(),
        key_id: key_id.to_string(),
        signing_key: priv_key.clone(),
    };

    // R44: Commit-SHA-independent TreeContentDigest for persistent domain-failure identity.
    let tree_content_digest = match compute_tree_content_canonical(&cand_manifest) {
        Ok((_, d)) => d,
        Err(err) => {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            log_diag(
                stderr,
                quiet,
                &format!("compute tree content digest: {err}"),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.project_id = pol.project_id;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    #[derive(Serialize)]
    struct EffDigestInput<'a> {
        tree_content_digest: &'a str,
        policy_digest: &'a str,
        spec_identity: &'a str,
        salt: &'a str,
        platform: &'a str,
        profile: &'a str,
        purpose: &'a str,
        verifier_id: &'a str,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        packages: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        expected_packages: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        expected_scope: Vec<String>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        claim_mappings: BTreeMap<String, Vec<String>>,
    }
    let eff_digest = canonical_json_and_sha256(&EffDigestInput {
        tree_content_digest: &tree_content_digest,
        policy_digest: &pol.digest,
        spec_identity: &spec_identity,
        salt: &pol.salt,
        platform: &platform,
        profile: &prof,
        purpose: &purp,
        verifier_id: &vid,
        packages: sorted_pkgs.clone(),
        expected_packages: sorted_exp_pkgs.clone(),
        expected_scope: sorted_exp_scope.clone(),
        claim_mappings: canon_claims.clone(),
    })
    .map(|(_, h)| h)
    .unwrap_or_default();

    #[derive(Serialize)]
    struct LegacyEffDigestV1<'a> {
        commit_oid: &'a str,
        policy_digest: &'a str,
        spec_identity: &'a str,
        manifest_digest: &'a str,
        platform: &'a str,
        profile: &'a str,
        purpose: &'a str,
        verifier_id: &'a str,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        packages: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        expected_packages: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        expected_scope: Vec<String>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        claim_mappings: BTreeMap<String, Vec<String>>,
    }
    let legacy_eff_digest_v1 = canonical_json_and_sha256(&LegacyEffDigestV1 {
        commit_oid: &cand_oid,
        policy_digest: &pol.digest,
        spec_identity: &spec_identity,
        manifest_digest: &cand_manifest.digest,
        platform: &platform,
        profile: &prof,
        purpose: &purp,
        verifier_id: &vid,
        packages: sorted_pkgs.clone(),
        expected_packages: sorted_exp_pkgs.clone(),
        expected_scope: sorted_exp_scope.clone(),
        claim_mappings: canon_claims.clone(),
    })
    .map(|(_, h)| h)
    .unwrap_or_default();

    let fail_meta = PersistentFailureRecord {
        project_id: pol.project_id.clone(),
        effective_input_digest: eff_digest.clone(),
        originating_run_id: String::new(),
        related_run_ids: Vec::new(),
        digest_version: 2,
        migrated_from_digest: String::new(),
        tree_content_digest,
        originating_commit: cand_oid.clone(),
        policy_digest: pol.digest.clone(),
        spec_identity: spec_identity.clone(),
        platform: platform.clone(),
        profile: prof.clone(),
        purpose: purp.clone(),
        verifier_id: vid.clone(),
    };

    let expected_combined_scope = build_combined_expected_scope(&sorted_exp_pkgs, &sorted_exp_scope);
    let reuse_key_digest = compute_attest_reuse_key(
        &pol,
        &cand_oid,
        &cand_manifest,
        &spec_identity,
        &vid,
        &prof,
        &purp,
        &oracle_ind,
        key_id,
        &priv_key,
        &sorted_pkgs,
        &sorted_exp_pkgs,
        &sorted_exp_scope,
        &canon_claims,
    );

    let mut sched: Option<GroupScheduler> = None;
    let mut sched_key = GroupKey::default();
    let mut is_reverify_after_pass = false;
    let mut reuse_cache_dir = valid_result_cache_dir.clone();
    let mut sched_outcomes_dir = String::new();
    let trimmed_sched = scheduler_state_path.trim();

    if !trimmed_sched.is_empty() {
        let max_retries = pol.max_infra_retries.0.max(1) as usize;
        let budget = pol.global_worker_budget.0 as usize;
        let s = match GroupScheduler::new_persistent(trimmed_sched, max_retries, budget) {
            Ok(s) => s,
            Err(s_err) => {
                let (st, rc, retry) =
                    gate_err_details(&s_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("open --scheduler-state {trimmed_sched:?}: {s_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        if !is_path_inside_dir(trimmed_sched, session.repo_root())
            && let Ok(abs_sched) = absolutize_path(trimmed_sched)
        {
            let cand_cache_dir = format!("{}.outcomes", abs_sched.display());
            if let Err(v_err) = validate_audit_dir_path(&cand_cache_dir) {
                let (st, rc, retry) = gate_err_details(
                    &v_err,
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("invalid scheduler verified outcome cache dir {cand_cache_dir:?}: {v_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            sched_outcomes_dir = cand_cache_dir.clone();
            if reuse_cache_dir.is_empty() {
                reuse_cache_dir = cand_cache_dir;
            }
        }
        sched_key = GroupKey {
            project_id: pol.project_id.clone(),
            effective_input_digest: eff_digest.clone(),
            profile: prof.clone(),
            purpose: purp.clone(),
            group: format!("commit:{cand_oid}"),
        };
        sched = Some(s);
    }

    let private_base_dir = if !sched_outcomes_dir.is_empty() {
        sched_outcomes_dir.as_str()
    } else {
        reuse_cache_dir.as_str()
    };
    let mut run_store_dir = String::new();
    let mut fail_store_dir = String::new();
    if !private_base_dir.is_empty() {
        let rdir = Path::new(private_base_dir).join("runs");
        let fdir = Path::new(private_base_dir).join("failures");
        for sub in [&rdir, &fdir] {
            if let Err(v_err) = validate_audit_dir_path(sub) {
                let (st, rc, retry) = gate_err_details(
                    &v_err,
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("invalid private outcome subdir {sub:?}: {v_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        }
        run_store_dir = rdir.to_string_lossy().to_string();
        fail_store_dir = fdir.to_string_lossy().to_string();
    }

    let load_verified_stored_dsse = |dir: &str,
                                     filename: &str,
                                     want_verdict: DomainVerdict,
                                     want_run_id: &str|
     -> (
        Option<VerifierOutcome>,
        Option<DSSEEnvelope>,
        Option<OathError>,
        Option<String>,
    ) {
        if dir.is_empty() || filename.is_empty() {
            return (None, None, None, None);
        }
        let raw_stored = match read_private_json_file(dir, filename, MAX_INPUT_FILE_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => return (None, None, None, None),
            Err(e) => return (None, None, Some(e), None),
        };
        let base_signers = match load_allowed_signers(
            Some(&session),
            &base_oid,
            "",
            DeploymentMode::Enforced,
        ) {
            Ok(s) => s,
            Err(e) => return (None, None, None, Some(e.to_string())),
        };
        let inv_digs =
            match compute_expected_invocation_digests(&attest_cfg.run, default_resource_limits()) {
                Ok(d) => d,
                Err(e) => return (None, None, None, Some(e.to_string())),
            };
        match verify_stored_attest_outcome(
            &raw_stored,
            &base_signers,
            &priv_key,
            key_id,
            &pol,
            &cand_oid,
            &cand_manifest,
            &spec_identity,
            &vid,
            &prof,
            &purp,
            &oracle_ind,
            &inv_digs.invocation_digest,
            &inv_digs.checker_digest,
            &inv_digs.verifier_binary_digest,
            &expected_combined_scope,
            &canon_claims,
            want_verdict,
            want_run_id,
        ) {
            Ok((vo, env)) => (Some(vo), Some(env), None, None),
            Err(e) => (None, None, None, Some(e)),
        }
    };

    let write_verified_dsse_out = |env: &DSSEEnvelope| -> Result<(), String> {
        if out_path.is_empty() {
            return Ok(());
        }
        let mut raw = serde_json::to_vec_pretty(env)
            .map_err(|e| format!("marshal DSSE envelope: {e}"))?;
        raw.push(b'\n');
        write_file_atomic(out_path, &raw, 0o600)
            .map_err(|e| format!("write --out {out_path:?}: {e}"))
    };

    let emit_persistent_domain_failure = |originating_run_id: &str,
                                          stdout: &mut W1,
                                          stderr: &mut W2|
     -> i32 {
        let mut sum = AttestSummary::base(no_cache);
        sum.status = GateStatus::Failed;
        sum.reason = REASON_REQUIRED_CASE_FAILED.to_string();
        sum.project_id = pol.project_id.clone();
        sum.base_commit = base_oid.clone();
        sum.candidate = cand_oid.clone();
        sum.candidate_tree = cand_manifest.tree_oid.clone();
        sum.manifest_digest = cand_manifest.digest.clone();
        sum.spec_identity = spec_identity.clone();
        sum.policy_digest = pol.digest.clone();
        sum.run_id = originating_run_id.to_string();
        sum.verifier_id = vid.clone();
        sum.profile = prof.clone();
        sum.purpose = purp.clone();
        sum.domain_verdict = DomainVerdict::Fail.as_str().to_string();

        if !fail_store_dir.is_empty() && !reuse_key_digest.is_empty() {
            let (fail_outcome, fail_env, fs_err, verify_err) = load_verified_stored_dsse(
                &fail_store_dir,
                &format!("{reuse_key_digest}.dsse.json"),
                DomainVerdict::Fail,
                originating_run_id,
            );
            if let Some(fe) = fs_err {
                let (st, rc, _) =
                    gate_err_details(&fe, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                if st == GateStatus::PolicyViolation {
                    log_diag(
                        stderr,
                        quiet,
                        &format!("separated failing outcome store policy violation: {fe}"),
                    );
                    let mut es = AttestSummary::base(no_cache);
                    es.status = st;
                    es.reason = rc;
                    es.project_id = pol.project_id.clone();
                    es.base_commit = base_oid.clone();
                    es.candidate = cand_oid.clone();
                    es.run_id = originating_run_id.to_string();
                    return emit_attest_result(json_out, quiet, stdout, stderr, &es);
                }
                log_diag(
                    stderr,
                    quiet,
                    &format!("read stored failing DSSE failed (keeping R44 block without --out): {fe}"),
                );
            } else if let Some(ve) = verify_err {
                log_diag(
                    stderr,
                    quiet,
                    &format!("stored failing DSSE did not verify for exact commit {cand_oid} (keeping R44 block without --out): {ve}"),
                );
            } else if let (Some(fo), Some(fenv)) = (fail_outcome, fail_env) {
                if let Err(w_err) = write_verified_dsse_out(&fenv) {
                    log_diag(
                        stderr,
                        quiet,
                        &format!("write verified stored failing DSSE: {w_err}"),
                    );
                    let mut es = AttestSummary::base(no_cache);
                    es.status = GateStatus::Inconclusive;
                    es.reason = REASON_INFRA_FAULT.to_string();
                    es.project_id = pol.project_id.clone();
                    es.base_commit = base_oid.clone();
                    es.candidate = cand_oid.clone();
                    es.run_id = originating_run_id.to_string();
                    return emit_attest_result(json_out, quiet, stdout, stderr, &es);
                }
                sum.observable_inputs_digest = fo.observable_inputs_digest;
                sum.actual_isolation_tier = fo.actual_isolation_tier as u8;
                sum.complete = fo.complete;
                sum.reused = true;
                sum.out_path = out_path.to_string();
            }
        }
        emit_attest_result(json_out, quiet, stdout, stderr, &sum)
    };

    if let Some(ref s) = sched {
        let mig = match s.check_or_migrate_persistent_failure(
            &pol.project_id,
            &eff_digest,
            &legacy_eff_digest_v1,
            &fail_meta,
        ) {
            Ok(m) => m,
            Err(pf_err) => {
                let (st, rc, retry) =
                    gate_err_details(&pf_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("check persistent failures in --scheduler-state: {pf_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        if !mig.matched_run_id.is_empty() {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "persistent domain failure already recorded for effective inputs (run={}); refusing automatic retry (R44)",
                    mig.matched_run_id
                ),
            );
            return emit_persistent_domain_failure(&mig.matched_run_id, stdout, stderr);
        }
        if mig.unresolved_legacy {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "unresolved legacy v1 persistent failure (run={}) requires reconciliation; blocking fail-closed without executing tests (R44)",
                    mig.unresolved_run_id
                ),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_INCOMPLETE_EXECUTION.to_string();
            sum.project_id = pol.project_id;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            sum.candidate_tree = cand_manifest.tree_oid;
            sum.manifest_digest = cand_manifest.digest;
            sum.spec_identity = spec_identity;
            sum.policy_digest = pol.digest;
            sum.run_id = mig.unresolved_run_id;
            sum.verifier_id = vid;
            sum.profile = prof;
            sum.purpose = purp;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
        let (mut frozen, mut freeze_reason) = s.is_frozen(&sched_key);
        if !frozen {
            (frozen, freeze_reason) =
                s.is_frozen_for_input(&pol.project_id, &eff_digest, &legacy_eff_digest_v1);
        }
        if frozen {
            let mut rc = safe_reason_code(&freeze_reason).to_string();
            if rc == REASON_POLICY_VIOLATION && freeze_reason.is_empty() {
                rc = REASON_AUTHORITATIVE_CONFLICT.to_string();
            }
            log_diag(
                stderr,
                quiet,
                &format!("execution group is frozen ({rc}); refusing reuse or execution (R44)"),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::Inconclusive;
            sum.reason = rc;
            sum.project_id = pol.project_id;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    }

    let emit_reused_passing =
        |reused_outcome: &VerifierOutcome,
         reused_env: &DSSEEnvelope,
         stdout: &mut W1,
         stderr: &mut W2|
         -> i32 {
            if let Some(ref s) = sched
                && let Err(p_err) = s.ensure_persisted()
            {
                let (st, rc, retry) =
                    gate_err_details(&p_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("persist scheduler state on verified reuse: {p_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id.clone();
                sum.base_commit = base_oid.clone();
                sum.candidate = cand_oid.clone();
                sum.run_id = reused_outcome.run_id.clone();
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            if let Err(w_err) = write_verified_dsse_out(reused_env) {
                log_diag(stderr, quiet, &format!("write reused DSSE envelope: {w_err}"));
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_INFRA_FAULT.to_string();
                sum.project_id = pol.project_id.clone();
                sum.base_commit = base_oid.clone();
                sum.candidate = cand_oid.clone();
                sum.run_id = reused_outcome.run_id.clone();
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            let sum = AttestSummary {
                scope: "attest",
                mode: DeploymentMode::Enforced,
                status: GateStatus::Eligible,
                reason: REASON_OK.to_string(),
                retryable: false,
                project_id: reused_outcome.project_id.clone(),
                base_commit: base_oid.clone(),
                candidate: cand_oid.clone(),
                candidate_tree: cand_manifest.tree_oid.clone(),
                manifest_digest: reused_outcome.manifest_digest.clone(),
                spec_identity: reused_outcome.spec_identity.clone(),
                observable_inputs_digest: reused_outcome.observable_inputs_digest.clone(),
                policy_digest: reused_outcome.policy_digest.clone(),
                run_id: reused_outcome.run_id.clone(),
                verifier_id: reused_outcome.verifier_id.clone(),
                profile: reused_outcome.profile.clone(),
                purpose: reused_outcome.purpose.clone(),
                actual_isolation_tier: reused_outcome.actual_isolation_tier as u8,
                domain_verdict: reused_outcome.domain_verdict.as_str().to_string(),
                complete: reused_outcome.complete,
                no_cache,
                reused: true,
                out_path: out_path.to_string(),
                audit_record_digest: String::new(),
            };
            emit_attest_result(json_out, quiet, stdout, stderr, &sum)
        };

    // R43/R62: Check verified outcome reuse cache before launching bwrap.
    if !no_cache && !reuse_cache_dir.is_empty() && !reuse_key_digest.is_empty() {
        let (out_obj, out_env, fs_err, verify_err) = load_verified_stored_dsse(
            &reuse_cache_dir,
            &format!("{reuse_key_digest}.dsse.json"),
            DomainVerdict::Pass,
            "",
        );
        if let Some(fe) = fs_err {
            let (st, rc, _) = gate_err_details(&fe, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            if st == GateStatus::PolicyViolation {
                log_diag(
                    stderr,
                    quiet,
                    &format!("verified outcome cache isolation violation: {fe}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            log_diag(
                stderr,
                quiet,
                &format!("read verified outcome cache entry failed (falling back to fresh Tier-2 run): {fe}"),
            );
        } else if let Some(ve) = verify_err {
            log_diag(
                stderr,
                quiet,
                &format!("verified outcome cache miss (falling back to fresh Tier-2 run): {ve}"),
            );
        } else if let (Some(ro), Some(re)) = (out_obj, out_env) {
            return emit_reused_passing(&ro, &re, stdout, stderr);
        }
    }

    // Initialize Tier-2 bwrap sandbox strictly before planning a worker slot.
    let (launcher, props) = match Tier2Launcher::new() {
        Ok((l, p)) if p.verified_tier2() => (l, p),
        Ok((_, _)) => {
            log_diag(
                stderr,
                quiet,
                "Tier-2 sandbox isolation probe did not verify all required properties",
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_UNVERIFIED_ISOLATION.to_string();
            sum.project_id = pol.project_id;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            sum.candidate_tree = cand_manifest.tree_oid;
            sum.manifest_digest = cand_manifest.digest;
            sum.spec_identity = spec_identity;
            sum.policy_digest = pol.digest;
            sum.verifier_id = vid;
            sum.profile = prof;
            sum.purpose = purp;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
        Err(err) => {
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::Inconclusive, REASON_UNVERIFIED_ISOLATION);
            log_diag(stderr, quiet, &format!("initialize Tier-2 bwrap sandbox: {err}"));
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.project_id = pol.project_id;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            sum.candidate_tree = cand_manifest.tree_oid;
            sum.manifest_digest = cand_manifest.digest;
            sum.spec_identity = spec_identity;
            sum.policy_digest = pol.digest;
            sum.verifier_id = vid;
            sum.profile = prof;
            sum.purpose = purp;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let _ = props;

    // Owner-only registration and bounded overlapping-waiter observation loop (R34/R43/R44).
    let mut _release_run_lock = None;

    if let Some(ref s) = sched {
        let local_host = local_host_id();
        let deadline = Instant::now() + wait_timeout;
        let mut backoff = Duration::from_millis(25);
        let mut observed_in_flight = false;
        let sched_path = Path::new(trimmed_sched);

        let reconcile_dead_owners_on_local_host = || -> Result<usize, OathError> {
            let mut reconciled_total = 0usize;
            for rec in s.all_records() {
                if rec.frozen || rec.persistent_domain_fail || rec.active_run_id.is_empty() {
                    continue;
                }
                let Some(att) = rec
                    .attempts
                    .iter()
                    .find(|a| a.run_id == rec.active_run_id)
                else {
                    continue;
                };
                if att.host_id.is_empty() || att.host_id != local_host || !att.has_owner_lock {
                    continue;
                }
                if att.state != AttemptState::Planned && att.state != AttemptState::Running {
                    continue;
                }
                let Some(probe_guard) = try_probe_run_execution_stopped(sched_path, &att.run_id)?
                else {
                    continue;
                };
                let reconciled = s.reconcile_confirmed_dead_owner(
                    &rec.key,
                    &att.run_id,
                    true,
                    REASON_INFRA_FAULT,
                )?;
                probe_guard.release(reconciled);
                if reconciled {
                    reconciled_total += 1;
                }
            }
            Ok(reconciled_total)
        };

        loop {
            // Step 1: If active attempt is in AttemptInfraFailed, claim bounded RetryInfraFault.
            if let Some(rec_snap) = s.snapshot(&sched_key)
                && !rec_snap.frozen
                && !rec_snap.persistent_domain_fail
                && !rec_snap.active_run_id.is_empty()
                && let Some(active_att) = active_attempt(&rec_snap)
                && active_att.state == AttemptState::InfraFailed
            {
                if run_id == active_att.run_id {
                    run_id = new_attest_run_id(&cand_oid);
                }
                let try_lock = match acquire_run_execution_lock(sched_path, &run_id) {
                    Ok(g) => g,
                    Err(l_err) => {
                        let (st, rc, retry) =
                            gate_err_details(&l_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                        log_diag(
                            stderr,
                            quiet,
                            &format!("acquire run execution lock for retry: {l_err}"),
                        );
                        let mut sum = AttestSummary::base(no_cache);
                        sum.status = st;
                        sum.reason = rc;
                        sum.retryable = retry;
                        sum.project_id = pol.project_id;
                        sum.base_commit = base_oid;
                        sum.candidate = cand_oid;
                        sum.run_id = run_id;
                        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                    }
                };
                match s.retry_infra_fault_with_owner_meta(
                    &sched_key,
                    &active_att.run_id,
                    &run_id,
                    &vid,
                    &local_host,
                    true,
                ) {
                    Ok(()) => {
                        _release_run_lock = Some(try_lock);
                        attest_cfg.run.run_id = run_id.clone();
                        break;
                    }
                    Err(r_err) => {
                        try_lock.release();
                        if let Some(latest) = s.snapshot(&sched_key)
                            && !latest.active_run_id.is_empty()
                            && latest.active_run_id != active_att.run_id
                        {
                            observed_in_flight = true;
                            run_id = new_attest_run_id(&cand_oid);
                            continue;
                        }
                        if r_err.to_string().contains("global worker budget exhausted") {
                            match reconcile_dead_owners_on_local_host() {
                                Ok(n) if n > 0 => {
                                    run_id = new_attest_run_id(&cand_oid);
                                    continue;
                                }
                                Ok(_) => {}
                                Err(sweep_err) => {
                                    let (st, rc, retry) = gate_err_details(
                                        &sweep_err,
                                        GateStatus::Inconclusive,
                                        REASON_INFRA_FAULT,
                                    );
                                    let mut sum = AttestSummary::base(no_cache);
                                    sum.status = st;
                                    sum.reason = rc;
                                    sum.retryable = retry;
                                    sum.project_id = pol.project_id;
                                    sum.base_commit = base_oid;
                                    sum.candidate = cand_oid;
                                    sum.run_id = run_id;
                                    return emit_attest_result(
                                        json_out, quiet, stdout, stderr, &sum,
                                    );
                                }
                            }
                        }
                        let (st, rc, retry) =
                            gate_err_details(&r_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                        log_diag(
                            stderr,
                            quiet,
                            &format!("scheduler infra retry denied: {r_err}"),
                        );
                        let mut sum = AttestSummary::base(no_cache);
                        sum.status = st;
                        sum.reason = rc;
                        sum.retryable = retry;
                        sum.project_id = pol.project_id;
                        sum.base_commit = base_oid;
                        sum.candidate = cand_oid;
                        sum.run_id = run_id;
                        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                    }
                }
            }

            // Step 2: Poll snapshot while waiting, else acquire lock and call plan_with_owner_meta.
            let mut rec_snap = if observed_in_flight {
                s.snapshot(&sched_key)
            } else {
                None
            };
            let mut planned_run_id = rec_snap
                .as_ref()
                .map(|r| r.active_run_id.clone())
                .unwrap_or_default();

            if !observed_in_flight || rec_snap.is_none() {
                let try_lock = match acquire_run_execution_lock(sched_path, &run_id) {
                    Ok(g) => g,
                    Err(l_err) => {
                        let (st, rc, retry) =
                            gate_err_details(&l_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                        log_diag(
                            stderr,
                            quiet,
                            &format!("acquire run execution lock: {l_err}"),
                        );
                        let mut sum = AttestSummary::base(no_cache);
                        sum.status = st;
                        sum.reason = rc;
                        sum.retryable = retry;
                        sum.project_id = pol.project_id;
                        sum.base_commit = base_oid;
                        sum.candidate = cand_oid;
                        sum.run_id = run_id;
                        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                    }
                };
                match s.plan_with_owner_meta(sched_key.clone(), &run_id, &vid, &local_host, true) {
                    Ok((prid, false)) => {
                        _release_run_lock = Some(try_lock);
                        attest_cfg.run.run_id = run_id.clone();
                        let _ = prid;
                        break;
                    }
                    Ok((prid, true)) => {
                        try_lock.release();
                        planned_run_id = prid;
                        rec_snap = s.snapshot(&sched_key);
                    }
                    Err(p_err) => {
                        try_lock.release();
                        let (st, rc, retry) = gate_err_details(
                            &p_err,
                            GateStatus::Inconclusive,
                            REASON_AUTHORITATIVE_CONFLICT,
                        );
                        if st == GateStatus::Failed && rc == REASON_REQUIRED_CASE_FAILED {
                            let existing_run = s
                                .snapshot(&sched_key)
                                .map(|r| r.active_run_id)
                                .unwrap_or(planned_run_id);
                            log_diag(
                                stderr,
                                quiet,
                                &format!(
                                    "concurrent request hit persistent domain failure (run={existing_run}); blocking (R44)"
                                ),
                            );
                            return emit_persistent_domain_failure(&existing_run, stdout, stderr);
                        }
                        if rc == REASON_INFRA_FAULT
                            && p_err.to_string().contains("RetryInfraFault")
                        {
                            run_id = new_attest_run_id(&cand_oid);
                            continue;
                        }
                        if rc == REASON_INFRA_FAULT
                            && p_err.to_string().contains("global worker budget exhausted")
                        {
                            match reconcile_dead_owners_on_local_host() {
                                Ok(n) if n > 0 => {
                                    run_id = new_attest_run_id(&cand_oid);
                                    continue;
                                }
                                Ok(_) => {}
                                Err(sweep_err) => {
                                    let (sst, src, sretry) = gate_err_details(
                                        &sweep_err,
                                        GateStatus::Inconclusive,
                                        REASON_INFRA_FAULT,
                                    );
                                    let mut sum = AttestSummary::base(no_cache);
                                    sum.status = sst;
                                    sum.reason = src;
                                    sum.retryable = sretry;
                                    sum.project_id = pol.project_id;
                                    sum.base_commit = base_oid;
                                    sum.candidate = cand_oid;
                                    sum.run_id = run_id;
                                    return emit_attest_result(
                                        json_out, quiet, stdout, stderr, &sum,
                                    );
                                }
                            }
                        }
                        log_diag(stderr, quiet, &format!("scheduler plan rejected: {p_err}"));
                        let mut sum = AttestSummary::base(no_cache);
                        sum.status = st;
                        sum.reason = rc;
                        sum.retryable = retry;
                        sum.project_id = pol.project_id;
                        sum.base_commit = base_oid;
                        sum.candidate = cand_oid;
                        sum.run_id = run_id;
                        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                    }
                }
            }

            let Some(rec_snap) = rec_snap else {
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.run_id = planned_run_id;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            };
            if rec_snap.frozen {
                let mut rc = safe_reason_code(&rec_snap.freeze_reason).to_string();
                if rc == REASON_POLICY_VIOLATION && rec_snap.freeze_reason.is_empty() {
                    rc = REASON_AUTHORITATIVE_CONFLICT.to_string();
                }
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::Inconclusive;
                sum.reason = rc;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.run_id = rec_snap.active_run_id;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
            if rec_snap.persistent_domain_fail {
                return emit_persistent_domain_failure(&rec_snap.active_run_id, stdout, stderr);
            }

            let Some(active_att) = active_attempt(&rec_snap) else {
                let mut sum = AttestSummary::base(no_cache);
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.run_id = planned_run_id;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            };

            match active_att.state {
                AttemptState::Succeeded => {
                    if observed_in_flight {
                        let (mut out_obj, mut out_env, mut fs_err, mut verify_err) = (None, None, None, None);
                        if !run_store_dir.is_empty() {
                            (out_obj, out_env, fs_err, verify_err) = load_verified_stored_dsse(
                                &run_store_dir,
                                &run_store_filename(&active_att.run_id),
                                DomainVerdict::Pass,
                                &active_att.run_id,
                            );
                        }
                        if (out_obj.is_none() || out_env.is_none())
                            && !reuse_cache_dir.is_empty()
                            && !reuse_key_digest.is_empty()
                            && !matches!(
                                fs_err.as_ref().map(|e| gate_err_details(e, GateStatus::Inconclusive, REASON_INFRA_FAULT).0),
                                Some(GateStatus::PolicyViolation)
                            )
                        {
                            (out_obj, out_env, fs_err, verify_err) = load_verified_stored_dsse(
                                &reuse_cache_dir,
                                &format!("{reuse_key_digest}.dsse.json"),
                                DomainVerdict::Pass,
                                &active_att.run_id,
                            );
                        }
                        if let Some(ref fe) = fs_err {
                            let (st, rc, _) =
                                gate_err_details(fe, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                            if st == GateStatus::PolicyViolation {
                                let mut sum = AttestSummary::base(no_cache);
                                sum.status = st;
                                sum.reason = rc;
                                sum.project_id = pol.project_id;
                                sum.base_commit = base_oid;
                                sum.candidate = cand_oid;
                                sum.run_id = active_att.run_id.clone();
                                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                            }
                        }
                        if let (Some(oo), Some(oe)) = (out_obj, out_env)
                            && fs_err.is_none()
                            && verify_err.is_none()
                        {
                            return emit_reused_passing(&oo, &oe, stdout, stderr);
                        }
                        log_diag(
                            stderr,
                            quiet,
                            &format!(
                                "observed completed owner run {:?} but verified DSSE outcome was unavailable (fsErr={fs_err:?} verifyErr={verify_err:?})",
                                active_att.run_id
                            ),
                        );
                        let mut sum = AttestSummary::base(no_cache);
                        sum.status = GateStatus::Inconclusive;
                        sum.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                        sum.project_id = pol.project_id;
                        sum.base_commit = base_oid;
                        sum.candidate = cand_oid;
                        sum.run_id = active_att.run_id.clone();
                        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                    }

                    if !no_cache && !reuse_cache_dir.is_empty() && !reuse_key_digest.is_empty() {
                        let (out_obj, out_env, fs_err, verify_err) = load_verified_stored_dsse(
                            &reuse_cache_dir,
                            &format!("{reuse_key_digest}.dsse.json"),
                            DomainVerdict::Pass,
                            "",
                        );
                        if let (Some(oo), Some(oe)) = (out_obj, out_env)
                            && fs_err.is_none()
                            && verify_err.is_none()
                        {
                            return emit_reused_passing(&oo, &oe, stdout, stderr);
                        }
                        if let Some(ref fe) = fs_err {
                            let (st, rc, _) =
                                gate_err_details(fe, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                            if st == GateStatus::PolicyViolation {
                                let mut sum = AttestSummary::base(no_cache);
                                sum.status = st;
                                sum.reason = rc;
                                sum.project_id = pol.project_id;
                                sum.base_commit = base_oid;
                                sum.candidate = cand_oid;
                                sum.run_id = active_att.run_id.clone();
                                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                            }
                        }
                    }

                    if run_id == active_att.run_id {
                        run_id = new_attest_run_id(&cand_oid);
                    }
                    let try_lock = match acquire_run_execution_lock(sched_path, &run_id) {
                        Ok(g) => g,
                        Err(l_err) => {
                            let (st, rc, retry) = gate_err_details(
                                &l_err,
                                GateStatus::Inconclusive,
                                REASON_INFRA_FAULT,
                            );
                            log_diag(
                                stderr,
                                quiet,
                                &format!("acquire run execution lock for re-verification: {l_err}"),
                            );
                            let mut sum = AttestSummary::base(no_cache);
                            sum.status = st;
                            sum.reason = rc;
                            sum.retryable = retry;
                            sum.project_id = pol.project_id;
                            sum.base_commit = base_oid;
                            sum.candidate = cand_oid;
                            sum.run_id = run_id;
                            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                        }
                    };
                    match s.plan_reverify_after_sealed_pass(
                        sched_key.clone(),
                        &active_att.run_id,
                        &run_id,
                        &vid,
                        &local_host,
                        true,
                    ) {
                        Ok((_, false)) => {
                            _release_run_lock = Some(try_lock);
                            attest_cfg.run.run_id = run_id.clone();
                            is_reverify_after_pass = true;
                            break;
                        }
                        Ok((_, true)) => {
                            try_lock.release();
                            observed_in_flight = true;
                            run_id = new_attest_run_id(&cand_oid);
                            continue;
                        }
                        Err(r_err) => {
                            try_lock.release();
                            let (st, rc, retry) = gate_err_details(
                                &r_err,
                                GateStatus::Inconclusive,
                                REASON_AUTHORITATIVE_CONFLICT,
                            );
                            if st == GateStatus::Failed && rc == REASON_REQUIRED_CASE_FAILED {
                                let existing_run = s
                                    .snapshot(&sched_key)
                                    .map(|r| r.active_run_id)
                                    .unwrap_or_default();
                                return emit_persistent_domain_failure(
                                    &existing_run,
                                    stdout,
                                    stderr,
                                );
                            }
                            if rc == REASON_INFRA_FAULT
                                && r_err.to_string().contains("RetryInfraFault")
                            {
                                observed_in_flight = true;
                                run_id = new_attest_run_id(&cand_oid);
                                continue;
                            }
                            if rc == REASON_INFRA_FAULT
                                && r_err.to_string().contains("global worker budget exhausted")
                            {
                                match reconcile_dead_owners_on_local_host() {
                                    Ok(n) if n > 0 => {
                                        run_id = new_attest_run_id(&cand_oid);
                                        continue;
                                    }
                                    Ok(_) => {}
                                    Err(sweep_err) => {
                                        let (sst, src, sretry) = gate_err_details(
                                            &sweep_err,
                                            GateStatus::Inconclusive,
                                            REASON_INFRA_FAULT,
                                        );
                                        let mut sum = AttestSummary::base(no_cache);
                                        sum.status = sst;
                                        sum.reason = src;
                                        sum.retryable = sretry;
                                        sum.project_id = pol.project_id;
                                        sum.base_commit = base_oid;
                                        sum.candidate = cand_oid;
                                        sum.run_id = run_id;
                                        return emit_attest_result(
                                            json_out, quiet, stdout, stderr, &sum,
                                        );
                                    }
                                }
                            }
                            log_diag(
                                stderr,
                                quiet,
                                &format!("scheduler re-verification plan rejected: {r_err}"),
                            );
                            let mut sum = AttestSummary::base(no_cache);
                            sum.status = st;
                            sum.reason = rc;
                            sum.retryable = retry;
                            sum.project_id = pol.project_id;
                            sum.base_commit = base_oid;
                            sum.candidate = cand_oid;
                            sum.run_id = run_id;
                            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                        }
                    }
                }
                AttemptState::DomainFailed => {
                    return emit_persistent_domain_failure(&active_att.run_id, stdout, stderr);
                }
                AttemptState::FrozenConflict => {
                    let mut sum = AttestSummary::base(no_cache);
                    sum.status = GateStatus::Inconclusive;
                    sum.reason = REASON_AUTHORITATIVE_CONFLICT.to_string();
                    sum.project_id = pol.project_id;
                    sum.base_commit = base_oid;
                    sum.candidate = cand_oid;
                    sum.run_id = active_att.run_id.clone();
                    return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                }
                AttemptState::Inconclusive | AttemptState::Superseded => {
                    let mut sum = AttestSummary::base(no_cache);
                    sum.status = GateStatus::Inconclusive;
                    sum.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                    sum.project_id = pol.project_id;
                    sum.base_commit = base_oid;
                    sum.candidate = cand_oid;
                    sum.run_id = active_att.run_id.clone();
                    return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                }
                AttemptState::InfraFailed => {
                    observed_in_flight = true;
                    run_id = new_attest_run_id(&cand_oid);
                    continue;
                }
                AttemptState::Planned | AttemptState::Running => {
                    observed_in_flight = true;
                    if !active_att.host_id.is_empty()
                        && active_att.host_id == local_host
                        && active_att.has_owner_lock
                    {
                        let probe = match try_probe_run_execution_stopped(
                            sched_path,
                            &active_att.run_id,
                        ) {
                            Ok(p) => p,
                            Err(probe_err) => {
                                let (st, rc, retry) = gate_err_details(
                                    &probe_err,
                                    GateStatus::Inconclusive,
                                    REASON_INFRA_FAULT,
                                );
                                log_diag(
                                    stderr,
                                    quiet,
                                    &format!(
                                        "probe owner execution lock for {:?}: {probe_err}",
                                        active_att.run_id
                                    ),
                                );
                                let mut sum = AttestSummary::base(no_cache);
                                sum.status = st;
                                sum.reason = rc;
                                sum.retryable = retry;
                                sum.project_id = pol.project_id;
                                sum.base_commit = base_oid;
                                sum.candidate = cand_oid;
                                sum.run_id = active_att.run_id.clone();
                                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                            }
                        };
                        if let Some(probe_guard) = probe {
                            let reconciled = match s.reconcile_confirmed_dead_owner(
                                &sched_key,
                                &active_att.run_id,
                                true,
                                REASON_INFRA_FAULT,
                            ) {
                                Ok(r) => r,
                                Err(rec_err) => {
                                    probe_guard.release(false);
                                    let (st, rc, retry) = gate_err_details(
                                        &rec_err,
                                        GateStatus::Inconclusive,
                                        REASON_INFRA_FAULT,
                                    );
                                    log_diag(
                                        stderr,
                                        quiet,
                                        &format!(
                                            "reconcile confirmed dead owner {:?}: {rec_err}",
                                            active_att.run_id
                                        ),
                                    );
                                    let mut sum = AttestSummary::base(no_cache);
                                    sum.status = st;
                                    sum.reason = rc;
                                    sum.retryable = retry;
                                    sum.project_id = pol.project_id;
                                    sum.base_commit = base_oid;
                                    sum.candidate = cand_oid;
                                    sum.run_id = active_att.run_id.clone();
                                    return emit_attest_result(
                                        json_out, quiet, stdout, stderr, &sum,
                                    );
                                }
                            };
                            probe_guard.release(reconciled);
                            if reconciled {
                                log_diag(
                                    stderr,
                                    quiet,
                                    &format!(
                                        "confirmed dead owner {:?} released its kernel execution lock; transitioned to infra_failed for bounded recovery",
                                        active_att.run_id
                                    ),
                                );
                                run_id = new_attest_run_id(&cand_oid);
                            }
                            continue;
                        }
                    }

                    let now_i = Instant::now();
                    if now_i >= deadline {
                        log_diag(
                            stderr,
                            quiet,
                            &format!(
                                "timed out after {wait_timeout:?} waiting for active owner run {:?}; exiting inconclusive without altering owner/slot",
                                active_att.run_id
                            ),
                        );
                        let mut sum = AttestSummary::base(no_cache);
                        sum.status = GateStatus::Inconclusive;
                        sum.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                        sum.retryable = true;
                        sum.project_id = pol.project_id;
                        sum.base_commit = base_oid;
                        sum.candidate = cand_oid;
                        sum.run_id = active_att.run_id.clone();
                        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                    }
                    let remaining = deadline - now_i;
                    let sleep_dur = backoff.min(remaining);
                    thread::sleep(sleep_dur);
                    if backoff < Duration::from_millis(150) {
                        backoff = (backoff * 2).min(Duration::from_millis(150));
                    }
                }
            }
        }
    }

    run_attest_launch_hook(&attest_cfg.run.run_id);
    let (outcome, env) = match launcher.attest_run(&attest_cfg) {
        Ok(res) => res,
        Err(err) => {
            let (mut st, mut rc, retry) =
                gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            if let Some(ref s) = sched {
                let sched_res = RunResult {
                    run_id: run_id.clone(),
                    exit_code: 0,
                    timed_out: false,
                    stream_truncated: false,
                    stream_closed_cleanly: false,
                    infra_fault: true,
                    infra_fault_reason: safe_reason_code(&rc).to_string(),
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
                };
                if let Err(c_err) = s.complete_attempt_with_failure_meta(
                    &sched_key,
                    &run_id,
                    &sched_res,
                    Some(&fail_meta),
                ) {
                    log_diag(
                        stderr,
                        quiet,
                        &format!("record scheduler failed attempt completion: {c_err}"),
                    );
                }
            }
            log_diag(stderr, quiet, &format!("sandboxed attest failed: {err}"));
            let mut audit_digest = String::new();
            if !valid_audit_dir.is_empty() {
                #[derive(Serialize)]
                struct AttestErrAudit<'a> {
                    schema_version: &'static str,
                    scope: &'static str,
                    project_id: &'a str,
                    base_commit: &'a str,
                    candidate_commit: &'a str,
                    run_id: &'a str,
                    verifier_id: &'a str,
                    profile: &'a str,
                    purpose: &'a str,
                    status: GateStatus,
                    reason_code: &'a str,
                    error: String,
                    recorded_at: chrono::DateTime<Utc>,
                }
                let rec_payload = AttestErrAudit {
                    schema_version: "oath.audit-payload/v1",
                    scope: "attest",
                    project_id: &pol.project_id,
                    base_commit: &base_oid,
                    candidate_commit: &cand_oid,
                    run_id: &run_id,
                    verifier_id: &vid,
                    profile: &prof,
                    purpose: &purp,
                    status: st,
                    reason_code: &rc,
                    error: err.to_string(),
                    recorded_at: Utc::now(),
                };
                match write_gate_audit_record(&valid_audit_dir, &rc, &rec_payload) {
                    Ok(d) => audit_digest = d,
                    Err(a_err) => {
                        let (ast, _, _) =
                            gate_err_details(&a_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                        log_diag(
                            stderr,
                            quiet,
                            &format!("write R52 audit record to --audit-dir {valid_audit_dir:?}: {a_err}"),
                        );
                        if ast == GateStatus::PolicyViolation {
                            st = GateStatus::PolicyViolation;
                            rc = REASON_POLICY_VIOLATION.to_string();
                        }
                    }
                }
            }
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.project_id = pol.project_id;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            sum.candidate_tree = cand_manifest.tree_oid;
            sum.manifest_digest = cand_manifest.digest;
            sum.spec_identity = spec_identity;
            sum.policy_digest = pol.digest;
            sum.run_id = run_id;
            sum.verifier_id = vid;
            sum.profile = prof;
            sum.purpose = purp;
            sum.audit_record_digest = audit_digest;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    let seal_inconclusive_on_abort = || {
        if let Some(ref s) = sched {
            let _ = s.complete_attempt_with_failure_meta(
                &sched_key,
                &run_id,
                &RunResult {
                    run_id: run_id.clone(),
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
                    execution_error: NullableError::some(REASON_INCOMPLETE_EXECUTION),
                    domain_verdict: DomainVerdict::Unknown,
                },
                Some(&fail_meta),
            );
        }
    };

    let payload_bytes = match base64::engine::general_purpose::STANDARD.decode(&env.payload) {
        Ok(b) => b,
        Err(err) => {
            seal_inconclusive_on_abort();
            log_diag(
                stderr,
                quiet,
                &format!("decode emitted DSSE payload: {err}"),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            sum.run_id = run_id;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let stmt: InTotoStatement = match decode_strict_json(&payload_bytes) {
        Ok(s) => s,
        Err(err) => {
            seal_inconclusive_on_abort();
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(
                stderr,
                quiet,
                &format!("validate emitted in-toto statement: {err}"),
            );
            let mut sum = AttestSummary::base(no_cache);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.base_commit = base_oid;
            sum.candidate = cand_oid;
            sum.run_id = run_id;
            return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let pred_bytes = stmt.predicate.get().as_bytes();
    let validated =
        match validate_verifier_outcome(pred_bytes, &pol.salt, &outcome.observable_inputs_digest) {
            Ok(v) => v,
            Err(err) => {
                seal_inconclusive_on_abort();
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("validate emitted verifier outcome: {err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.run_id = run_id;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        };

    // P0-10: Fail closed before writing --out, storing caches, or returning eligible if Tier-2 isolation was not verified.
    if validated.actual_isolation_tier < IsolationTier::Tier2
        || !validated.actual_isolation_props.verified_tier2()
    {
        seal_inconclusive_on_abort();
        log_diag(
            stderr,
            quiet,
            &format!(
                "sandbox run did not achieve verified Tier-2 isolation (tier={})",
                validated.actual_isolation_tier as u8
            ),
        );
        let sum = AttestSummary {
            scope: "attest",
            mode: DeploymentMode::Enforced,
            status: GateStatus::Inconclusive,
            reason: REASON_UNVERIFIED_ISOLATION.to_string(),
            retryable: false,
            project_id: validated.project_id,
            base_commit: base_oid,
            candidate: cand_oid,
            candidate_tree: cand_manifest.tree_oid,
            manifest_digest: validated.manifest_digest,
            spec_identity: validated.spec_identity,
            observable_inputs_digest: validated.observable_inputs_digest,
            policy_digest: validated.policy_digest,
            run_id: validated.run_id,
            verifier_id: validated.verifier_id,
            profile: validated.profile,
            purpose: validated.purpose,
            actual_isolation_tier: validated.actual_isolation_tier as u8,
            domain_verdict: validated.domain_verdict.as_str().to_string(),
            complete: validated.complete,
            no_cache,
            reused: false,
            out_path: String::new(),
            audit_record_digest: String::new(),
        };
        return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
    }

    let mut status = GateStatus::Inconclusive;
    let mut reason = REASON_INCOMPLETE_EXECUTION;
    if validated.complete && validated.execution_error.is_explicit_null() {
        match validated.domain_verdict {
            DomainVerdict::Pass => {
                status = GateStatus::Eligible;
                reason = REASON_OK;
            }
            DomainVerdict::Fail => {
                status = GateStatus::Failed;
                reason = REASON_REQUIRED_CASE_FAILED;
            }
            DomainVerdict::Unknown | DomainVerdict::Timeout => {}
        }
    }

    // Persist verified signed DSSE envelopes BEFORE sealing scheduler.json.
    if let Ok(mut env_bytes) = serde_json::to_vec_pretty(&env) {
        env_bytes.push(b'\n');
        if status == GateStatus::Eligible {
            if sched.is_some()
                && !run_store_dir.is_empty()
                && let Err(c_err) = write_private_json_file(
                    &run_store_dir,
                    &run_store_filename(&validated.run_id),
                    &env_bytes,
                )
            {
                log_diag(
                    stderr,
                    quiet,
                    &format!("store verified run handoff outcome: {c_err}"),
                );
                let (st, rc, _) =
                    gate_err_details(&c_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                if st == GateStatus::PolicyViolation {
                    seal_inconclusive_on_abort();
                    let mut sum = AttestSummary::base(no_cache);
                    sum.status = st;
                    sum.reason = rc;
                    sum.project_id = validated.project_id;
                    sum.base_commit = base_oid;
                    sum.candidate = cand_oid;
                    sum.run_id = validated.run_id;
                    return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                }
            }
            if !no_cache
                && !reuse_cache_dir.is_empty()
                && !reuse_key_digest.is_empty()
                && let Err(c_err) = write_private_json_file(
                    &reuse_cache_dir,
                    &format!("{reuse_key_digest}.dsse.json"),
                    &env_bytes,
                )
            {
                log_diag(
                    stderr,
                    quiet,
                    &format!("store verified outcome cache entry: {c_err}"),
                );
                let (st, rc, _) =
                    gate_err_details(&c_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                if st == GateStatus::PolicyViolation {
                    seal_inconclusive_on_abort();
                    let mut sum = AttestSummary::base(no_cache);
                    sum.status = st;
                    sum.reason = rc;
                    sum.project_id = validated.project_id;
                    sum.base_commit = base_oid;
                    sum.candidate = cand_oid;
                    sum.run_id = validated.run_id;
                    return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
                }
            }
        } else if status == GateStatus::Failed
            && !is_reverify_after_pass
            && !fail_store_dir.is_empty()
            && !reuse_key_digest.is_empty()
            && let Err(c_err) = write_private_json_file(
                &fail_store_dir,
                &format!("{reuse_key_digest}.dsse.json"),
                &env_bytes,
            )
        {
            log_diag(
                stderr,
                quiet,
                &format!("store verified failing outcome entry: {c_err}"),
            );
            let (st, rc, _) =
                gate_err_details(&c_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            if st == GateStatus::PolicyViolation {
                seal_inconclusive_on_abort();
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.project_id = validated.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.run_id = validated.run_id;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        }
    }

    if let Some(ref s) = sched {
        let mut scrubbed = Vec::new();
        if let Some(impl_p) = validated.implementation.as_ref()
            && let Some(obs) = impl_p.observed_cases.as_deref()
        {
            scrubbed = obs
                .iter()
                .cloned()
                .map(|mut oc| {
                    oc.diagnostic.clear(); // R52: raw diagnostics belong strictly in --audit-dir
                    oc
                })
                .collect();
        }
        let sched_res = RunResult {
            run_id: run_id.clone(),
            exit_code: 0,
            timed_out: false,
            stream_truncated: false,
            stream_closed_cleanly: validated.complete,
            infra_fault: false,
            infra_fault_reason: String::new(),
            environment_digest: String::new(),
            invocation_digest: String::new(),
            command_digest: String::new(),
            raw_stdout: Vec::new(),
            raw_stderr: Vec::new(),
            observed_cases: scrubbed,
            case_claim_links: Vec::new(),
            unmapped_claims: Vec::new(),
            execution_error: validated.execution_error.clone(),
            domain_verdict: validated.domain_verdict,
        };
        if let Err(c_err) = s.complete_attempt_with_failure_meta(
            &sched_key,
            &run_id,
            &sched_res,
            Some(&fail_meta),
        ) {
            let (st, rc, retry) =
                gate_err_details(&c_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            log_diag(
                stderr,
                quiet,
                &format!("record scheduler attempt completion: {c_err}"),
            );
            if st == GateStatus::PolicyViolation
                || rc == REASON_AUTHORITATIVE_CONFLICT
                || validated.domain_verdict == DomainVerdict::Fail
            {
                let mut sum = AttestSummary::base(no_cache);
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                sum.project_id = pol.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.run_id = run_id;
                sum.domain_verdict = validated.domain_verdict.as_str().to_string();
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        }
    }

    if !out_path.is_empty()
        && let Err(w_err) = write_verified_dsse_out(&env)
    {
        log_diag(stderr, quiet, &w_err);
        return ExitCode::Incomplete.as_i32();
    }

    let mut audit_digest = String::new();
    if status != GateStatus::Eligible && !valid_audit_dir.is_empty() {
        let mut failed_cases = Vec::new();
        if let Some(impl_p) = validated.implementation.as_ref()
            && let Some(obs) = impl_p.observed_cases.as_deref()
        {
            for oc in obs {
                if oc.status != oath_core::CaseOutcomeStatus::Pass {
                    failed_cases.push(GateAuditCaseDiag {
                        id: oc.id.clone(),
                        status: oc.status,
                        diagnostic: oc.diagnostic.clone(),
                    });
                }
            }
        }
        #[derive(Serialize)]
        struct AttestFailAudit<'a> {
            schema_version: &'static str,
            scope: &'static str,
            project_id: &'a str,
            base_commit: &'a str,
            candidate_commit: &'a str,
            run_id: &'a str,
            verifier_id: &'a str,
            profile: &'a str,
            purpose: &'a str,
            status: GateStatus,
            reason_code: &'a str,
            domain_verdict: &'a str,
            complete: bool,
            execution_error: &'a NullableError,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            failed_cases: Vec<GateAuditCaseDiag>,
            recorded_at: chrono::DateTime<Utc>,
        }
        let payload = AttestFailAudit {
            schema_version: "oath.audit-payload/v1",
            scope: "attest",
            project_id: &validated.project_id,
            base_commit: &base_oid,
            candidate_commit: &cand_oid,
            run_id: &validated.run_id,
            verifier_id: &validated.verifier_id,
            profile: &validated.profile,
            purpose: &validated.purpose,
            status,
            reason_code: reason,
            domain_verdict: validated.domain_verdict.as_str(),
            complete: validated.complete,
            execution_error: &validated.execution_error,
            failed_cases,
            recorded_at: Utc::now(),
        };
        match write_gate_audit_record(&valid_audit_dir, reason, &payload) {
            Ok(d) => audit_digest = d,
            Err(a_err) => {
                let (ast, arc, aretry) =
                    gate_err_details(&a_err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("write R52 audit record to --audit-dir {valid_audit_dir:?}: {a_err}"),
                );
                let mut sum = AttestSummary::base(no_cache);
                sum.status = ast;
                sum.reason = arc;
                sum.retryable = aretry;
                sum.project_id = validated.project_id;
                sum.base_commit = base_oid;
                sum.candidate = cand_oid;
                sum.run_id = validated.run_id;
                return emit_attest_result(json_out, quiet, stdout, stderr, &sum);
            }
        }
    }

    let sum = AttestSummary {
        scope: "attest",
        mode: DeploymentMode::Enforced,
        status,
        reason: reason.to_string(),
        retryable: false,
        project_id: validated.project_id,
        base_commit: base_oid,
        candidate: cand_oid,
        candidate_tree: cand_manifest.tree_oid,
        manifest_digest: validated.manifest_digest,
        spec_identity: validated.spec_identity,
        observable_inputs_digest: validated.observable_inputs_digest,
        policy_digest: validated.policy_digest,
        run_id: validated.run_id,
        verifier_id: validated.verifier_id,
        profile: validated.profile,
        purpose: validated.purpose,
        actual_isolation_tier: validated.actual_isolation_tier as u8,
        domain_verdict: validated.domain_verdict.as_str().to_string(),
        complete: validated.complete,
        no_cache,
        reused: false,
        out_path: out_path.to_string(),
        audit_record_digest: audit_digest,
    };
    emit_attest_result(json_out, quiet, stdout, stderr, &sum)
}

fn active_attempt(rec: &oath_runner::GroupRecord) -> Option<&ExecutionAttempt> {
    rec.attempts.iter().find(|a| a.run_id == rec.active_run_id)
}

fn absolutize_path(p: &str) -> Result<PathBuf, std::io::Error> {
    let path = Path::new(p);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

fn emit_attest_result<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    sum: &AttestSummary,
) -> i32 {
    if json_out {
        if let Err(err) = emit_json(stdout, sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let mut line = format!(
            "attest: status={} reason={} verdict={} tier={}",
            sum.status, sum.reason, sum.domain_verdict, sum.actual_isolation_tier
        );
        if sum.reused {
            line.push_str(" reused=true");
        }
        if !sum.out_path.is_empty() {
            line.push_str(&format!(" out={}", sum.out_path));
        }
        let _ = writeln!(stdout, "{line}");
    }
    sum.status.exit_code().as_i32()
}

fn build_combined_expected_scope(expected_packages: &[String], expected_scope: &[String]) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for p in expected_packages {
        let t = p.trim();
        if !t.is_empty() {
            seen.insert(t.to_string());
        }
    }
    for s in expected_scope {
        let t = s.trim();
        if !t.is_empty() {
            seen.insert(t.to_string());
        }
    }
    seen.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn compute_attest_reuse_key(
    pol: &Policy,
    cand_oid: &str,
    cand_manifest: &SourceManifest,
    spec_identity: &str,
    verifier_id: &str,
    profile: &str,
    purpose: &str,
    oracle_ind: &str,
    key_id: &str,
    priv_key: &SigningKey,
    sorted_pkgs: &[String],
    sorted_exp_pkgs: &[String],
    sorted_exp_scope: &[String],
    canon_claims: &BTreeMap<String, Vec<String>>,
) -> String {
    let pub_bytes = priv_key.verifying_key().to_bytes();
    let pub_sum = hex::encode(Sha256::digest(pub_bytes));
    let bin_hash = std::env::current_exe()
        .ok()
        .and_then(|exe| fs::read(exe).ok())
        .map(|raw| hex::encode(Sha256::digest(&raw)))
        .unwrap_or_default();
    let go_version = std::process::Command::new("/usr/local/go/bin/go")
        .arg("version")
        .output()
        .or_else(|_| std::process::Command::new("go").arg("version").output())
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    #[derive(Serialize)]
    struct ReuseKeyInput<'a> {
        schema: &'static str,
        project_id: &'a str,
        commit_oid: &'a str,
        tree_oid: &'a str,
        manifest_digest: &'a str,
        policy_digest: &'a str,
        spec_identity: &'a str,
        trust_epoch: Counter,
        salt: &'a str,
        platform: &'a str,
        profile: &'a str,
        purpose: &'a str,
        verifier_id: &'a str,
        oracle_independence: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        key_id: &'a str,
        signer_pub_sha256: &'a str,
        go_version: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        binary_sha256: &'a str,
        #[serde(skip_serializing_if = "slice_is_empty")]
        packages: &'a [String],
        #[serde(skip_serializing_if = "slice_is_empty")]
        expected_packages: &'a [String],
        #[serde(skip_serializing_if = "slice_is_empty")]
        expected_scope: &'a [String],
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        claim_mappings: &'a BTreeMap<String, Vec<String>>,
    }
    let platform = default_platform();
    canonical_json_and_sha256(&ReuseKeyInput {
        schema: "oath.attest-reuse-key/v1",
        project_id: &pol.project_id,
        commit_oid: cand_oid,
        tree_oid: &cand_manifest.tree_oid,
        manifest_digest: &cand_manifest.digest,
        policy_digest: &pol.digest,
        spec_identity,
        trust_epoch: pol.trust_epoch,
        salt: &pol.salt,
        platform: &platform,
        profile,
        purpose,
        verifier_id,
        oracle_independence: oracle_ind,
        key_id,
        signer_pub_sha256: &pub_sum,
        go_version: &go_version,
        binary_sha256: &bin_hash,
        packages: sorted_pkgs,
        expected_packages: sorted_exp_pkgs,
        expected_scope: sorted_exp_scope,
        claim_mappings: canon_claims,
    })
    .map(|(_, h)| h)
    .unwrap_or_default()
}

fn slice_is_empty(s: &&[String]) -> bool {
    s.is_empty()
}

#[allow(clippy::too_many_arguments)]
fn verify_stored_attest_outcome(
    raw: &[u8],
    base_signers: &[SignerIdentity],
    priv_key: &SigningKey,
    key_id: &str,
    pol: &Policy,
    cand_oid: &str,
    cand_manifest: &SourceManifest,
    spec_identity: &str,
    verifier_id: &str,
    profile: &str,
    purpose: &str,
    oracle_ind: &str,
    want_inv_digest: &str,
    want_checker_digest: &str,
    want_bin_digest: &str,
    expected_combined_scope: &[String],
    canon_claims: &BTreeMap<String, Vec<String>>,
    want_verdict: DomainVerdict,
    want_run_id: &str,
) -> Result<(VerifierOutcome, DSSEEnvelope), String> {
    let env: DSSEEnvelope = decode_strict_json(raw).map_err(|e| e.to_string())?;
    let live_pub_line = format_openssh_public_key(&priv_key.verifying_key());
    let (_, derived_key_id) =
        parse_openssh_public_key(&live_pub_line).map_err(|e| e.to_string())?;
    let want_key_id = if key_id.trim().is_empty() {
        derived_key_id.as_str()
    } else {
        key_id.trim()
    };
    if env.signatures.is_empty() || env.signatures[0].keyid != want_key_id {
        return Err("stored outcome DSSE keyid mismatch".to_string());
    }
    let live_signers = vec![SignerIdentity {
        principal: "live-verifier".to_string(),
        role: "verifier".to_string(),
        public_key: live_pub_line,
        key_id: want_key_id.to_string(),
        revoked: false,
        namespaces: Vec::new(),
        valid_after: None,
        valid_before: None,
    }];
    let (stmt, _) = verify_envelope(
        &env,
        SSHSIG_NAMESPACE_VERIFIER,
        &live_signers,
        &["verifier"],
    )
    .map_err(|e| format!("stored outcome failed live key signature check: {e}"))?;

    if !base_signers.is_empty() {
        verify_envelope(
            &env,
            SSHSIG_NAMESPACE_VERIFIER,
            base_signers,
            &["verifier", "publisher"],
        )
        .map_err(|e| format!("stored outcome failed base allowed_signers/revocation check: {e}"))?;
    }
    if stmt.predicate_type != PREDICATE_TYPE_VERIFIER_OUTCOME {
        return Err(format!(
            "unexpected stored predicateType {:?}",
            stmt.predicate_type
        ));
    }
    if !statement_has_subject_sha256(&stmt, &cand_manifest.digest) {
        return Err("stored outcome subject does not bind candidate manifest digest".to_string());
    }
    let pred_bytes = stmt.predicate.get().as_bytes();
    let validated = validate_verifier_outcome(pred_bytes, &pol.salt, "").map_err(|e| e.to_string())?;
    if !want_run_id.is_empty() && validated.run_id != want_run_id {
        return Err(format!(
            "stored outcome run_id {:?} does not match expected {want_run_id:?}",
            validated.run_id
        ));
    }
    if validated.project_id != pol.project_id
        || validated.subject_kind != SubjectKind::Implementation
        || validated.manifest_digest != cand_manifest.digest
        || validated.policy_digest != pol.digest
        || validated.spec_identity != spec_identity
        || validated.trust_epoch != pol.trust_epoch
        || validated.salt != pol.salt
        || validated.verifier_id != verifier_id
        || validated.profile != profile
        || validated.purpose != purpose
        || validated.platform != default_platform()
        || validated.oracle_independence != oracle_ind
    {
        return Err("stored outcome header mismatch".to_string());
    }
    if want_inv_digest.is_empty() || validated.invocation_digest != want_inv_digest {
        return Err(
            "stored outcome invocation_digest mismatch (packages/flags/limits differ)".to_string(),
        );
    }
    if want_checker_digest.is_empty() || validated.checker_digest != want_checker_digest {
        return Err("stored outcome checker_digest mismatch (go/bwrap toolchain changed)".to_string());
    }
    if want_bin_digest.is_empty() || validated.verifier_binary_digest != want_bin_digest {
        return Err(
            "stored outcome verifier_binary_digest mismatch (oath binary changed)".to_string(),
        );
    }
    if validated.actual_isolation_tier < IsolationTier::Tier2
        || !validated.actual_isolation_props.verified_tier2()
        || !validated.independent_observer
    {
        return Err("stored outcome lacks verified Tier-2 independent observation".to_string());
    }
    if validated.domain_verdict != want_verdict
        || !validated.complete
        || !validated.execution_error.is_explicit_null()
    {
        return Err(format!(
            "stored outcome verdict {:?} (complete={}) does not match expected {:?}",
            validated.domain_verdict, validated.complete, want_verdict
        ));
    }
    let Some(impl_p) = validated.implementation.as_ref() else {
        return Err("stored outcome commit/tree mismatch (R45)".to_string());
    };
    if impl_p.producing_commit != cand_oid || impl_p.candidate_tree != cand_manifest.tree_oid {
        return Err("stored outcome commit/tree mismatch (R45)".to_string());
    }
    let mut got_scope = impl_p.expected_scope.clone().unwrap_or_default();
    got_scope.sort();
    if got_scope != expected_combined_scope {
        return Err("stored outcome expected_scope mismatch".to_string());
    }

    let mut want_claims: BTreeSet<String> = BTreeSet::new();
    for (cid, claims) in canon_claims {
        for cl in claims {
            want_claims.insert(format!("{cid}\0{cl}"));
        }
    }
    let mut got_claims: BTreeSet<String> = BTreeSet::new();
    if let Some(links) = impl_p.case_claim_links.as_deref() {
        for link in links {
            if link.case_id.trim().is_empty() || link.claim_id.trim().is_empty() {
                return Err("stored outcome contains malformed case_claim_link".to_string());
            }
            if want_verdict == DomainVerdict::Pass && !link.satisfied {
                return Err(
                    "stored passing outcome contains unsatisfied case_claim_link".to_string(),
                );
            }
            let pair = format!("{}\0{}", link.case_id, link.claim_id);
            if !want_claims.contains(&pair) {
                return Err("stored outcome contains unexpected case_claim_link".to_string());
            }
            got_claims.insert(pair);
        }
    }
    if want_verdict == DomainVerdict::Pass && got_claims != want_claims {
        return Err("stored passing outcome case_claim_links mismatch".to_string());
    }
    Ok((validated, env))
}
