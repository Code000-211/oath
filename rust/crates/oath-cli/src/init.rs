//! `oath init` — proposes a starter `.oath/policy.json` (grants zero trust, installs no hooks).

use crate::flags::FlagSet;
use crate::helpers::{log_diag, write_file_atomic, DEFAULT_TARGET_REF, emit_json};
use oath_core::{
    parse_policy, AssuranceDimensions, Counter, DeploymentMode, ExitCode, GateStatus,
    IsolationTier, Policy, REASON_OK, REASON_POLICY_VIOLATION, SCHEMA_VERSION_POLICY,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
struct InitSummary {
    scope: &'static str,
    mode: DeploymentMode,
    status: GateStatus,
    reason: &'static str,
    retryable: bool,
    advisory: bool,
    trust_granted: bool,
    hooks_installed: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    out_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<Policy>,
}

fn generate_random_salt_hex() -> Result<String, String> {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return Ok(hex::encode(buf));
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let digest = hasher.finalize();
    Ok(hex::encode(&digest[..16]))
}

pub fn cmd_init<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let flags = match FlagSet::new("init")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("repo", ".")
        .string_flag("ref", DEFAULT_TARGET_REF)
        .string_flag("project", "")
        .string_flag("out", "")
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
    let target_ref = flags.get_string("ref");
    let project_id = flags.get_string("project");
    let out_path = flags.get_string("out");

    let abs_repo = match std::fs::canonicalize(repo_dir).or_else(|_| {
        let p = Path::new(repo_dir);
        if p.is_absolute() {
            Ok(p.to_path_buf())
        } else {
            std::env::current_dir().map(|cwd| cwd.join(p))
        }
    }) {
        Ok(p) => p,
        Err(err) => {
            log_diag(stderr, quiet, &format!("resolve repo path: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    };

    let proj = if project_id.is_empty() {
        abs_repo
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("repo")
            .to_string()
    } else {
        project_id.to_string()
    };

    let salt_hex = match generate_random_salt_hex() {
        Ok(s) => s,
        Err(err) => {
            log_diag(stderr, quiet, &format!("generate salt: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    };

    let pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: proj,
        target_ref: target_ref.to_string(),
        mode: DeploymentMode::Observe.as_str().to_string(),
        strict_mode: false,
        trust_epoch: Counter(1),
        salt: format!("salt-{salt_hex}"),
        spec_root_prefixes: Some(vec![
            ".oath/spec-chain".to_string(),
            ".oath/policy.json".to_string(),
            ".oath/allowed_signers".to_string(),
            ".oath/revocations".to_string(),
        ]),
        evidence_prefixes: Some(vec![
            ".oath/evidence".to_string(),
            ".oath/receipts".to_string(),
            ".oath/audit".to_string(),
        ]),
        allow_submodules: false,
        allow_lfs: false,
        allow_multi_assignment: false,
        allow_cross_job_import: false,
        allow_selective_reuse: false,
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["go-test".to_string()]),
        hard_floors: AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier2 as i32,
            require_verified_tier2: true,
            oracle_independence: "protected_blackbox".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            min_bound: Counter(1),
            provenance_required: false,
            freshness_required: true,
            raw_digests_required: true,
            ..AssuranceDimensions::default()
        },
        default_new_case_floor: AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier2 as i32,
            require_verified_tier2: true,
            oracle_independence: "protected_blackbox".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            min_bound: Counter(1),
            freshness_required: true,
            ..AssuranceDimensions::default()
        },
        allowed_env_vars: None,
        pre_declared_platform_map: None,
        control_patterns: None,
        required_review_quorum: Counter(1),
        require_personal_sig: true,
        max_infra_retries: Counter(1),
        global_worker_budget: Counter(4),
        allow_solo_maintainer: false,
        digest: String::new(),
    };

    let raw = match serde_json::to_vec_pretty(&pol) {
        Ok(b) => b,
        Err(err) => {
            log_diag(stderr, quiet, &format!("marshal starter policy: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    };

    // Self-verify starter policy parses cleanly through oath_core::parse_policy.
    let parsed = match parse_policy(&raw) {
        Ok(p) => p,
        Err(err) => {
            log_diag(stderr, quiet, &format!("validate starter policy: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    };

    if !out_path.is_empty() {
        if Path::new(out_path).exists() {
            log_diag(
                stderr,
                quiet,
                &format!("refusing to overwrite existing file {out_path:?}"),
            );
            if json_out {
                let _ = emit_json(
                    stdout,
                    &InitSummary {
                        scope: "init",
                        mode: DeploymentMode::Observe,
                        status: GateStatus::PolicyViolation,
                        reason: REASON_POLICY_VIOLATION,
                        retryable: false,
                        advisory: false,
                        trust_granted: false,
                        hooks_installed: false,
                        out_path: String::new(),
                        policy: None,
                    },
                );
            }
            return ExitCode::PolicyViolation.as_i32();
        }
        let mut with_nl = raw.clone();
        with_nl.push(b'\n');
        if let Err(err) = write_file_atomic(out_path, &with_nl, 0o644) {
            log_diag(
                stderr,
                quiet,
                &format!("write starter policy {out_path:?}: {err}"),
            );
            return ExitCode::Incomplete.as_i32();
        }
    }

    let sum = InitSummary {
        scope: "init",
        mode: DeploymentMode::Observe,
        status: GateStatus::Eligible,
        reason: REASON_OK,
        retryable: false,
        advisory: true,
        trust_granted: false,
        hooks_installed: false,
        out_path: out_path.to_string(),
        policy: Some(parsed),
    };

    if json_out {
        if let Err(err) = emit_json(stdout, &sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        if !out_path.is_empty() {
            let _ = writeln!(
                stdout,
                "init: wrote proposed starter policy to {out_path} (advisory only; no trust granted, no hooks installed)"
            );
        } else {
            let _ = writeln!(stdout, "{}", String::from_utf8_lossy(&raw));
        }
    }
    ExitCode::Success.as_i32()
}
