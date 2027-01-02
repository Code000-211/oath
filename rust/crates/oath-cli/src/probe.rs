//! `oath probe` — Phase 0 target capability characterization (local Git + optional GitHub/Forgejo).

use crate::flags::FlagSet;
use crate::helpers::{emit_json, log_diag, DEFAULT_TARGET_REF};
use oath_core::{
    safe_reason_code, DeploymentMode, ExitCode, GateStatus, REASON_COMPETING_WRITE_PATH,
    REASON_INFRA_FAULT, REASON_OK, REASON_POLICY_VIOLATION, REASON_WRITER_NOT_QUALIFIED,
};
use oath_publish::forge::{ForgejoClient, GitHubClient};
use oath_publish::publisher::{Publisher, SessionGitPlumbing};
use serde::Serialize;
use std::io::Write;
use std::sync::Arc;

#[derive(Debug, Serialize)]
struct ProbeSummary {
    scope: &'static str,
    mode: DeploymentMode,
    status: GateStatus,
    reason: String,
    retryable: bool,
    qualified: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    provider: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    owner_type: String,
    target_ref: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    base_commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    git_version: String,
    git_meets_minimum: bool,
    supports_merge_tree: bool,
    supports_atomic_push: bool,
    sole_parent_enforceable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    competing_write_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    blockers: Vec<String>,
}

pub fn cmd_probe<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let flags = match FlagSet::new("probe")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("repo", ".")
        .string_flag("ref", DEFAULT_TARGET_REF)
        .bool_flag("require-qualified", false)
        .string_flag("github-owner", "")
        .string_flag("github-repo", "")
        .string_flag("github-api-url", "")
        .string_flag("github-token-env", "GITHUB_TOKEN")
        .string_flag("publisher-actor", "")
        .string_flag("forgejo-url", "")
        .string_flag("forgejo-owner", "")
        .string_flag("forgejo-repo", "")
        .string_flag("forgejo-token-env", "FORGEJO_TOKEN")
        .string_flag("publisher-username", "")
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
    let require_qualified = flags.get_bool("require-qualified");

    if !flags.positional.is_empty() {
        log_diag(
            stderr,
            quiet,
            &format!("unexpected positional arguments: {:?}", flags.positional),
        );
        let sum = ProbeSummary {
            scope: "probe",
            mode: DeploymentMode::Observe,
            status: GateStatus::PolicyViolation,
            reason: REASON_POLICY_VIOLATION.to_string(),
            retryable: false,
            qualified: false,
            provider: String::new(),
            owner_type: String::new(),
            target_ref: target_ref.to_string(),
            base_commit: String::new(),
            git_version: String::new(),
            git_meets_minimum: false,
            supports_merge_tree: false,
            supports_atomic_push: false,
            sole_parent_enforceable: false,
            competing_write_paths: Vec::new(),
            blockers: Vec::new(),
        };
        if json_out {
            let _ = emit_json(stdout, &sum);
        }
        return ExitCode::PolicyViolation.as_i32();
    }

    let git = match git_core::GitSession::open(repo_dir) {
        Ok(s) => s,
        Err(err) => {
            log_diag(stderr, quiet, &format!("open repo: {err}"));
            let sum = ProbeSummary {
                scope: "probe",
                mode: DeploymentMode::Observe,
                status: GateStatus::Inconclusive,
                reason: REASON_INFRA_FAULT.to_string(),
                retryable: false,
                qualified: false,
                provider: String::new(),
                owner_type: String::new(),
                target_ref: target_ref.to_string(),
                base_commit: String::new(),
                git_version: String::new(),
                git_meets_minimum: false,
                supports_merge_tree: false,
                supports_atomic_push: false,
                sole_parent_enforceable: false,
                competing_write_paths: Vec::new(),
                blockers: vec![err.to_string()],
            };
            if json_out {
                let _ = emit_json(stdout, &sum);
            }
            return ExitCode::Incomplete.as_i32();
        }
    };

    let plumbing = Arc::new(SessionGitPlumbing::new(git.repo_root()));
    let publisher = Publisher::new(Some(plumbing), None, oath_core::Counter(0));
    let qual = match publisher.qualify_setup(target_ref, &[], false) {
        Ok(q) => q,
        Err(err) => {
            log_diag(stderr, quiet, &format!("probe failed: {err}"));
            let sum = ProbeSummary {
                scope: "probe",
                mode: DeploymentMode::Observe,
                status: GateStatus::Inconclusive,
                reason: safe_reason_code(REASON_INFRA_FAULT).to_string(),
                retryable: true,
                qualified: false,
                provider: String::new(),
                owner_type: String::new(),
                target_ref: target_ref.to_string(),
                base_commit: String::new(),
                git_version: String::new(),
                git_meets_minimum: false,
                supports_merge_tree: false,
                supports_atomic_push: false,
                sole_parent_enforceable: false,
                competing_write_paths: Vec::new(),
                blockers: vec![err.to_string()],
            };
            if json_out {
                let _ = emit_json(stdout, &sum);
            }
            return ExitCode::Incomplete.as_i32();
        }
    };

    let mut sum = ProbeSummary {
        scope: "probe",
        mode: qual.recommended_mode,
        status: GateStatus::Eligible,
        reason: REASON_OK.to_string(),
        retryable: false,
        qualified: qual.qualified,
        provider: String::new(),
        owner_type: String::new(),
        target_ref: qual.target_ref,
        base_commit: String::new(),
        git_version: String::new(),
        git_meets_minimum: false,
        supports_merge_tree: false,
        supports_atomic_push: false,
        sole_parent_enforceable: false,
        competing_write_paths: Vec::new(),
        blockers: qual.blockers,
    };

    let has_probe = qual.probe.is_some();
    if let Some(p) = qual.probe {
        sum.base_commit = p.base_commit;
        sum.git_version = p.git_version;
        sum.git_meets_minimum = p.git_meets_minimum;
        sum.supports_merge_tree = p.supports_merge_tree;
        sum.supports_atomic_push = p.supports_atomic_push;
        sum.sole_parent_enforceable = p.sole_parent_enforceable;
        sum.competing_write_paths = p.competing_write_paths.unwrap_or_default();
    }

    let gh_owner = flags.get_string("github-owner").trim();
    let gh_repo = flags.get_string("github-repo").trim();
    let gh_api_url = flags.get_string("github-api-url").trim();
    let gh_token_env = flags.get_string("github-token-env").trim();
    let pub_actor = flags.get_string("publisher-actor").trim();

    let fj_url = flags.get_string("forgejo-url").trim();
    let fj_owner = flags.get_string("forgejo-owner").trim();
    let fj_repo = flags.get_string("forgejo-repo").trim();
    let fj_token_env = flags.get_string("forgejo-token-env").trim();
    let pub_user = flags.get_string("publisher-username").trim();

    let want_gh = !gh_owner.is_empty() || !gh_repo.is_empty();
    let want_fj = !fj_url.is_empty() || !fj_owner.is_empty() || !fj_repo.is_empty();

    if want_gh && want_fj {
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        sum.qualified = false;
        sum.mode = DeploymentMode::Observe;
        sum.blockers
            .push("cannot probe both GitHub and Forgejo simultaneously".to_string());
    } else if want_gh {
        sum.provider = "github".to_string();
        let mut client = GitHubClient::new(gh_owner, gh_repo).with_publisher_actor(pub_actor);
        if !gh_api_url.is_empty() {
            client = client.with_base_url(gh_api_url);
        }
        if let Ok(tok) = std::env::var(gh_token_env) {
            client = client.with_token(tok);
        }
        match client.probe_repo_capabilities(target_ref) {
            Ok(rep) => {
                sum.owner_type = rep.owner_type;
                sum.mode = rep.recommended_mode;
                sum.competing_write_paths = rep.competing_write_paths;
                sum.blockers = rep.blockers;
                sum.sole_parent_enforceable = rep.recommended_mode == DeploymentMode::Enforced
                    && sum.blockers.is_empty()
                    && sum.competing_write_paths.is_empty();
                sum.qualified = sum.git_meets_minimum && sum.sole_parent_enforceable;
                if !sum.qualified {
                    sum.mode = DeploymentMode::Observe;
                }
            }
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("github capability probe failed: {err}"),
                );
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_WRITER_NOT_QUALIFIED.to_string();
                sum.retryable = true;
                sum.qualified = false;
                sum.mode = DeploymentMode::Observe;
                sum.blockers.push(format!("github probe error: {err}"));
            }
        }
    } else if want_fj {
        sum.provider = "forgejo".to_string();
        let mut client =
            ForgejoClient::new(fj_url, fj_owner, fj_repo).with_publisher_username(pub_user);
        if let Ok(tok) = std::env::var(fj_token_env) {
            client = client.with_token(tok);
        }
        match client.probe_capabilities(target_ref) {
            Ok(rep) => {
                sum.mode = rep.recommended_mode;
                sum.competing_write_paths = rep.competing_write_paths;
                sum.blockers = rep.blockers;
                sum.sole_parent_enforceable = rep.recommended_mode == DeploymentMode::Enforced
                    && sum.blockers.is_empty()
                    && sum.competing_write_paths.is_empty();
                sum.qualified = sum.git_meets_minimum && sum.sole_parent_enforceable;
                if !sum.qualified {
                    sum.mode = DeploymentMode::Observe;
                }
            }
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("forgejo capability probe failed: {err}"),
                );
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_WRITER_NOT_QUALIFIED.to_string();
                sum.retryable = true;
                sum.qualified = false;
                sum.mode = DeploymentMode::Observe;
                sum.blockers.push(format!("forgejo probe error: {err}"));
            }
        }
    }

    if !has_probe || !sum.git_meets_minimum {
        sum.status = GateStatus::Inconclusive;
        sum.reason = REASON_WRITER_NOT_QUALIFIED.to_string();
        sum.qualified = false;
        sum.mode = DeploymentMode::Observe;
    }
    if require_qualified && !sum.qualified && sum.status != GateStatus::PolicyViolation {
        sum.status = GateStatus::Inconclusive;
        if !sum.competing_write_paths.is_empty() {
            sum.reason = REASON_COMPETING_WRITE_PATH.to_string();
        } else {
            sum.reason = REASON_WRITER_NOT_QUALIFIED.to_string();
        }
    }

    if json_out {
        if let Err(err) = emit_json(stdout, &sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let _ = writeln!(
            stdout,
            "probe: target={} git={} meets_min={} recommended_mode={} qualified={}",
            sum.target_ref,
            sum.git_version,
            sum.git_meets_minimum,
            sum.mode.as_str(),
            sum.qualified
        );
        for b in &sum.blockers {
            let _ = writeln!(stdout, "  blocker: {b}");
        }
    }
    sum.status.exit_code().as_i32()
}
