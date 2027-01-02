//! `oath check` — voluntary local advisory Fast Loop (Mode A).
//!
//! Preserves 100% byte-for-byte parity on `--classify-only` across all M3 corpus fixtures,
//! executes real local `go test -json -count=1` and `cargo test --locked` when `--classify-only`
//! is omitted, validates private `.oath-local` cache isolation, and supports `--spec -`.

use crate::flags::FlagSet;
use crate::helpers::{
    default_platform, emit_json, gate_err_details, git_err_to_oath, is_allowed_package_arg,
    log_diag, read_bounded, MAX_SPEC_STDIN_BYTES,
};
use git_core::{DiffBackendPolicy, GitSession};
use oath_core::profiles::formal_design::{derive_obligations, derive_obligations_with_prior};
use oath_core::spec::{compute_affected_closure, ContractGraph};
use oath_core::{
    build_source_manifest, canonicalize_json, classify_change,
    load_base_policy, parse_policy, safe_reason_code, CLISummary, CaseOutcomeStatus,
    ClassifyChangeOptions, DeploymentMode, DiagnosticFinding, DomainVerdict,
    ExitCode, GateStatus, IsolationTier, ObservedCase, OpenDecision, Policy, PolicyLoadStatus,
    PolicyResolutionMode, RunSpec, SubjectKind, REASON_BASELINE_UNAVAILABLE, REASON_BUILD_FAILED,
    REASON_CACHE_ISOLATION_VIOLATION, REASON_ESCAPING_SYMLINK_OR_COLLISION,
    REASON_INCOMPLETE_EXECUTION, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK,
    REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED, REASON_REQUIRED_CASE_MISSING,
    REASON_REQUIRED_CASE_SKIPPED, REASON_SPEC_UNAPPROVED_EDIT, REASON_ZERO_TEST_SUITE,
};
use oath_evidence::decode_strict_json;
use oath_runner::adapter::cargotest::{Adapter as CargoTestAdapter, CargoTestScope};
use oath_runner::adapter::gotest::Adapter as GoTestAdapter;
use oath_runner::adapter::is_case_platform_exempt;
use oath_runner::adapter::nextest::{Adapter as NextestAdapter, NextestRunConfig};
use oath_runner::cache::validate_cache_config;
use oath_runner::supervisor::Supervisor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecProposalRequest {
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    parent_spec_digest: String,
    #[serde(default)]
    affected_ids: Vec<String>,
    #[serde(default)]
    clauses: Vec<SpecProposalClause>,
    #[serde(default)]
    graph: Option<ContractGraph>,
    #[serde(default)]
    prior_graph: Option<ContractGraph>,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    expected_cases: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecProposalClause {
    #[serde(default)]
    id: String,
    #[serde(default)]
    #[allow(dead_code)]
    op: String,
    #[serde(default)]
    #[allow(dead_code)]
    summary: String,
}

#[derive(Debug, Serialize)]
struct SpecDerivedObligation {
    id: String,
    node_id: String,
    subject_kind: SubjectKind,
    check_kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    expected_solver_verdict: String,
    mandatory: bool,
}

#[derive(Debug, Serialize)]
struct SpecCheckSummary {
    scope: &'static str,
    mode: DeploymentMode,
    advisory: bool,
    status: GateStatus,
    local_status: &'static str,
    protected_status: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    reason: String,
    retryable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    base_commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    candidate_commit: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    selected_packages: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    full_scope: Option<bool>,
    spec_revision: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    affected_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    derived_obligations: Vec<SpecDerivedObligation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    observed_cases: Vec<ObservedCase>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    open_decisions: Vec<OpenDecision>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    findings: Vec<DiagnosticFinding>,
}

pub fn cmd_check<W1: Write, W2: Write, R: Read>(
    args: &[String],
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let flags = match FlagSet::new("check")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .bool_flag("no-cache", false)
        .bool_flag("classify-only", false)
        .bool_flag("workspace", false)
        .bool_flag("doc", false)
        .string_flag("nextest-bin", "")
        .string_flag("nextest-sha256", "")
        .string_flag("repo", ".")
        .string_flag("base", "")
        .string_flag("candidate", "")
        .string_flag("spec", "")
        .string_flag("diff-backend", "auto")
        .parse(args)
    {
        Ok(f) => f,
        Err(ref e) if e == "help" => {
            crate::print_usage(stderr);
            return ExitCode::Incomplete.as_i32();
        }
        Err(err) => {
            let _ = writeln!(stderr, "oath: {err}");
            return ExitCode::Incomplete.as_i32();
        }
    };

    let json_out = flags.get_bool("json");
    let quiet = flags.get_bool("quiet");
    let no_cache = flags.get_bool("no-cache");
    let classify_only = flags.get_bool("classify-only");
    let rust_workspace = flags.get_bool("workspace");
    let rust_doc = flags.get_bool("doc");
    let nextest_bin = flags.get_string("nextest-bin");
    let nextest_sha256 = flags.get_string("nextest-sha256");
    let repo_dir = flags.get_string("repo");
    let base_rev = flags.get_string("base");
    let cand_rev = flags.get_string("candidate");
    let spec_src = flags.get_string("spec");

    if !nextest_sha256.is_empty() && nextest_bin.is_empty() {
        return emit_check_error(
            json_out,
            quiet,
            stdout,
            stderr,
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "",
            "",
            "--nextest-sha256 requires --nextest-bin",
        );
    }
    let diff_backend = match flags.get_string("diff-backend") {
        "auto" => DiffBackendPolicy::Auto,
        "reference" => DiffBackendPolicy::ReferenceOnly,
        "native" => DiffBackendPolicy::NativeOnly,
        other => {
            let _ = writeln!(
                stderr,
                "oath: invalid --diff-backend {other:?} (expected auto, reference, or native)"
            );
            return ExitCode::Incomplete.as_i32();
        }
    };
    let packages = &flags.positional;

    // P2-04: reject flag-like positional arguments (e.g. "-count=0").
    for pkg in packages {
        if pkg.starts_with('-') {
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "",
                "",
                &format!("positional package argument must not start with '-': {pkg:?}"),
            );
        }
    }

    if !spec_src.is_empty() {
        if classify_only {
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "",
                "",
                "--classify-only cannot be combined with --spec",
            );
        }
        return run_check_spec(
            spec_src, repo_dir, base_rev, cand_rev, no_cache, json_out, quiet, packages, stdin,
            stdout, stderr,
        );
    }

    let session = match GitSession::open(repo_dir) {
        Ok(s) => s,
        Err(err) => {
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "",
                "",
                &format!("open repo: {err}"),
            );
        }
    };

    let cand_ref = if cand_rev.is_empty() {
        "HEAD"
    } else {
        cand_rev
    };
    let cand_oid = match session.resolve_rev_cli(cand_ref) {
        Ok(oid) => oid,
        Err(err) => {
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                GateStatus::Inconclusive,
                REASON_BASELINE_UNAVAILABLE,
                "",
                "",
                &format!("resolve candidate {cand_ref:?}: {err}"),
            );
        }
    };
    let cand_hex = cand_oid.to_hex_string();

    let base_oid = if base_rev.is_empty() {
        cand_oid
    } else {
        match session.resolve_rev_cli(base_rev) {
            Ok(oid) => oid,
            Err(err) => {
                return emit_check_error(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    GateStatus::Inconclusive,
                    REASON_BASELINE_UNAVAILABLE,
                    "",
                    &cand_hex,
                    &format!("resolve base {base_rev:?}: {err}"),
                );
            }
        }
    };
    let base_hex = base_oid.to_hex_string();

    let cand_snap = match session.open_commit(cand_oid) {
        Ok(s) => s,
        Err(err) => {
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                &base_hex,
                &cand_hex,
                &format!("build source manifest: {err}"),
            );
        }
    };

    let base_snap_res = if base_oid == cand_oid {
        Ok(cand_snap)
    } else {
        session.open_commit(base_oid)
    };

    let Ok(base_snap) = base_snap_res else {
        // Base commit OID did not exist in ODB: preserve exact Mode A behavior.
        let base_err = base_snap_res.unwrap_err();
        let _ = load_base_policy(&session, &cand_snap);
        let _ = PolicyLoadStatus::Unreadable(base_err.to_string());
        if let Err(err) = build_source_manifest(&session, &cand_snap, false, false) {
            let (st, rc, _) = err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT);
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                st,
                rc,
                &base_hex,
                &cand_hex,
                &format!("build source manifest: {err}"),
            );
        }
        return emit_check_error(
            json_out,
            quiet,
            stdout,
            stderr,
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            &base_hex,
            &cand_hex,
            &format!("diff tree: resolve base commit {base_hex:?}: {base_err}"),
        );
    };

    let report = match classify_change(
        &session,
        &base_snap,
        &cand_snap,
        ClassifyChangeOptions {
            diff_backend,
            policy_mode: PolicyResolutionMode::ModeACompat,
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            let (st, rc, _) = err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT);
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                st,
                rc,
                &base_hex,
                &cand_hex,
                &format!("classify change: {err}"),
            );
        }
    };

    let mut sum = report.to_cli_summary();
    // P0-R2-01: In --classify-only mode, stop immediately with ZERO candidate materialization/exec.
    // Policy violation / inconclusive also stop immediately without running candidate code.
    if classify_only
        || sum.status == GateStatus::PolicyViolation
        || sum.status == GateStatus::Inconclusive
    {
        return emit_check_summary(json_out, quiet, stdout, stderr, &sum);
    }

    // Load optional base policy (best effort in Mode A).
    let pol: Option<Policy> = crate::helpers::read_blob_at_commit(
        &session,
        base_oid,
        crate::helpers::POLICY_REL_PATH,
    )
    .ok()
    .flatten()
    .and_then(|raw| parse_policy(&raw).ok());

    // Materialize commit C when --candidate is explicitly passed so tests run exact commit C.
    let _temp_iso;
    let run_dir: PathBuf = if !cand_rev.is_empty() {
        let tmp = match tempfile::Builder::new()
            .prefix("oath-check-run-")
            .tempdir()
        {
            Ok(d) => d,
            Err(err) => {
                return emit_check_error(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    &base_hex,
                    &cand_hex,
                    &format!("create isolated checkout dir: {err}"),
                );
            }
        };
        if let Err(err) = session
            .materialize_isolated_checkout(cand_oid, tmp.path())
            .map_err(git_err_to_oath)
        {
            let (st, rc, _) = gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                st,
                &rc,
                &base_hex,
                &cand_hex,
                &format!("materialize candidate {cand_hex}: {err}"),
            );
        }
        let path = tmp.path().to_path_buf();
        _temp_iso = Some(tmp);
        path
    } else {
        _temp_iso = None;
        session.repo_root().to_path_buf()
    };

    let has_go_mod = run_dir.join("go.mod").is_file();
    let has_cargo_toml = run_dir.join("Cargo.toml").is_file();

    let mut run_pkgs: Vec<String> = packages.to_vec();
    let mut full_scope = packages.is_empty();
    if run_pkgs.is_empty() {
        if has_go_mod {
            run_pkgs.push("./...".to_string());
        }
    } else if run_pkgs.iter().any(|p| p == "./...") {
        full_scope = true;
    }

    let mut findings: Vec<DiagnosticFinding> = sum.findings.clone().unwrap_or_default();
    let mut status = sum.status;
    let mut reason = sum.reason.clone();
    let mut retryable = sum.retryable;

    if !run_pkgs.is_empty() && has_go_mod {
        let local_cache_dir = match resolve_local_build_cache_dir(session.repo_root(), no_cache) {
            Ok(p) => p,
            Err(err) => {
                let (st, rc, _) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                );
                return emit_check_error(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    st,
                    &rc,
                    &base_hex,
                    &cand_hex,
                    &format!("local build cache rejected: {err}"),
                );
            }
        };
        let proj = project_id_or_default(pol.as_ref(), session.repo_root());
        let profile = default_profile_or_fallback(pol.as_ref());
        let run_id = format!("local-{}", unix_nanos());
        let spec = RunSpec {
            project_id: proj,
            run_id,
            shard_id: "local-0".to_string(),
            work_dir: run_dir.to_string_lossy().to_string(),
            command: String::new(),
            args: Vec::new(),
            allowed_env: BTreeMap::new(),
            platform: default_platform(),
            profile,
            purpose: "local_check".to_string(),
            group: "local".to_string(),
            trust_domain: "local-advisory".to_string(),
            isolation_tier: IsolationTier::Tier1,
            isolation_props: Default::default(),
            no_cache,
            build_cache_dir: local_cache_dir,
            timeout_ms: 5 * 60 * 1000,
            max_output_bytes: 0,
            expected_packages: Vec::new(),
            expected_scope: Vec::new(),
            pre_declared_platforms: BTreeMap::new(),
            claim_mappings: BTreeMap::new(),
        };
        log_diag(
            stderr,
            quiet,
            &format!(
                "running advisory local check (mode=A, tier=1, packages={run_pkgs:?})"
            ),
        );
        let sup = Supervisor::new(Arc::new(GoTestAdapter::new()));
        let (res_opt, err_opt) = match sup.run_go_test(&spec, &run_pkgs) {
            Ok(res) => (Some(res), None),
            Err(err) => {
                log_diag(stderr, quiet, &format!("local test execution error: {err}"));
                (None, Some(err))
            }
        };
        apply_run_result(
            res_opt.as_ref(),
            err_opt.as_ref(),
            pol.as_ref(),
            &spec.platform,
            &mut status,
            &mut reason,
            &mut retryable,
            &mut findings,
        );
    } else if has_cargo_toml && (packages.is_empty() || !has_go_mod) {
        // Real local Rust `cargo test --locked` execution when Cargo.lock is present (and fallback to cargo test).
        let local_cache_dir = match resolve_local_build_cache_dir(session.repo_root(), no_cache) {
            Ok(p) => p,
            Err(err) => {
                let (st, rc, _) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                );
                return emit_check_error(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    st,
                    &rc,
                    &base_hex,
                    &cand_hex,
                    &format!("local build cache rejected: {err}"),
                );
            }
        };
        let proj = project_id_or_default(pol.as_ref(), session.repo_root());
        let profile = default_profile_or_fallback(pol.as_ref());
        let spec = RunSpec {
            project_id: proj,
            run_id: format!("local-cargo-{}", unix_nanos()),
            shard_id: "local-0".to_string(),
            work_dir: run_dir.to_string_lossy().to_string(),
            command: String::new(),
            args: Vec::new(),
            allowed_env: BTreeMap::new(),
            platform: default_platform(),
            profile,
            purpose: "local_check".to_string(),
            group: "local".to_string(),
            trust_domain: "local-advisory".to_string(),
            isolation_tier: IsolationTier::Tier1,
            isolation_props: Default::default(),
            no_cache,
            build_cache_dir: local_cache_dir,
            timeout_ms: 5 * 60 * 1000,
            max_output_bytes: 0,
            expected_packages: Vec::new(),
            expected_scope: Vec::new(),
            pre_declared_platforms: BTreeMap::new(),
            claim_mappings: BTreeMap::new(),
        };
        let runner_res = if !nextest_bin.is_empty() {
            log_diag(
                stderr,
                quiet,
                "running advisory local check (mode=A, tier=1, runner=cargo-nextest)",
            );
            let nx_cfg = NextestRunConfig {
                binary_path: PathBuf::from(nextest_bin),
                expected_sha256: if nextest_sha256.is_empty() {
                    None
                } else {
                    Some(nextest_sha256.to_string())
                },
                workspace: rust_workspace,
                packages: if rust_workspace {
                    Vec::new()
                } else {
                    packages.to_vec()
                },
                include_doctests: rust_doc,
                locked: run_dir.join("Cargo.lock").is_file(),
                ..Default::default()
            };
            NextestAdapter::new().run_nextest(&spec, &nx_cfg)
        } else if rust_workspace || rust_doc {
            log_diag(
                stderr,
                quiet,
                "running advisory local check (mode=A, tier=1, runner=cargo-test-scoped)",
            );
            let scope = CargoTestScope {
                workspace: rust_workspace,
                packages: if rust_workspace {
                    Vec::new()
                } else {
                    packages.to_vec()
                },
                include_doctests: rust_doc,
                ..Default::default()
            };
            CargoTestAdapter::new().run_cargo_test_scoped(&spec, &scope)
        } else {
            log_diag(
                stderr,
                quiet,
                "running advisory local check (mode=A, tier=1, runner=cargo-test)",
            );
            CargoTestAdapter::new().run_cargo_test(&spec, packages)
        };
        match runner_res {
            Ok(res) => {
                apply_run_result(
                    Some(&res),
                    None,
                    pol.as_ref(),
                    &spec.platform,
                    &mut status,
                    &mut reason,
                    &mut retryable,
                    &mut findings,
                );
            }
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("local rust test execution error: {err}"),
                );
                apply_run_result(
                    None,
                    Some(&err),
                    pol.as_ref(),
                    &spec.platform,
                    &mut status,
                    &mut reason,
                    &mut retryable,
                    &mut findings,
                );
            }
        }
        if rust_workspace {
            full_scope = true;
            if run_pkgs.is_empty() {
                run_pkgs.push("--workspace".to_string());
            }
        } else if run_pkgs.is_empty() {
            run_pkgs.push(".".to_string());
        }
    }

    sum.status = status;
    sum.reason = reason;
    sum.retryable = retryable;
    sum.case_id = findings
        .first()
        .map(|f| f.case_id.clone())
        .unwrap_or_default();
    if !run_pkgs.is_empty() {
        sum.selected_packages = Some(run_pkgs);
        sum.full_scope = Some(full_scope);
    }
    sum.findings = if findings.is_empty() {
        None
    } else {
        Some(findings)
    };
    emit_check_summary(json_out, quiet, stdout, stderr, &sum)
}

#[allow(clippy::too_many_arguments)]
fn apply_run_result(
    res_opt: Option<&oath_core::RunResult>,
    err_opt: Option<&oath_core::OathError>,
    pol: Option<&Policy>,
    platform: &str,
    status: &mut GateStatus,
    reason: &mut String,
    retryable: &mut bool,
    findings: &mut Vec<DiagnosticFinding>,
) {
    if let Some(res) = res_opt {
        match res.domain_verdict {
            DomainVerdict::Pass => {
                // Preserve review_required if diff touched controls/specs.
            }
            DomainVerdict::Fail => {
                let mut test_reason = REASON_REQUIRED_CASE_FAILED;
                for oc in &res.observed_cases {
                    match oc.status {
                        CaseOutcomeStatus::BuildFail => {
                            test_reason = REASON_BUILD_FAILED;
                            findings.push(DiagnosticFinding {
                                reason_code: REASON_BUILD_FAILED.to_string(),
                                case_id: oc.id.clone(),
                                path: String::new(),
                                retryable: false,
                                counterexample: String::new(),
                            });
                        }
                        CaseOutcomeStatus::Fail
                        | CaseOutcomeStatus::Xpass
                        | CaseOutcomeStatus::Xfail => {
                            findings.push(DiagnosticFinding {
                                reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                                case_id: oc.id.clone(),
                                path: String::new(),
                                retryable: false,
                                counterexample: String::new(),
                            });
                        }
                        CaseOutcomeStatus::Skip => {
                            let pre_decl = pol
                                .and_then(|p| p.pre_declared_platform_map.as_ref());
                            let empty_map = BTreeMap::new();
                            let map = pre_decl.unwrap_or(&empty_map);
                            if !is_case_platform_exempt(&oc.id, platform, map) {
                                test_reason = REASON_REQUIRED_CASE_SKIPPED;
                                findings.push(DiagnosticFinding {
                                    reason_code: REASON_REQUIRED_CASE_SKIPPED.to_string(),
                                    case_id: oc.id.clone(),
                                    path: String::new(),
                                    retryable: false,
                                    counterexample: String::new(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
                if res.execution_error.value.as_deref() == Some(REASON_REQUIRED_CASE_MISSING) {
                    test_reason = REASON_REQUIRED_CASE_MISSING;
                    findings.push(DiagnosticFinding {
                        reason_code: REASON_REQUIRED_CASE_MISSING.to_string(),
                        case_id: String::new(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
                if res.observed_cases.is_empty()
                    && res.execution_error.value.as_deref() != Some(REASON_REQUIRED_CASE_MISSING)
                {
                    test_reason = REASON_ZERO_TEST_SUITE;
                    findings.push(DiagnosticFinding {
                        reason_code: REASON_ZERO_TEST_SUITE.to_string(),
                        case_id: String::new(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
                *status = GateStatus::Failed;
                *reason = test_reason.to_string();
            }
            DomainVerdict::Timeout => {
                *status = GateStatus::Inconclusive;
                *reason = REASON_INCOMPLETE_EXECUTION.to_string();
                *retryable = true;
                findings.push(DiagnosticFinding {
                    reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                    case_id: String::new(),
                    path: String::new(),
                    retryable: true,
                    counterexample: String::new(),
                });
            }
            _ => {
                *status = GateStatus::Inconclusive;
                let r = res
                    .execution_error
                    .value
                    .as_deref()
                    .map(safe_reason_code)
                    .unwrap_or(REASON_INCOMPLETE_EXECUTION);
                *reason = r.to_string();
                *retryable = res.infra_fault;
                findings.push(DiagnosticFinding {
                    reason_code: r.to_string(),
                    case_id: String::new(),
                    path: String::new(),
                    retryable: res.infra_fault,
                    counterexample: String::new(),
                });
            }
        }
    } else if err_opt.is_some() {
        *status = GateStatus::Inconclusive;
        *reason = REASON_INFRA_FAULT.to_string();
        *retryable = true;
        findings.push(DiagnosticFinding {
            reason_code: REASON_INFRA_FAULT.to_string(),
            case_id: String::new(),
            path: String::new(),
            retryable: true,
            counterexample: String::new(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn run_check_spec<W1: Write, W2: Write, R: Read>(
    spec_src: &str,
    repo_dir: &str,
    base_rev: &str,
    cand_rev: &str,
    no_cache: bool,
    json_out: bool,
    quiet: bool,
    packages: &[String],
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    if spec_src != "-" {
        return emit_check_error(
            json_out,
            quiet,
            stdout,
            stderr,
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "",
            "",
            "--spec currently requires '-' to read proposal JSON from stdin",
        );
    }
    let raw = match read_bounded(stdin, MAX_SPEC_STDIN_BYTES) {
        Ok(b) => b,
        Err(err) => {
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "",
                "",
                &format!("read spec proposal from stdin: {err}"),
            );
        }
    };
    let canon = match canonicalize_json(&raw) {
        Ok(c) => c,
        Err(err) => {
            let (st, rc, _) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                st,
                &rc,
                "",
                "",
                &format!("invalid spec proposal JSON: {err}"),
            );
        }
    };
    let prop: SpecProposalRequest = match decode_strict_json(&canon) {
        Ok(p) => p,
        Err(err) => {
            let (st, rc, _) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                st,
                &rc,
                "",
                "",
                &format!("decode spec proposal: {err}"),
            );
        }
    };

    let spec_rev = hex::encode(Sha256::digest(&canon));

    let mut id_set: BTreeSet<String> = BTreeSet::new();
    for id in &prop.affected_ids {
        if !id.is_empty() {
            id_set.insert(id.clone());
        }
    }
    for c in &prop.clauses {
        if !c.id.is_empty() {
            id_set.insert(c.id.clone());
        }
    }

    let mut derived_obls: Vec<SpecDerivedObligation> = Vec::new();
    if let Some(ref graph) = prop.graph {
        let obls_res = if let Some(ref prior) = prop.prior_graph {
            let closure = match compute_affected_closure(prior, graph) {
                Ok(c) => c,
                Err(err) => {
                    let (st, rc, _) = gate_err_details(
                        &err,
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    );
                    return emit_check_error(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        st,
                        &rc,
                        "",
                        "",
                        &format!("compute affected closure: {err}"),
                    );
                }
            };
            for nid in closure.affected_node_ids {
                id_set.insert(nid);
            }
            for eid in closure.affected_edge_ids {
                id_set.insert(eid);
            }
            derive_obligations_with_prior(Some(prior), graph)
        } else {
            for n in &graph.nodes {
                if !n.id.is_empty() {
                    id_set.insert(n.id.clone());
                }
            }
            derive_obligations(graph)
        };
        let obls = match obls_res {
            Ok(o) => o,
            Err(err) => {
                let (st, rc, _) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                return emit_check_error(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    st,
                    &rc,
                    "",
                    "",
                    &format!("derive formal obligations: {err}"),
                );
            }
        };
        derived_obls = obls
            .into_iter()
            .map(|ob| SpecDerivedObligation {
                id: ob.id,
                node_id: ob.node_id,
                subject_kind: ob.subject_kind,
                check_kind: ob.check_kind,
                expected_solver_verdict: ob.expected_solver_verdict,
                mandatory: ob.mandatory,
            })
            .collect();
    }

    let affected_ids: Vec<String> = id_set.into_iter().collect();

    let explicit_cand = !cand_rev.trim().is_empty();
    let explicit_base = !base_rev.trim().is_empty();
    let mut base_oid = String::new();
    let mut cand_oid = String::new();
    let session = match GitSession::open(repo_dir) {
        Ok(s) => {
            let resolve_cand = if cand_rev.is_empty() { "HEAD" } else { cand_rev };
            match s.resolve_rev_cli(resolve_cand) {
                Ok(oid) => cand_oid = oid.to_hex_string(),
                Err(err) if explicit_cand => {
                    return emit_check_error(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        GateStatus::Inconclusive,
                        REASON_BASELINE_UNAVAILABLE,
                        "",
                        "",
                        &format!("resolve --candidate {cand_rev:?}: {err}"),
                    );
                }
                Err(_) => {}
            }
            if explicit_base {
                match s.resolve_rev_cli(base_rev) {
                    Ok(oid) => base_oid = oid.to_hex_string(),
                    Err(err) => {
                        return emit_check_error(
                            json_out,
                            quiet,
                            stdout,
                            stderr,
                            GateStatus::Inconclusive,
                            REASON_BASELINE_UNAVAILABLE,
                            "",
                            &cand_oid,
                            &format!("resolve --base {base_rev:?}: {err}"),
                        );
                    }
                }
            } else {
                base_oid = cand_oid.clone();
            }
            Some(s)
        }
        Err(err) => {
            if explicit_cand || explicit_base {
                return emit_check_error(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    GateStatus::Inconclusive,
                    REASON_BASELINE_UNAVAILABLE,
                    "",
                    "",
                    &format!("open repo for explicit --base/--candidate: {err}"),
                );
            }
            None
        }
    };

    let run_pkgs: Vec<String> = if packages.is_empty() {
        prop.packages.clone()
    } else {
        packages.to_vec()
    };
    for p in &run_pkgs {
        if let Err(err) = is_allowed_package_arg(p) {
            let (st, rc, _) =
                gate_err_details(&err, GateStatus::PolicyViolation, REASON_POLICY_VIOLATION);
            return emit_check_error(
                json_out,
                quiet,
                stdout,
                stderr,
                st,
                &rc,
                &base_oid,
                &cand_oid,
                &format!("invalid spec package argument {p:?}: {err}"),
            );
        }
    }
    let spec_full_scope_ptr = if run_pkgs.is_empty() {
        None
    } else {
        Some(run_pkgs.iter().any(|p| p == "./..."))
    };

    let mut out = SpecCheckSummary {
        scope: "check",
        mode: DeploymentMode::Local,
        advisory: true,
        status: GateStatus::Eligible,
        local_status: "preview_only",
        protected_status: "ci_pending",
        reason: REASON_OK.to_string(),
        retryable: false,
        base_commit: base_oid.clone(),
        candidate_commit: cand_oid.clone(),
        selected_packages: run_pkgs.clone(),
        full_scope: spec_full_scope_ptr,
        spec_revision: spec_rev.clone(),
        affected_ids,
        derived_obligations: derived_obls,
        observed_cases: Vec::new(),
        open_decisions: Vec::new(),
        findings: Vec::new(),
    };

    if !prop.clauses.is_empty() || !out.derived_obligations.is_empty() {
        out.open_decisions.push(OpenDecision {
            id: format!("spec-proposal:{}", &spec_rev[..12]),
            kind: "meaning".to_string(),
            summary: format!(
                "proposal contains {} clause change(s) and {} derived obligation(s); protected approval required",
                prop.clauses.len(),
                out.derived_obligations.len()
            ),
            scope: String::new(),
            reason_code: REASON_SPEC_UNAPPROVED_EDIT.to_string(),
        });
    }

    if !run_pkgs.is_empty() {
        let mut work_dir = PathBuf::from(repo_dir);
        let mut cache_root = PathBuf::from(repo_dir);
        let mut _tmp_iso = None;
        if let Some(ref sess) = session {
            cache_root = sess.repo_root().to_path_buf();
            if !cand_rev.is_empty() && !cand_oid.is_empty() {
                let tmp = match tempfile::Builder::new()
                    .prefix("oath-spec-check-")
                    .tempdir()
                {
                    Ok(d) => d,
                    Err(err) => {
                        return emit_check_error(
                            json_out,
                            quiet,
                            stdout,
                            stderr,
                            GateStatus::Inconclusive,
                            REASON_INFRA_FAULT,
                            &base_oid,
                            &cand_oid,
                            &format!("create isolated spec checkout: {err}"),
                        );
                    }
                };
                if let Ok(oid) = git_core::Oid::from_hex(&cand_oid)
                    && let Err(err) = sess
                        .materialize_isolated_checkout(oid, tmp.path())
                        .map_err(git_err_to_oath)
                {
                    let (st, rc, _) =
                        gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                    return emit_check_error(
                        json_out,
                        quiet,
                        stdout,
                        stderr,
                        st,
                        &rc,
                        &base_oid,
                        &cand_oid,
                        &format!("materialize candidate {cand_oid}: {err}"),
                    );
                }
                work_dir = tmp.path().to_path_buf();
                _tmp_iso = Some(tmp);
            }
        }
        let local_cache_dir = match resolve_local_build_cache_dir(&cache_root, no_cache) {
            Ok(p) => p,
            Err(err) => {
                let (st, rc, _) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                );
                return emit_check_error(
                    json_out,
                    quiet,
                    stdout,
                    stderr,
                    st,
                    &rc,
                    &base_oid,
                    &cand_oid,
                    &format!("local build cache rejected: {err}"),
                );
            }
        };
        let spec = RunSpec {
            project_id: prop.project_id,
            run_id: format!("local-spec-{}", unix_nanos()),
            shard_id: "local-0".to_string(),
            work_dir: work_dir.to_string_lossy().to_string(),
            command: String::new(),
            args: Vec::new(),
            allowed_env: BTreeMap::new(),
            platform: default_platform(),
            profile: "local-advisory".to_string(),
            purpose: "spec_preview".to_string(),
            group: "local".to_string(),
            trust_domain: "local-advisory".to_string(),
            isolation_tier: IsolationTier::Tier1,
            isolation_props: Default::default(),
            no_cache,
            build_cache_dir: local_cache_dir,
            timeout_ms: 5 * 60 * 1000,
            max_output_bytes: 0,
            expected_packages: Vec::new(),
            expected_scope: prop.expected_cases,
            pre_declared_platforms: BTreeMap::new(),
            claim_mappings: BTreeMap::new(),
        };
        let sup = Supervisor::new(Arc::new(GoTestAdapter::new()));
        let (res_opt, err_opt) = match sup.run_go_test(&spec, &run_pkgs) {
            Ok(res) => (Some(res), None),
            Err(err) => (None, Some(err)),
        };
        if let Some(res) = res_opt {
            out.observed_cases = res.observed_cases;
            match res.domain_verdict {
                DomainVerdict::Pass => out.local_status = "local_complete",
                DomainVerdict::Fail => {
                    out.status = GateStatus::Failed;
                    out.local_status = "local_failed";
                    out.reason = REASON_REQUIRED_CASE_FAILED.to_string();
                    for oc in &out.observed_cases {
                        if oc.status != CaseOutcomeStatus::Pass {
                            out.findings.push(DiagnosticFinding {
                                reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                                case_id: oc.id.clone(),
                                path: String::new(),
                                retryable: false,
                                counterexample: String::new(),
                            });
                        }
                    }
                }
                _ => {
                    out.status = GateStatus::Inconclusive;
                    out.local_status = "local_incomplete";
                    out.reason = REASON_INCOMPLETE_EXECUTION.to_string();
                    out.retryable = res.infra_fault;
                }
            }
        } else if err_opt.is_some() {
            out.status = GateStatus::Inconclusive;
            out.local_status = "local_incomplete";
            out.reason = REASON_INFRA_FAULT.to_string();
            out.retryable = true;
        }
    }

    if json_out {
        if let Err(err) = emit_json(stdout, &out) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let _ = writeln!(
            stdout,
            "check (mode=A, advisory): status={} local={} protected={} spec_rev={} reason={}",
            out.status,
            out.local_status,
            out.protected_status,
            &out.spec_revision[..12],
            out.reason
        );
    }
    out.status.exit_code().as_i32()
}

/// Safely creates and validates `<repo>/.oath-local/cache/tier1/local-advisory/gocache` (P0-5).
pub(crate) fn resolve_local_build_cache_dir(
    repo_root: &Path,
    no_cache: bool,
) -> Result<String, oath_core::OathError> {
    if no_cache || repo_root.as_os_str().is_empty() {
        return Ok(String::new());
    }
    let real_root = fs::canonicalize(repo_root).map_err(|e| {
        oath_core::OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!("eval repo root symlinks: {e}"),
            false,
        )
    })?;

    let components = [".oath-local", "cache", "tier1", "local-advisory", "gocache"];
    let mut cur = real_root.clone();
    for comp in components {
        cur = cur.join(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                check_cache_dir_meta(&cur, &meta)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(unix)]
                let mk_res = {
                    use std::os::unix::fs::DirBuilderExt;
                    fs::DirBuilder::new().mode(0o700).create(&cur)
                };
                #[cfg(not(unix))]
                let mk_res = fs::create_dir(&cur);
                if let Err(mk_err) = mk_res
                    && mk_err.kind() != std::io::ErrorKind::AlreadyExists
                {
                    return Err(oath_core::OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("mkdir local cache {cur:?}: {mk_err}"),
                        false,
                    ));
                }
                let post_meta = fs::symlink_metadata(&cur).map_err(|pe| {
                    oath_core::OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("verify created local cache {cur:?}: {pe}"),
                        false,
                    )
                })?;
                check_cache_dir_meta(&cur, &post_meta)?;
            }
            Err(e) => {
                return Err(oath_core::OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("lstat local cache path {cur:?}: {e}"),
                    false,
                ));
            }
        }
    }

    let real_cache = fs::canonicalize(&cur).map_err(|e| {
        oath_core::OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("verify resolved local cache path: {e}"),
            false,
        )
    })?;
    if !real_cache.starts_with(&real_root) {
        return Err(oath_core::OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("local cache path {real_cache:?} escapes repository root {real_root:?}"),
            false,
        ));
    }
    validate_cache_config(
        IsolationTier::Tier1,
        "local-advisory",
        &real_cache.to_string_lossy(),
        false,
        false,
    )?;
    Ok(real_cache.to_string_lossy().to_string())
}

fn check_cache_dir_meta(cur: &Path, meta: &fs::Metadata) -> Result<(), oath_core::OathError> {
    if meta.file_type().is_symlink() {
        return Err(oath_core::OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink in local cache path {cur:?}"),
            false,
        ));
    }
    if !meta.is_dir() {
        return Err(oath_core::OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!("local cache component {cur:?} is not a directory"),
            false,
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o022 != 0 {
            return Err(oath_core::OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "local cache directory {cur:?} is group/world-writable (mode {mode:04o})"
                ),
                false,
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_check_error<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    status: GateStatus,
    reason: &str,
    base_oid: &str,
    cand_oid: &str,
    msg: &str,
) -> i32 {
    log_diag(stderr, quiet, msg);
    let safe_reason = safe_reason_code(reason).to_string();
    let sum = CLISummary {
        scope: "check".to_string(),
        mode: DeploymentMode::Local,
        status,
        reason: safe_reason.clone(),
        case_id: String::new(),
        retryable: false,
        base_commit: base_oid.to_string(),
        candidate_commit: cand_oid.to_string(),
        selected_packages: None,
        full_scope: None,
        open_count: 0,
        findings: Some(vec![DiagnosticFinding {
            reason_code: safe_reason,
            case_id: String::new(),
            path: String::new(),
            retryable: false,
            counterexample: String::new(),
        }]),
        receipt_hash: String::new(),
    };
    emit_check_summary(json_out, quiet, stdout, stderr, &sum)
}

fn emit_check_summary<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    sum: &CLISummary,
) -> i32 {
    if json_out {
        if let Err(err) = emit_json(stdout, sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        if sum.case_id.is_empty() {
            let _ = writeln!(
                stdout,
                "check (mode=A, advisory): status={} reason={}",
                sum.status, sum.reason
            );
        } else {
            let _ = writeln!(
                stdout,
                "check (mode=A, advisory): status={} reason={} case={}",
                sum.status, sum.reason, sum.case_id
            );
        }
    }
    sum.status.exit_code().as_i32()
}

fn project_id_or_default(pol: Option<&Policy>, repo_root: &Path) -> String {
    if let Some(p) = pol
        && !p.project_id.is_empty()
    {
        return p.project_id.clone();
    }
    repo_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repo")
        .to_string()
}

fn default_profile_or_fallback(pol: Option<&Policy>) -> String {
    if let Some(p) = pol
        && !p.default_profile.is_empty()
    {
        return p.default_profile.clone();
    }
    "local".to_string()
}

fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}
