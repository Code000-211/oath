//! Strict local `cargo test --locked` adapter (M4 PR 7).
//!
//! Ensures broken Rust tests and compile errors fail with exact per-case observation
//! even when local classification is eligible.

use crate::adapter::is_case_platform_exempt;
use crate::env::{build_minimal_env, env_entries_to_pairs};
use oath_core::types::{
    CaseClaimLink, CaseOutcomeStatus, Counter, DomainVerdict, GateStatus, NullableError,
    OathError, ObservedCase, PlatformRule, RunResult, RunSpec, REASON_INCOMPLETE_EXECUTION,
    REASON_INFRA_FAULT, REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_MISSING,
    REASON_STREAM_TRUNCATED,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIAGNOSTIC_BYTES: usize = 512;
const PINNED_CARGO_FALLBACKS: &[&str] = &["/usr/local/bin/cargo", "/usr/bin/cargo", "/bin/cargo"];

/// Explicit scope configuration for `cargo test` execution (Companion §5 PR 7, Architecture §8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CargoTestScope {
    pub workspace: bool,
    pub packages: Vec<String>,
    pub features: Vec<String>,
    pub no_default_features: bool,
    pub all_features: bool,
    pub all_targets: bool,
    pub include_doctests: bool,
    pub profile: Option<String>,
    pub target: Option<String>,
    pub offline: bool,
}

/// Output captured from a dedicated `cargo test --doc` invocation.
#[derive(Debug, Clone, Default)]
pub struct DoctestRunOutput {
    pub observed_cases: Vec<ObservedCase>,
    pub build_failed_crates: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub timed_out: bool,
    pub stream_truncated: bool,
}

/// Options controlling `cargo test --locked` output parsing and reconciliation.
#[derive(Debug, Clone, Default)]
pub struct CargoTestParseOptions {
    pub platform: String,
    pub purpose: String,
    pub independent_observer: bool,
    pub expected_cases: Vec<String>,
    pub pre_declared_platforms: BTreeMap<String, PlatformRule>,
    pub claim_mappings: BTreeMap<String, Vec<String>>,
}

/// Normalized per-case outcomes from `cargo test --locked`.
#[derive(Debug, Clone, Default)]
pub struct CargoTestParseResult {
    pub observed_cases: Vec<ObservedCase>,
    pub case_claim_links: Vec<CaseClaimLink>,
    pub build_failed_crates: Vec<String>,
    pub missing_cases: Vec<String>,
    pub unmapped_claims: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub zero_case_suite: bool,
    pub stream_valid: bool,
    pub stream_error: String,
}

/// Adapter for running and strictly parsing `cargo test --locked` output.
#[derive(Debug, Default, Clone, Copy)]
pub struct Adapter;

impl Adapter {
    pub fn new() -> Self {
        Self
    }

    /// Parses combined stdout (and optional stderr for compile errors) from `cargo test --locked`.
    pub fn parse_output(
        &self,
        stdout: &[u8],
        stderr: &[u8],
        opts: &CargoTestParseOptions,
    ) -> Result<CargoTestParseResult, OathError> {
        parse_output_impl(stdout, stderr, opts)
    }

    /// Executes `cargo test --locked` in `spec.work_dir` using strict minimal environment,
    /// timeout, and bounded output capture, returning exact per-case observations.
    pub fn run_cargo_test(
        &self,
        spec: &RunSpec,
        extra_args: &[String],
    ) -> Result<RunResult, OathError> {
        run_cargo_test_impl(spec, extra_args)
    }

    /// Executes `cargo test` with an explicit validated `CargoTestScope`, optionally
    /// adding a dedicated `--doc` pass whose cases are merged under `doctest::` IDs.
    pub fn run_cargo_test_scoped(
        &self,
        spec: &RunSpec,
        scope: &CargoTestScope,
    ) -> Result<RunResult, OathError> {
        run_cargo_test_scoped_impl(spec, scope)
    }

    /// Runs `cargo test --doc` with the same validated scope as `run_cargo_test_scoped`
    /// and returns parsed `doctest::`-prefixed case observations.
    pub fn run_cargo_doctests(
        &self,
        spec: &RunSpec,
        scope: &CargoTestScope,
        cargo_bin_override: Option<&Path>,
    ) -> Result<DoctestRunOutput, OathError> {
        run_cargo_doctests_impl(spec, scope, cargo_bin_override)
    }
}

/// Validates `scope` and `extra_args` and builds a safe `cargo test` argument vector.
///
/// Rejects flag injection and filtering/assurance-downgrading flags (such as `--skip`,
/// `--ignored`, `--include-ignored`, `--exact`, `--list`, `--no-run`, `--`, `-Z`,
/// `--manifest-path`, `--config`, or package/target overrides in `extra_args`).
pub fn build_cargo_test_args(
    scope: &CargoTestScope,
    locked: bool,
    extra_args: &[String],
) -> Result<Vec<String>, OathError> {
    validate_scope(scope)?;
    let mut args = vec!["test".to_string()];
    push_common_scope_args(&mut args, scope, locked);
    if scope.all_targets {
        args.push("--all-targets".to_string());
    }
    for raw in extra_args {
        let arg = raw.as_str();
        if arg.is_empty() || arg.contains('\0') {
            return reject_cargo_arg(arg, "empty or contains NUL");
        }
        if arg == "--" {
            return reject_cargo_arg(arg, "end-of-flags separator forbidden");
        }
        if matches!(
            arg,
            "--no-fail-fast"
                | "--quiet"
                | "-q"
                | "--verbose"
                | "-v"
                | "--color=never"
                | "--color=auto"
                | "--color=always"
        ) {
            args.push(raw.clone());
        } else {
            return reject_cargo_arg(
                arg,
                "forbidden or unallowlisted cargo test flag (filtering flags like --skip/--ignored/--exact are disallowed)",
            );
        }
    }
    Ok(args)
}

/// Builds a safe `cargo test --doc` argument vector matching `scope`.
///
/// Intentionally omits `--all-targets` because Cargo rejects `--all-targets --doc`.
pub fn build_cargo_doctest_args(
    scope: &CargoTestScope,
    locked: bool,
) -> Result<Vec<String>, OathError> {
    validate_scope(scope)?;
    let mut args = vec!["test".to_string()];
    push_common_scope_args(&mut args, scope, locked);
    args.push("--doc".to_string());
    Ok(args)
}

fn validate_scope(scope: &CargoTestScope) -> Result<(), OathError> {
    if scope.workspace && !scope.packages.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "CargoTestScope cannot set both workspace=true and explicit packages",
            false,
        ));
    }
    if scope.all_features && scope.no_default_features {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "CargoTestScope cannot set both all_features=true and no_default_features=true",
            false,
        ));
    }
    for pkg in &scope.packages {
        validate_safe_package_name(pkg)?;
    }
    for feat in &scope.features {
        validate_safe_feature_name(feat)?;
    }
    if let Some(ref prof) = scope.profile {
        validate_safe_token(prof, "profile")?;
    }
    if let Some(ref tgt) = scope.target {
        validate_safe_target_triple(tgt)?;
    }
    Ok(())
}

fn push_common_scope_args(args: &mut Vec<String>, scope: &CargoTestScope, locked: bool) {
    if locked {
        args.push("--locked".to_string());
    }
    if scope.offline {
        args.push("--offline".to_string());
    }
    if scope.workspace {
        args.push("--workspace".to_string());
    }
    for pkg in &scope.packages {
        args.push("-p".to_string());
        args.push(pkg.clone());
    }
    if scope.no_default_features {
        args.push("--no-default-features".to_string());
    }
    if scope.all_features {
        args.push("--all-features".to_string());
    }
    if !scope.features.is_empty() {
        args.push("--features".to_string());
        args.push(scope.features.join(","));
    }
    if let Some(ref prof) = scope.profile {
        args.push("--profile".to_string());
        args.push(prof.clone());
    }
    if let Some(ref tgt) = scope.target {
        args.push("--target".to_string());
        args.push(tgt.clone());
    }
}

fn reject_cargo_arg(arg: &str, detail: &str) -> Result<Vec<String>, OathError> {
    Err(OathError::gate(
        GateStatus::PolicyViolation,
        REASON_POLICY_VIOLATION,
        format!("disallowed cargo test argument {arg:?}: {detail}"),
        false,
    ))
}

fn validate_safe_package_name(pkg: &str) -> Result<(), OathError> {
    if pkg.is_empty() || pkg.starts_with('-') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid package name {pkg:?}: must be non-empty and not start with '-'"),
            false,
        ));
    }
    if !pkg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@' | b':'))
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid package name {pkg:?}: contains disallowed characters"),
            false,
        ));
    }
    Ok(())
}

fn validate_safe_feature_name(feat: &str) -> Result<(), OathError> {
    if feat.is_empty() || feat.starts_with('-') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid feature name {feat:?}: must be non-empty and not start with '-'"),
            false,
        ));
    }
    if !feat.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b':' | b'?' | b'+' | b'.')
    }) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid feature name {feat:?}: contains disallowed characters"),
            false,
        ));
    }
    Ok(())
}

fn validate_safe_token(val: &str, field: &str) -> Result<(), OathError> {
    if val.is_empty() || val.starts_with('-') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid {field} {val:?}: must be non-empty and not start with '-'"),
            false,
        ));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid {field} {val:?}: contains disallowed characters"),
            false,
        ));
    }
    Ok(())
}

fn validate_safe_target_triple(tgt: &str) -> Result<(), OathError> {
    if tgt.is_empty() || tgt.starts_with('-') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid target {tgt:?}: must be non-empty and not start with '-'"),
            false,
        ));
    }
    if !tgt
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid target {tgt:?}: contains disallowed characters"),
            false,
        ));
    }
    Ok(())
}

/// Checks whether a `Cargo.lock` file exists in `work_dir` (or cwd if empty).
pub(crate) fn cargo_lock_exists(work_dir: &str) -> bool {
    if work_dir.is_empty() {
        Path::new("Cargo.lock").is_file()
    } else {
        Path::new(work_dir).join("Cargo.lock").is_file()
    }
}

/// Resolves the `cargo` executable using `spec.command`, minimal `PATH`, or pinned system paths.
///
/// Preserves the caller-visible symlink path (e.g. `/usr/local/bin/cargo`) instead of
/// canonicalizing to `rustup`, because `rustup` is a multicall binary that dispatches on `argv[0]`.
pub(crate) fn resolve_cargo_executable(
    cmd_name: &str,
    env_entries: &[String],
) -> Result<String, String> {
    if cmd_name.contains(std::path::MAIN_SEPARATOR) {
        let p = Path::new(cmd_name);
        let meta = std::fs::metadata(p).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            return Err(format!("{cmd_name:?} is a directory"));
        }
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!("{cmd_name:?} is not executable"));
        }
        return Ok(cmd_name.to_string());
    }
    if let Ok(resolved) = resolve_executable(cmd_name, env_entries) {
        return Ok(resolved);
    }
    if cmd_name == "cargo" {
        for cand in PINNED_CARGO_FALLBACKS {
            let p = Path::new(cand);
            if let Ok(meta) = std::fs::metadata(p)
                && !meta.is_dir()
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 != 0 {
                    return Ok((*cand).to_string());
                }
            }
        }
    }
    Err(format!("executable {cmd_name:?} not found"))
}

/// Reconciles `expected_cases`, `pre_declared_platforms`, and `claim_mappings` against
/// a pre-built map of observed cases (used when merging unit/nextest + doctest runs).
pub fn reconcile_cases(
    observed: &[ObservedCase],
    opts: &CargoTestParseOptions,
) -> (Vec<String>, Vec<CaseClaimLink>, Vec<String>) {
    let observed_by_id: HashMap<&str, &ObservedCase> =
        observed.iter().map(|o| (o.id.as_str(), o)).collect();

    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    for exp in &opts.expected_cases {
        if observed_by_id.contains_key(exp.as_str()) {
            continue;
        }
        if is_case_platform_exempt(exp, &opts.platform, &opts.pre_declared_platforms) {
            continue;
        }
        missing_set.insert(exp.clone());
    }
    let missing_cases: Vec<String> = missing_set.into_iter().collect();

    let mut case_claim_links = Vec::new();
    let mut unmapped_claims = Vec::new();
    if !opts.claim_mappings.is_empty() {
        let mut claim_cases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (cid, claims) in &opts.claim_mappings {
            for claim_id in claims {
                if !claim_id.is_empty() {
                    claim_cases
                        .entry(claim_id.clone())
                        .or_default()
                        .push(cid.clone());
                }
            }
        }
        let mut claim_satisfied: HashMap<String, bool> = HashMap::new();
        let mut unmapped_set: BTreeSet<String> = BTreeSet::new();
        for (claim_id, cids) in &mut claim_cases {
            cids.sort();
            let mut all_pass = true;
            let mut has_missing = false;
            for cid in cids.iter() {
                match observed_by_id.get(cid.as_str()) {
                    None => {
                        all_pass = false;
                        has_missing = true;
                    }
                    Some(obs)
                        if obs.event_id.is_empty()
                            || obs.status == CaseOutcomeStatus::Incomplete
                            || obs.status == CaseOutcomeStatus::Duplicate =>
                    {
                        all_pass = false;
                        has_missing = true;
                    }
                    Some(obs) => {
                        if obs.status != CaseOutcomeStatus::Pass
                            || obs.terminal_count != Counter(1)
                            || !opts.independent_observer
                        {
                            all_pass = false;
                        }
                    }
                }
            }
            claim_satisfied.insert(claim_id.clone(), all_pass && !has_missing);
            if has_missing {
                unmapped_set.insert(claim_id.clone());
            }
        }
        for (cid, claims) in &opts.claim_mappings {
            let Some(obs) = observed_by_id.get(cid.as_str()) else {
                continue;
            };
            if obs.event_id.is_empty()
                || obs.status == CaseOutcomeStatus::Incomplete
                || obs.status == CaseOutcomeStatus::Duplicate
            {
                continue;
            }
            let mut sorted = claims.clone();
            sorted.sort();
            for claim_id in sorted {
                if !claim_id.is_empty() {
                    case_claim_links.push(CaseClaimLink {
                        case_id: cid.clone(),
                        claim_id: claim_id.clone(),
                        event_id: obs.event_id.clone(),
                        satisfied: claim_satisfied.get(&claim_id).copied().unwrap_or(false),
                    });
                }
            }
        }
        unmapped_claims = unmapped_set.into_iter().collect();
    }

    (missing_cases, case_claim_links, unmapped_claims)
}

#[derive(Debug, Default)]
struct CaseRecord {
    suite: String,
    test: String,
    terminal_count: u64,
    status: Option<CaseOutcomeStatus>,
    event_id: String,
    diagnostic: String,
}

fn parse_output_impl(
    stdout: &[u8],
    stderr: &[u8],
    opts: &CargoTestParseOptions,
) -> Result<CargoTestParseResult, OathError> {
    let stdout_str = std::str::from_utf8(stdout).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            format!("invalid UTF-8 in cargo test stdout: {e}"),
            false,
        )
    })?;
    let stderr_str = std::str::from_utf8(stderr).unwrap_or("");

    let mut res = CargoTestParseResult {
        stream_valid: true,
        ..Default::default()
    };

    let mut cases: BTreeMap<String, CaseRecord> = BTreeMap::new();
    let mut dup_set: BTreeSet<String> = BTreeSet::new();
    let mut build_failed_set: BTreeSet<String> = BTreeSet::new();

    // Detect compile/build failures from stderr and stdout.
    for line in stderr_str.lines().chain(stdout_str.lines()) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("error: could not compile `")
            && let Some(end) = rest.find('`')
        {
            build_failed_set.insert(rest[..end].to_string());
        } else if trimmed.starts_with("error: failed to parse manifest")
            || trimmed.starts_with("error: the lock file")
            || trimmed.contains("cannot update the lock file")
        {
            build_failed_set.insert("<manifest>".to_string());
        }
    }

    let mut current_suite = String::new();
    let mut stderr_suites: Vec<String> = Vec::new();
    if !stdout_str
        .lines()
        .any(|l| parse_running_header(l.trim()).is_some())
    {
        for line in stderr_str.lines() {
            if let Some(suite) = parse_running_header(line.trim()) {
                stderr_suites.push(suite);
            }
        }
    }
    let mut stderr_suite_idx = 0usize;
    let mut in_failures_block = false;
    let mut active_diag_case: Option<String> = None;
    let mut total_terminal_tests: usize = 0;

    for (line_idx, raw_line) in stdout_str.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();

        if let Some(suite) = parse_running_header(trimmed) {
            current_suite = suite;
            in_failures_block = false;
            active_diag_case = None;
            continue;
        }

        if is_libtest_running_count_line(trimmed) {
            if stderr_suite_idx < stderr_suites.len() {
                current_suite = stderr_suites[stderr_suite_idx].clone();
                stderr_suite_idx += 1;
            }
            in_failures_block = false;
            active_diag_case = None;
            continue;
        }

        if trimmed == "failures:" {
            in_failures_block = true;
            active_diag_case = None;
            continue;
        }

        if in_failures_block {
            if trimmed.starts_with("test result:") {
                in_failures_block = false;
                active_diag_case = None;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("---- ")
                && let Some(name) = rest.strip_suffix(" stdout ----")
            {
                let cid = format_case_id(&current_suite, name.trim());
                active_diag_case = Some(cid);
                continue;
            }
            if let Some(ref cid) = active_diag_case
                && let Some(rec) = cases.get_mut(cid)
            {
                append_diag_line(&mut rec.diagnostic, trimmed);
            }
            continue;
        }

        if let Some((name, status_tok)) = parse_test_result_line(line) {
            let status = match status_tok {
                "ok" => CaseOutcomeStatus::Pass,
                "FAILED" => CaseOutcomeStatus::Fail,
                "ignored" => CaseOutcomeStatus::Skip,
                _ => continue,
            };
            let cid = format_case_id(&current_suite, name);
            let event_id = compute_event_id(&current_suite, name, status_tok, line_idx, line);
            total_terminal_tests += 1;

            let rec = cases.entry(cid.clone()).or_insert_with(|| CaseRecord {
                suite: current_suite.clone(),
                test: name.to_string(),
                ..Default::default()
            });
            rec.terminal_count += 1;
            if rec.terminal_count == 1 {
                rec.status = Some(status);
                rec.event_id = event_id;
            } else {
                rec.status = Some(CaseOutcomeStatus::Duplicate);
                dup_set.insert(cid);
            }
        }
    }

    res.build_failed_crates = build_failed_set.iter().cloned().collect();
    res.duplicate_cases = dup_set.into_iter().collect();
    res.zero_case_suite = total_terminal_tests == 0;

    let mut observed_by_id: HashMap<String, ObservedCase> = HashMap::new();
    for (cid, rec) in &cases {
        let status = rec.status.unwrap_or(CaseOutcomeStatus::Incomplete);
        let obs = ObservedCase {
            id: cid.clone(),
            package: rec.suite.clone(),
            test: rec.test.clone(),
            leaf: rec.test.clone(),
            purpose: opts.purpose.clone(),
            status,
            duration_ms: Counter(0),
            terminal_count: Counter(rec.terminal_count),
            platform: opts.platform.clone(),
            independent: opts.independent_observer,
            event_id: rec.event_id.clone(),
            diagnostic: sanitize_diagnostic(&rec.diagnostic),
        };
        observed_by_id.insert(cid.clone(), obs.clone());
        res.observed_cases.push(obs);
    }

    for krate in &res.build_failed_crates {
        res.observed_cases.push(ObservedCase {
            id: krate.clone(),
            package: krate.clone(),
            test: String::new(),
            leaf: String::new(),
            purpose: opts.purpose.clone(),
            status: CaseOutcomeStatus::BuildFail,
            duration_ms: Counter(0),
            terminal_count: Counter(0),
            platform: opts.platform.clone(),
            independent: opts.independent_observer,
            event_id: String::new(),
            diagnostic: "build failed".to_string(),
        });
    }

    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    for exp in &opts.expected_cases {
        if observed_by_id.contains_key(exp) {
            continue;
        }
        if is_case_platform_exempt(exp, &opts.platform, &opts.pre_declared_platforms) {
            continue;
        }
        missing_set.insert(exp.clone());
    }
    res.missing_cases = missing_set.into_iter().collect();

    if !opts.claim_mappings.is_empty() {
        let mut claim_cases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (cid, claims) in &opts.claim_mappings {
            for claim_id in claims {
                if !claim_id.is_empty() {
                    claim_cases
                        .entry(claim_id.clone())
                        .or_default()
                        .push(cid.clone());
                }
            }
        }
        let mut claim_satisfied: HashMap<String, bool> = HashMap::new();
        let mut unmapped_set: BTreeSet<String> = BTreeSet::new();
        for (claim_id, cids) in &mut claim_cases {
            cids.sort();
            let mut all_pass = true;
            let mut has_missing = false;
            for cid in cids.iter() {
                match observed_by_id.get(cid) {
                    None => {
                        all_pass = false;
                        has_missing = true;
                    }
                    Some(obs)
                        if obs.event_id.is_empty()
                            || obs.status == CaseOutcomeStatus::Incomplete
                            || obs.status == CaseOutcomeStatus::Duplicate =>
                    {
                        all_pass = false;
                        has_missing = true;
                    }
                    Some(obs) => {
                        if obs.status != CaseOutcomeStatus::Pass
                            || obs.terminal_count != Counter(1)
                            || !opts.independent_observer
                        {
                            all_pass = false;
                        }
                    }
                }
            }
            claim_satisfied.insert(claim_id.clone(), all_pass && !has_missing);
            if has_missing {
                unmapped_set.insert(claim_id.clone());
            }
        }

        for (cid, claims) in &opts.claim_mappings {
            let Some(obs) = observed_by_id.get(cid) else {
                continue;
            };
            if obs.event_id.is_empty()
                || obs.status == CaseOutcomeStatus::Incomplete
                || obs.status == CaseOutcomeStatus::Duplicate
            {
                continue;
            }
            let mut sorted = claims.clone();
            sorted.sort();
            for claim_id in sorted {
                if !claim_id.is_empty() {
                    res.case_claim_links.push(CaseClaimLink {
                        case_id: cid.clone(),
                        claim_id: claim_id.clone(),
                        event_id: obs.event_id.clone(),
                        satisfied: claim_satisfied.get(&claim_id).copied().unwrap_or(false),
                    });
                }
            }
        }
        res.unmapped_claims = unmapped_set.into_iter().collect();
    }

    res.observed_cases.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(res)
}

fn run_cargo_test_impl(spec: &RunSpec, extra_args: &[String]) -> Result<RunResult, OathError> {
    let (env_entries, env_digest) = build_minimal_env(&spec.allowed_env, &BTreeMap::new())?;
    let cmd_name = if spec.command.is_empty() {
        "cargo"
    } else {
        spec.command.as_str()
    };

    let mut args = vec!["test".to_string(), "--locked".to_string()];
    for a in &spec.args {
        if a != "test" && a != "--locked" {
            args.push(a.clone());
        }
    }
    args.extend(extra_args.iter().cloned());

    let mut res = RunResult {
        run_id: spec.run_id.clone(),
        exit_code: -1,
        timed_out: false,
        stream_truncated: false,
        stream_closed_cleanly: false,
        infra_fault: false,
        infra_fault_reason: String::new(),
        environment_digest: env_digest,
        invocation_digest: compute_invocation_digest(cmd_name, &args, spec),
        command_digest: String::new(),
        raw_stdout: Vec::new(),
        raw_stderr: Vec::new(),
        observed_cases: Vec::new(),
        case_claim_links: Vec::new(),
        unmapped_claims: Vec::new(),
        execution_error: NullableError::some(REASON_INCOMPLETE_EXECUTION),
        domain_verdict: DomainVerdict::Unknown,
    };

    let resolved = resolve_executable(cmd_name, &env_entries).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("resolve command {cmd_name:?}: {e}"),
            true,
        )
    })?;
    if let Ok(bytes) = std::fs::read(&resolved) {
        res.command_digest = hex::encode(Sha256::digest(&bytes));
    }

    let max_out = if spec.max_output_bytes > 0 {
        spec.max_output_bytes
    } else {
        DEFAULT_MAX_OUTPUT_BYTES
    };
    let max_err = if spec.max_output_bytes > 0 {
        spec.max_output_bytes.min(DEFAULT_MAX_STDERR_BYTES)
    } else {
        DEFAULT_MAX_STDERR_BYTES
    };

    let mut cmd = Command::new(&resolved);
    cmd.args(&args)
        .env_clear()
        .envs(env_entries_to_pairs(&env_entries))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !spec.work_dir.is_empty() {
        cmd.current_dir(&spec.work_dir);
    }

    let mut child = cmd.spawn().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("spawn cargo test: {e}"),
            true,
        )
    })?;

    let stdout_pipe = child.stdout.take().ok_or_else(|| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            "missing stdout pipe",
            true,
        )
    })?;
    let stderr_pipe = child.stderr.take().ok_or_else(|| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            "missing stderr pipe",
            true,
        )
    })?;

    let out_handle = thread::spawn(move || read_bounded(stdout_pipe, max_out));
    let err_handle = thread::spawn(move || read_bounded(stderr_pipe, max_err));

    let exit_status = if spec.timeout_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms);
        let (tx, rx) = mpsc::channel();
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    let _ = tx.send(st);
                    break;
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        res.timed_out = true;
                        res.execution_error = NullableError::some("timeout");
                        res.domain_verdict = DomainVerdict::Timeout;
                        if let Ok((b, t)) = out_handle.join() {
                            res.raw_stdout = b;
                            res.stream_truncated = t;
                        }
                        if let Ok((b, _)) = err_handle.join() {
                            res.raw_stderr = b;
                        }
                        return Ok(res);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    res.infra_fault = true;
                    res.infra_fault_reason = e.to_string();
                    res.execution_error = NullableError::some(REASON_INFRA_FAULT);
                    return Ok(res);
                }
            }
        }
        rx.recv().map_err(|_| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "lost child exit status",
                true,
            )
        })?
    } else {
        child.wait().map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("wait cargo test: {e}"),
                true,
            )
        })?
    };

    let (stdout_bytes, stdout_trunc) = out_handle.join().unwrap_or_default();
    let (stderr_bytes, _stderr_trunc) = err_handle.join().unwrap_or_default();
    res.raw_stdout = stdout_bytes;
    res.raw_stderr = stderr_bytes;
    res.stream_truncated = stdout_trunc;
    res.exit_code = exit_status.code().unwrap_or(-1);

    if res.stream_truncated {
        res.stream_closed_cleanly = false;
        res.execution_error = NullableError::some(REASON_STREAM_TRUNCATED);
        res.domain_verdict = DomainVerdict::Unknown;
        return Ok(res);
    }

    let parse_opts = CargoTestParseOptions {
        platform: spec.platform.clone(),
        purpose: spec.purpose.clone(),
        independent_observer: spec.isolation_props.external_supervisor,
        expected_cases: spec.expected_scope.clone(),
        pre_declared_platforms: spec.pre_declared_platforms.clone(),
        claim_mappings: spec.claim_mappings.clone(),
    };
    let parsed = match parse_output_impl(&res.raw_stdout, &res.raw_stderr, &parse_opts) {
        Ok(p) => p,
        Err(_) => {
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_INCOMPLETE_EXECUTION);
            res.domain_verdict = DomainVerdict::Unknown;
            return Ok(res);
        }
    };

    res.stream_closed_cleanly = true;
    res.observed_cases = parsed.observed_cases;
    res.case_claim_links = parsed.case_claim_links;
    res.unmapped_claims = parsed.unmapped_claims;
    res.execution_error = NullableError::null();

    if !parsed.build_failed_crates.is_empty()
        || parsed.zero_case_suite
        || !parsed.duplicate_cases.is_empty()
        || !parsed.missing_cases.is_empty()
        || !res.unmapped_claims.is_empty()
        || res.case_claim_links.iter().any(|l| !l.satisfied)
        || res.observed_cases.iter().any(|obs| match obs.status {
            CaseOutcomeStatus::Pass => false,
            CaseOutcomeStatus::Skip => {
                !is_case_platform_exempt(&obs.id, &spec.platform, &spec.pre_declared_platforms)
            }
            _ => true,
        })
        || res.exit_code != 0
    {
        res.domain_verdict = DomainVerdict::Fail;
    } else {
        res.domain_verdict = DomainVerdict::Pass;
    }

    if args.iter().any(|a| a.starts_with("--manifest-path=-")) {
        res.execution_error = NullableError::some(REASON_POLICY_VIOLATION);
        res.domain_verdict = DomainVerdict::Unknown;
    }

    Ok(res)
}

fn run_cargo_test_scoped_impl(
    spec: &RunSpec,
    scope: &CargoTestScope,
) -> Result<RunResult, OathError> {
    let locked = cargo_lock_exists(&spec.work_dir);
    let extra_args: Vec<String> = spec
        .args
        .iter()
        .filter(|a| a.as_str() != "test" && a.as_str() != "--locked")
        .cloned()
        .collect();
    let args = build_cargo_test_args(scope, locked, &extra_args)?;
    let (env_entries, env_digest) = build_minimal_env(&spec.allowed_env, &BTreeMap::new())?;
    let cmd_name = if spec.command.is_empty() {
        "cargo"
    } else {
        spec.command.as_str()
    };

    let mut res = RunResult {
        run_id: spec.run_id.clone(),
        exit_code: -1,
        timed_out: false,
        stream_truncated: false,
        stream_closed_cleanly: false,
        infra_fault: false,
        infra_fault_reason: String::new(),
        environment_digest: env_digest,
        invocation_digest: compute_invocation_digest(cmd_name, &args, spec),
        command_digest: String::new(),
        raw_stdout: Vec::new(),
        raw_stderr: Vec::new(),
        observed_cases: Vec::new(),
        case_claim_links: Vec::new(),
        unmapped_claims: Vec::new(),
        execution_error: NullableError::some(REASON_INCOMPLETE_EXECUTION),
        domain_verdict: DomainVerdict::Unknown,
    };

    let resolved = resolve_cargo_executable(cmd_name, &env_entries).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("resolve command {cmd_name:?}: {e}"),
            true,
        )
    })?;
    if let Ok(bytes) = std::fs::read(&resolved) {
        res.command_digest = hex::encode(Sha256::digest(&bytes));
    }

    let exec = exec_cargo_bounded(&resolved, &args, spec, &env_entries)?;
    res.raw_stdout = exec.stdout;
    res.raw_stderr = exec.stderr;
    res.stream_truncated = exec.truncated;
    if exec.timed_out {
        res.timed_out = true;
        res.execution_error = NullableError::some("timeout");
        res.domain_verdict = DomainVerdict::Timeout;
        return Ok(res);
    }
    if let Some(reason) = exec.infra_error {
        res.infra_fault = true;
        res.infra_fault_reason = reason;
        res.execution_error = NullableError::some(REASON_INFRA_FAULT);
        return Ok(res);
    }
    res.exit_code = exec.exit_code;

    if res.stream_truncated {
        res.stream_closed_cleanly = false;
        res.execution_error = NullableError::some(REASON_STREAM_TRUNCATED);
        res.domain_verdict = DomainVerdict::Unknown;
        return Ok(res);
    }

    // Parse primary stdout+stderr; when include_doctests is true, filter out any
    // doctest:: cases from the primary run so the dedicated `--doc` pass provides
    // the single authoritative `doctest::` observation without double-counting.
    let empty_opts = CargoTestParseOptions {
        platform: spec.platform.clone(),
        purpose: spec.purpose.clone(),
        independent_observer: spec.isolation_props.external_supervisor,
        ..Default::default()
    };
    let parsed_primary = match parse_output_impl(&res.raw_stdout, &res.raw_stderr, &empty_opts) {
        Ok(p) => p,
        Err(_) => {
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_INCOMPLETE_EXECUTION);
            res.domain_verdict = DomainVerdict::Unknown;
            return Ok(res);
        }
    };

    let mut observed_cases: Vec<ObservedCase> = if scope.include_doctests {
        parsed_primary
            .observed_cases
            .into_iter()
            .filter(|c| c.status == CaseOutcomeStatus::BuildFail || !c.id.starts_with("doctest::"))
            .collect()
    } else {
        parsed_primary.observed_cases
    };
    let mut build_failed_crates: BTreeSet<String> =
        parsed_primary.build_failed_crates.into_iter().collect();
    let mut duplicate_cases: BTreeSet<String> = if scope.include_doctests {
        parsed_primary
            .duplicate_cases
            .into_iter()
            .filter(|d| !d.starts_with("doctest::"))
            .collect()
    } else {
        parsed_primary.duplicate_cases.into_iter().collect()
    };
    let mut combined_exit = res.exit_code;

    if scope.include_doctests {
        let doc_out = run_cargo_doctests_impl(spec, scope, Some(Path::new(&resolved)))?;
        if !doc_out.stdout.is_empty() {
            res.raw_stdout.extend_from_slice(&doc_out.stdout);
        }
        if !doc_out.stderr.is_empty() {
            res.raw_stderr.extend_from_slice(&doc_out.stderr);
        }
        if doc_out.timed_out {
            res.timed_out = true;
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some("timeout");
            res.domain_verdict = DomainVerdict::Timeout;
            return Ok(res);
        }
        if doc_out.stream_truncated {
            res.stream_truncated = true;
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_STREAM_TRUNCATED);
            res.domain_verdict = DomainVerdict::Unknown;
            return Ok(res);
        }
        if doc_out.exit_code != 0 && combined_exit == 0 {
            combined_exit = doc_out.exit_code;
        }
        for krate in doc_out.build_failed_crates {
            build_failed_crates.insert(krate);
        }
        for dup in doc_out.duplicate_cases {
            duplicate_cases.insert(dup);
        }
        let mut seen_ids: BTreeSet<String> = observed_cases.iter().map(|c| c.id.clone()).collect();
        for mut doc_case in doc_out.observed_cases {
            if !doc_case.id.starts_with("doctest::") {
                doc_case.id = format!("doctest::{}", doc_case.id);
            }
            if !seen_ids.insert(doc_case.id.clone()) {
                duplicate_cases.insert(doc_case.id.clone());
                doc_case.status = CaseOutcomeStatus::Duplicate;
            }
            observed_cases.push(doc_case);
        }
    }

    res.exit_code = combined_exit;
    observed_cases.sort_by(|a, b| a.id.cmp(&b.id));
    let zero_case_suite = !observed_cases
        .iter()
        .any(|o| o.status != CaseOutcomeStatus::BuildFail);

    let full_opts = CargoTestParseOptions {
        platform: spec.platform.clone(),
        purpose: spec.purpose.clone(),
        independent_observer: spec.isolation_props.external_supervisor,
        expected_cases: spec.expected_scope.clone(),
        pre_declared_platforms: spec.pre_declared_platforms.clone(),
        claim_mappings: spec.claim_mappings.clone(),
    };
    let (missing_cases, case_claim_links, unmapped_claims) =
        reconcile_cases(&observed_cases, &full_opts);

    res.stream_closed_cleanly = true;
    res.observed_cases = observed_cases;
    res.case_claim_links = case_claim_links;
    res.unmapped_claims = unmapped_claims;

    let any_case_fail = res.observed_cases.iter().any(|obs| match obs.status {
        CaseOutcomeStatus::Pass => false,
        CaseOutcomeStatus::Skip => {
            !is_case_platform_exempt(&obs.id, &spec.platform, &spec.pre_declared_platforms)
        }
        _ => true,
    });

    if !build_failed_crates.is_empty()
        || zero_case_suite
        || !duplicate_cases.is_empty()
        || !missing_cases.is_empty()
        || !res.unmapped_claims.is_empty()
        || res.case_claim_links.iter().any(|l| !l.satisfied)
        || any_case_fail
        || res.exit_code != 0
    {
        res.domain_verdict = DomainVerdict::Fail;
        res.execution_error = if !missing_cases.is_empty() {
            NullableError::some(REASON_REQUIRED_CASE_MISSING)
        } else {
            NullableError::null()
        };
    } else {
        res.domain_verdict = DomainVerdict::Pass;
        res.execution_error = NullableError::null();
    }

    Ok(res)
}

fn run_cargo_doctests_impl(
    spec: &RunSpec,
    scope: &CargoTestScope,
    cargo_bin_override: Option<&Path>,
) -> Result<DoctestRunOutput, OathError> {
    let locked = cargo_lock_exists(&spec.work_dir);
    let doc_args = build_cargo_doctest_args(scope, locked)?;
    let (env_entries, _) = build_minimal_env(&spec.allowed_env, &BTreeMap::new())?;
    let resolved = if let Some(p) = cargo_bin_override {
        p.to_string_lossy().into_owned()
    } else {
        let cmd_name = if spec.command.is_empty() {
            "cargo"
        } else {
            spec.command.as_str()
        };
        resolve_cargo_executable(cmd_name, &env_entries).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("resolve cargo for doctests {cmd_name:?}: {e}"),
                true,
            )
        })?
    };

    let exec = exec_cargo_bounded(&resolved, &doc_args, spec, &env_entries)?;
    if exec.timed_out {
        return Ok(DoctestRunOutput {
            stdout: exec.stdout,
            stderr: exec.stderr,
            exit_code: -1,
            timed_out: true,
            ..Default::default()
        });
    }
    if let Some(reason) = exec.infra_error {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("cargo test --doc infra error: {reason}"),
            true,
        ));
    }
    if exec.truncated {
        return Ok(DoctestRunOutput {
            stdout: exec.stdout,
            stderr: exec.stderr,
            exit_code: exec.exit_code,
            stream_truncated: true,
            ..Default::default()
        });
    }

    let parse_opts = CargoTestParseOptions {
        platform: spec.platform.clone(),
        purpose: spec.purpose.clone(),
        independent_observer: spec.isolation_props.external_supervisor,
        ..Default::default()
    };
    let parsed = parse_output_impl(&exec.stdout, &exec.stderr, &parse_opts)?;
    let observed_cases = parsed
        .observed_cases
        .into_iter()
        .map(|mut c| {
            if c.status != CaseOutcomeStatus::BuildFail && !c.id.starts_with("doctest::") {
                c.id = format!("doctest::{}", c.id);
                if !c.package.starts_with("doctest::") {
                    c.package = if c.package.is_empty() {
                        "doctest".to_string()
                    } else {
                        format!("doctest::{}", c.package)
                    };
                }
            }
            c
        })
        .collect();
    let duplicate_cases = parsed
        .duplicate_cases
        .into_iter()
        .map(|d| {
            if d.starts_with("doctest::") {
                d
            } else {
                format!("doctest::{d}")
            }
        })
        .collect();

    Ok(DoctestRunOutput {
        observed_cases,
        build_failed_crates: parsed.build_failed_crates,
        duplicate_cases,
        stdout: exec.stdout,
        stderr: exec.stderr,
        exit_code: exec.exit_code,
        timed_out: false,
        stream_truncated: false,
    })
}

struct ExecOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
    timed_out: bool,
    exit_code: i32,
    infra_error: Option<String>,
}

fn exec_cargo_bounded(
    resolved: &str,
    args: &[String],
    spec: &RunSpec,
    env_entries: &[String],
) -> Result<ExecOutput, OathError> {
    let max_out = if spec.max_output_bytes > 0 {
        spec.max_output_bytes
    } else {
        DEFAULT_MAX_OUTPUT_BYTES
    };
    let max_err = if spec.max_output_bytes > 0 {
        spec.max_output_bytes.min(DEFAULT_MAX_STDERR_BYTES)
    } else {
        DEFAULT_MAX_STDERR_BYTES
    };

    let mut cmd = Command::new(resolved);
    cmd.args(args)
        .env_clear()
        .envs(env_entries_to_pairs(env_entries))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !spec.work_dir.is_empty() {
        cmd.current_dir(&spec.work_dir);
    }

    let mut child = cmd.spawn().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("spawn cargo test: {e}"),
            true,
        )
    })?;

    let stdout_pipe = child.stdout.take().ok_or_else(|| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            "missing stdout pipe",
            true,
        )
    })?;
    let stderr_pipe = child.stderr.take().ok_or_else(|| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            "missing stderr pipe",
            true,
        )
    })?;

    let out_handle = thread::spawn(move || read_bounded(stdout_pipe, max_out));
    let err_handle = thread::spawn(move || read_bounded(stderr_pipe, max_err));

    let exit_status = if spec.timeout_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let (stdout, truncated) = out_handle.join().unwrap_or_default();
                        let (stderr, _) = err_handle.join().unwrap_or_default();
                        return Ok(ExecOutput {
                            stdout,
                            stderr,
                            truncated,
                            timed_out: true,
                            exit_code: -1,
                            infra_error: None,
                        });
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Ok(ExecOutput {
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: false,
                        timed_out: false,
                        exit_code: -1,
                        infra_error: Some(e.to_string()),
                    });
                }
            }
        }
    } else {
        child.wait().map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("wait cargo test: {e}"),
                true,
            )
        })?
    };

    let (stdout, truncated) = out_handle.join().unwrap_or_default();
    let (stderr, _) = err_handle.join().unwrap_or_default();
    Ok(ExecOutput {
        stdout,
        stderr,
        truncated,
        timed_out: false,
        exit_code: exit_status.code().unwrap_or(-1),
        infra_error: None,
    })
}

fn is_libtest_running_count_line(trimmed: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix("running ") {
        let mut parts = rest.split_whitespace();
        if let (Some(num), Some(unit)) = (parts.next(), parts.next())
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
            && matches!(unit, "test" | "tests")
            && parts.next().is_none()
        {
            return true;
        }
    }
    false
}

fn parse_running_header(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("Doc-tests ") {
        let name = rest.trim();
        if !name.is_empty() {
            return Some(format!("doctest::{name}"));
        }
    }
    if trimmed.starts_with("Running ")
        && let Some(start) = trimmed.rfind('(')
        && let Some(end) = trimmed.rfind(')')
        && end > start + 1
    {
        let bin = &trimmed[start + 1..end];
        let base = Path::new(bin)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(bin);
        // Strip cargo's trailing -<16 hex hash> when present.
        if let Some((prefix, suffix)) = base.rsplit_once('-')
            && !prefix.is_empty()
            && suffix.len() >= 8
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(prefix.to_string());
        }
        return Some(base.to_string());
    }
    None
}

fn parse_test_result_line(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("test ")?;
    let (name, status_part) = rest.rsplit_once(" ... ")?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let status_tok = status_part.split_whitespace().next()?;
    if matches!(status_tok, "ok" | "FAILED" | "ignored") {
        Some((name, status_tok))
    } else {
        None
    }
}

fn format_case_id(suite: &str, test: &str) -> String {
    if suite.is_empty() {
        test.to_string()
    } else {
        format!("{suite}::{test}")
    }
}

fn compute_event_id(
    suite: &str,
    test: &str,
    status: &str,
    line_idx: usize,
    raw_line: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(suite.as_bytes());
    h.update([0u8]);
    h.update(test.as_bytes());
    h.update([0u8]);
    h.update(status.as_bytes());
    h.update([0u8]);
    h.update(line_idx.to_string().as_bytes());
    h.update([0u8]);
    h.update(raw_line.as_bytes());
    format!("evt-{}", &hex::encode(h.finalize())[..24])
}

fn compute_invocation_digest(cmd: &str, args: &[String], spec: &RunSpec) -> String {
    let mut h = Sha256::new();
    h.update(cmd.as_bytes());
    h.update([0u8]);
    for a in args {
        h.update(a.as_bytes());
        h.update([0u8]);
    }
    h.update(spec.work_dir.as_bytes());
    h.update([0u8]);
    h.update(spec.platform.as_bytes());
    h.update([0u8]);
    h.update(spec.profile.as_bytes());
    h.update([0u8]);
    h.update(spec.purpose.as_bytes());
    hex::encode(h.finalize())
}

fn append_diag_line(dst: &mut String, line: &str) {
    if dst.len() >= MAX_DIAGNOSTIC_BYTES {
        return;
    }
    if !dst.is_empty() {
        dst.push('\n');
    }
    let rem = MAX_DIAGNOSTIC_BYTES.saturating_sub(dst.len());
    if line.len() <= rem {
        dst.push_str(line);
    } else {
        let mut end = rem;
        while end > 0 && !line.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&line[..end]);
    }
}

fn sanitize_diagnostic(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(trimmed.len().min(MAX_DIAGNOSTIC_BYTES));
    for ch in trimmed.chars() {
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            if out.len() + ch.len_utf8() > MAX_DIAGNOSTIC_BYTES {
                break;
            }
            out.push(ch);
        }
    }
    out
}

fn resolve_executable(cmd_name: &str, env_entries: &[String]) -> Result<String, String> {
    let path = Path::new(cmd_name);
    if cmd_name.contains(std::path::MAIN_SEPARATOR) {
        let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            return Err(format!("{cmd_name:?} is a directory"));
        }
        return std::fs::canonicalize(path)
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| e.to_string());
    }
    let path_val = env_entries
        .iter()
        .find_map(|e| e.strip_prefix("PATH="))
        .unwrap_or("");
    for dir in path_val.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join(cmd_name);
        if let Ok(meta) = std::fs::metadata(&cand)
            && !meta.is_dir()
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 != 0 {
                return Ok(cand.to_string_lossy().into_owned());
            }
        }
    }
    Err(format!(
        "executable {cmd_name:?} not found in minimal PATH {path_val:?}"
    ))
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < limit {
                    let take = (limit - out.len()).min(n);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cargo_test_pass_fail_ignore_and_diagnostics() {
        let stdout = r#"
running 3 tests
test alpha::passes ... ok
test beta::breaks ... FAILED
test gamma::skipped ... ignored

failures:

---- beta::breaks stdout ----
thread 'beta::breaks' panicked at src/lib.rs:42:5:
assertion `left == right` failed
  left: 1
 right: 2

failures:
    beta::breaks

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s
"#;
        let header_stdout = format!(
            "     Running unittests src/lib.rs (target/debug/deps/my_crate-0123456789abcdef)\n{stdout}"
        );
        let res = Adapter::new()
            .parse_output(
                header_stdout.as_bytes(),
                b"",
                &CargoTestParseOptions {
                    platform: "linux/amd64".into(),
                    purpose: "unit".into(),
                    independent_observer: true,
                    expected_cases: vec![
                        "my_crate::alpha::passes".into(),
                        "my_crate::beta::breaks".into(),
                        "my_crate::gamma::skipped".into(),
                        "my_crate::delta::missing".into(),
                    ],
                    claim_mappings: BTreeMap::from([
                        ("my_crate::alpha::passes".into(), vec!["CLM-PASS".into()]),
                        ("my_crate::beta::breaks".into(), vec!["CLM-FAIL".into()]),
                    ]),
                    ..Default::default()
                },
            )
            .unwrap();

        assert!(!res.zero_case_suite);
        assert!(res.build_failed_crates.is_empty());
        assert_eq!(res.missing_cases, vec!["my_crate::delta::missing".to_string()]);

        let by_id: HashMap<_, _> = res.observed_cases.iter().map(|c| (c.id.as_str(), c)).collect();
        assert_eq!(by_id["my_crate::alpha::passes"].status, CaseOutcomeStatus::Pass);
        assert_eq!(by_id["my_crate::beta::breaks"].status, CaseOutcomeStatus::Fail);
        assert!(by_id["my_crate::beta::breaks"].diagnostic.contains("panicked"));
        assert_eq!(by_id["my_crate::gamma::skipped"].status, CaseOutcomeStatus::Skip);

        let pass_link = res
            .case_claim_links
            .iter()
            .find(|l| l.claim_id == "CLM-PASS")
            .unwrap();
        assert!(pass_link.satisfied);
        let fail_link = res
            .case_claim_links
            .iter()
            .find(|l| l.claim_id == "CLM-FAIL")
            .unwrap();
        assert!(!fail_link.satisfied);
    }

    #[test]
    fn test_parse_cargo_test_compile_error_and_zero_suite() {
        let stderr = b"error: could not compile `my_crate` (lib test) due to 1 previous error\n";
        let res = Adapter::new()
            .parse_output(b"", stderr, &CargoTestParseOptions::default())
            .unwrap();
        assert!(res.zero_case_suite);
        assert_eq!(res.build_failed_crates, vec!["my_crate".to_string()]);
        assert_eq!(res.observed_cases[0].status, CaseOutcomeStatus::BuildFail);
    }

    #[test]
    fn test_parse_cargo_test_duplicate_case_flagged() {
        let stdout = b"     Running unittests src/lib.rs (target/debug/deps/dup-abcdef01)\ntest t ... ok\ntest t ... FAILED\n";
        let res = Adapter::new()
            .parse_output(stdout, b"", &CargoTestParseOptions::default())
            .unwrap();
        assert_eq!(res.duplicate_cases, vec!["dup::t".to_string()]);
        assert_eq!(res.observed_cases[0].status, CaseOutcomeStatus::Duplicate);
        assert_eq!(res.observed_cases[0].terminal_count, Counter(2));
    }

    #[test]
    fn test_build_cargo_test_args_validation() {
        let ws = CargoTestScope {
            workspace: true,
            features: vec!["feat_a".into(), "feat-b".into()],
            all_targets: true,
            offline: true,
            ..Default::default()
        };
        let args = build_cargo_test_args(&ws, true, &["--no-fail-fast".into()]).unwrap();
        assert_eq!(
            args,
            vec![
                "test",
                "--locked",
                "--offline",
                "--workspace",
                "--features",
                "feat_a,feat-b",
                "--all-targets",
                "--no-fail-fast"
            ]
        );
        let doc_args = build_cargo_doctest_args(&ws, true).unwrap();
        assert_eq!(
            doc_args,
            vec![
                "test",
                "--locked",
                "--offline",
                "--workspace",
                "--features",
                "feat_a,feat-b",
                "--doc"
            ]
        );

        // Reject forbidden flags / injection.
        for bad in [
            "--skip",
            "--skip=important",
            "--ignored",
            "--include-ignored",
            "--exact",
            "--list",
            "--no-run",
            "--",
            "-Z",
            "--manifest-path=/tmp/evil",
            "--config=foo=bar",
            "-p",
            "--workspace",
        ] {
            assert!(
                build_cargo_test_args(&CargoTestScope::default(), true, &[bad.to_string()]).is_err(),
                "expected rejection of extra arg {bad:?}"
            );
        }

        // Reject conflicting workspace + packages.
        assert!(
            build_cargo_test_args(
                &CargoTestScope {
                    workspace: true,
                    packages: vec!["a".into()],
                    ..Default::default()
                },
                true,
                &[],
            )
            .is_err()
        );
        // Reject flag injection via package name.
        assert!(
            build_cargo_test_args(
                &CargoTestScope {
                    packages: vec!["--skip=foo".into()],
                    ..Default::default()
                },
                true,
                &[],
            )
            .is_err()
        );
        // Reject conflicting all_features + no_default_features.
        assert!(
            build_cargo_test_args(
                &CargoTestScope {
                    all_features: true,
                    no_default_features: true,
                    ..Default::default()
                },
                true,
                &[],
            )
            .is_err()
        );
    }

    fn create_two_member_workspace(member_b_passes: bool) -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let root = dir.path();
        std::fs::write(
            root.join("Cargo.toml"),
            r#"[workspace]
resolver = "2"
members = ["member_a", "member_b"]
default-members = ["member_a"]
"#,
        )
        .unwrap();
        // Pre-seed minimal Cargo.lock (version 3/4 generated cleanly by cargo metadata/test).
        std::fs::create_dir_all(root.join("member_a/src")).unwrap();
        std::fs::write(
            root.join("member_a/Cargo.toml"),
            "[package]\nname = \"member_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("member_a/src/lib.rs"),
            r#"/// Adds two numbers.
///
/// ```
/// assert_eq!(member_a::add(2, 3), 5);
/// ```
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    #[test]
    fn member_a_ok() {
        assert_eq!(super::add(1, 2), 3);
    }
}
"#,
        )
        .unwrap();

        std::fs::create_dir_all(root.join("member_b/src")).unwrap();
        std::fs::write(
            root.join("member_b/Cargo.toml"),
            "[package]\nname = \"member_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let assert_expr = if member_b_passes {
            "assert_eq!(super::mul(3, 4), 12);"
        } else {
            "assert_eq!(super::mul(3, 4), 999);"
        };
        std::fs::write(
            root.join("member_b/src/lib.rs"),
            format!(
                r#"/// Multiplies two numbers.
///
/// ```
/// assert_eq!(member_b::mul(2, 4), 8);
/// ```
pub fn mul(a: i32, b: i32) -> i32 {{
    a * b
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn member_b_case() {{
        {assert_expr}
    }}
}}
"#
            ),
        )
        .unwrap();

        // Generate real Cargo.lock offline via cargo generate-lockfile.
        let st = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .status()
            .expect("cargo generate-lockfile");
        assert!(st.success(), "cargo generate-lockfile failed");
        dir
    }

    fn base_rust_spec(work_dir: &Path, expected_scope: Vec<String>) -> RunSpec {
        RunSpec {
            project_id: "two-member".into(),
            run_id: "run-ws-1".into(),
            shard_id: "s0".into(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            command: "/usr/local/bin/cargo".into(),
            args: Vec::new(),
            allowed_env: BTreeMap::new(),
            platform: "linux/amd64".into(),
            profile: "rust".into(),
            purpose: "unit".into(),
            group: "default".into(),
            trust_domain: "local".into(),
            isolation_tier: oath_core::types::IsolationTier::Tier1,
            isolation_props: oath_core::types::IsolationProperties {
                external_supervisor: true,
                ..Default::default()
            },
            no_cache: true,
            build_cache_dir: String::new(),
            timeout_ms: 120_000,
            max_output_bytes: 0,
            expected_packages: Vec::new(),
            expected_scope,
            pre_declared_platforms: BTreeMap::new(),
            claim_mappings: BTreeMap::new(),
        }
    }

    #[test]
    fn test_two_member_workspace_default_misses_sibling_and_workspace_catches_and_passes() {
        // Reproduce Architecture §8: member_b fails, default-members = ["member_a"].
        let ws = create_two_member_workspace(false);
        let expected = vec![
            "member_a::tests::member_a_ok".to_string(),
            "member_b::tests::member_b_case".to_string(),
        ];

        // 1. Default-member scoped run passes member_a (exit 0), but MISSES member_b -> Fail with REASON_REQUIRED_CASE_MISSING!
        let default_spec = base_rust_spec(ws.path(), expected.clone());
        let default_res = Adapter::new()
            .run_cargo_test_scoped(
                &default_spec,
                &CargoTestScope {
                    workspace: false,
                    offline: true,
                    ..Default::default()
                },
            )
            .expect("default scoped run");
        assert_eq!(
            default_res.exit_code,
            0,
            "default-members cargo test exits 0\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&default_res.raw_stdout),
            String::from_utf8_lossy(&default_res.raw_stderr)
        );
        assert_eq!(default_res.domain_verdict, DomainVerdict::Fail);
        assert_eq!(
            default_res.execution_error.value.as_deref(),
            Some(REASON_REQUIRED_CASE_MISSING)
        );
        assert!(
            default_res
                .observed_cases
                .iter()
                .any(|c| c.id == "member_a::tests::member_a_ok" && c.status == CaseOutcomeStatus::Pass)
        );
        assert!(
            !default_res
                .observed_cases
                .iter()
                .any(|c| c.id == "member_b::tests::member_b_case")
        );

        // 2. Full workspace + doctests catches member_b failure directly.
        let ws_fail_spec = base_rust_spec(ws.path(), expected.clone());
        let ws_fail_res = Adapter::new()
            .run_cargo_test_scoped(
                &ws_fail_spec,
                &CargoTestScope {
                    workspace: true,
                    include_doctests: true,
                    all_targets: true,
                    offline: true,
                    ..Default::default()
                },
            )
            .expect("workspace failing run");
        assert_eq!(ws_fail_res.domain_verdict, DomainVerdict::Fail);
        assert!(
            ws_fail_res
                .observed_cases
                .iter()
                .any(|c| c.id == "member_b::tests::member_b_case" && c.status == CaseOutcomeStatus::Fail),
            "expected member_b failure in {:?}",
            ws_fail_res.observed_cases
        );
        assert!(
            ws_fail_res
                .observed_cases
                .iter()
                .any(|c| c.id.starts_with("doctest::") && c.id.contains("member_a") && c.status == CaseOutcomeStatus::Pass),
            "expected member_a doctest in {:?}",
            ws_fail_res.observed_cases
        );

        // 3. Fix member_b: workspace + doctests passes ALL cases including doctest:: entries!
        let ws_fixed = create_two_member_workspace(true);
        let ws_pass_spec = base_rust_spec(ws_fixed.path(), expected);
        let ws_pass_res = Adapter::new()
            .run_cargo_test_scoped(
                &ws_pass_spec,
                &CargoTestScope {
                    workspace: true,
                    include_doctests: true,
                    all_targets: true,
                    offline: true,
                    ..Default::default()
                },
            )
            .expect("workspace passing run");
        assert_eq!(ws_pass_res.exit_code, 0);
        assert_eq!(
            ws_pass_res.domain_verdict,
            DomainVerdict::Pass,
            "stdout:\n{}\nstderr:\n{}\ncases:{:?}",
            String::from_utf8_lossy(&ws_pass_res.raw_stdout),
            String::from_utf8_lossy(&ws_pass_res.raw_stderr),
            ws_pass_res.observed_cases
        );
        assert!(ws_pass_res.execution_error.is_explicit_null());
        let doc_cases: Vec<_> = ws_pass_res
            .observed_cases
            .iter()
            .filter(|c| c.id.starts_with("doctest::"))
            .collect();
        assert_eq!(
            doc_cases.len(),
            2,
            "expected 2 distinct doctest:: cases, got {doc_cases:?}"
        );
        assert!(doc_cases.iter().all(|c| c.status == CaseOutcomeStatus::Pass));

        // 4. Missing required doctest fails closed with REASON_REQUIRED_CASE_MISSING.
        let missing_doc_spec = base_rust_spec(
            ws_fixed.path(),
            vec!["doctest::member_a::nonexistent_doctest".to_string()],
        );
        let missing_doc_res = Adapter::new()
            .run_cargo_test_scoped(
                &missing_doc_spec,
                &CargoTestScope {
                    workspace: true,
                    include_doctests: true,
                    all_targets: true,
                    offline: true,
                    ..Default::default()
                },
            )
            .expect("missing doctest run");
        assert_eq!(missing_doc_res.domain_verdict, DomainVerdict::Fail);
        assert_eq!(
            missing_doc_res.execution_error.value.as_deref(),
            Some(REASON_REQUIRED_CASE_MISSING)
        );
    }
}
