//! Python `pytest` adapter (`docs/SPEC.md` §4, R23).
//!
//! Separates isolated project-fixture runs from protected independent acceptance runs.
//! For `independent_acceptance`, strictly enforces `--noconftest`, `-o addopts=""`, pinned
//! plugins, protected config/import paths, rejection of unauthorized autoload environment
//! variables (`PYTEST_ADDOPTS`, `PYTEST_PLUGINS`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONOPTIMIZE`,
//! `PYTHONUSERBASE`, `PYTHONHOME`, `VIRTUAL_ENV`), and rejection of candidate `conftest.py` /
//! `sitecustomize.py` / `usercustomize.py` / `*.pth` shims. Report parsing uses
//! `oath_core::jcs::validate_strict_json_no_case_collisions` plus `#[serde(deny_unknown_fields)]`.

use crate::adapter::is_case_platform_exempt;
use crate::env::is_blocked_env_var;
use oath_core::jcs::validate_strict_json_no_case_collisions;
use oath_core::types::{
    CaseClaimLink, CaseOutcomeStatus, Counter, GateStatus, OathError, ObservedCase, PlatformRule,
    REASON_CONTROL_CHANGE_UNAPPROVED, REASON_INCOMPLETE_EXECUTION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_POLICY_VIOLATION, REASON_PROHIBITED_CONTROL_MUTATION,
    REASON_STREAM_TRUNCATED, REASON_ZERO_TEST_SUITE,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// Bounds pytest JSON report reads when `ParseOptions::max_bytes == 0`.
pub const DEFAULT_MAX_BYTES: usize = 32 * 1024 * 1024;

const MAX_DIAGNOSTIC_BYTES: usize = 512;

const INDEPENDENT_BLOCKED_ENV_VARS: &[&str] = &[
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONOPTIMIZE",
    "PYTHONUSERBASE",
    "PYTHONHOME",
    "VIRTUAL_ENV",
];

const PROJECT_BLOCKED_ENV_VARS: &[&str] = &["PYTHONSTARTUP", "PYTHONOPTIMIZE"];

const PROHIBITED_CANDIDATE_SHIMS: &[&str] = &[
    "conftest.py",
    "sitecustomize.py",
    "usercustomize.py",
];

const AUTO_DISCOVERED_CONFIG_FILES: &[&str] = &[
    "pytest.ini",
    ".pytest.ini",
    "pyproject.toml",
    "setup.cfg",
    "tox.ini",
];

const ALLOWED_INDEPENDENT_SINGLE_FLAGS: &[&str] = &[
    "-v",
    "--verbose",
    "-q",
    "--quiet",
    "-s",
    "--no-header",
    "--no-summary",
    "--strict-markers",
    "--strict-config",
    "--json-report",
    "--capture=no",
    "--capture=sys",
    "--capture=fd",
    "--tb=short",
    "--tb=long",
    "--tb=line",
    "--tb=no",
    "--tb=native",
    "--tb=auto",
];

/// Configures invocation validation for project-fixture vs independent acceptance runs.
#[derive(Debug, Clone, Default)]
pub struct PytestConfig {
    pub independent_acceptance: bool,
    pub allowed_plugins: Vec<String>,
    pub protected_config_path: String,
    pub require_protected_config: bool,
    pub protected_import_paths: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub candidate_files: Vec<String>,
}

/// Configures strict pytest JSON report parsing.
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    pub platform: String,
    pub purpose: String,
    pub independent_observer: bool,
    pub max_bytes: usize,
    pub expected_cases: Vec<String>,
    pub pre_declared_platforms: BTreeMap<String, PlatformRule>,
    pub claim_mappings: BTreeMap<String, Vec<String>>,
}

/// Exact per-nodeid outcomes from a pytest JSON report.
#[derive(Debug, Clone, Default)]
pub struct ParseResult {
    pub observed_cases: Vec<ObservedCase>,
    pub case_claim_links: Vec<CaseClaimLink>,
    pub missing_cases: Vec<String>,
    pub unmapped_claims: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub skipped_cases: Vec<String>,
    pub xfailed_cases: Vec<String>,
    pub xpassed_cases: Vec<String>,
    pub error_cases: Vec<String>,
    pub zero_case_suite: bool,
    pub stream_valid: bool,
    pub stream_error: String,
    pub truncated: bool,
}

/// Strict pytest invocation validator and JSON report parser.
#[derive(Debug, Default, Clone, Copy)]
pub struct Adapter;

impl Adapter {
    /// Returns a new pytest `Adapter`.
    pub fn new() -> Self {
        Self
    }

    /// Reads and strictly decodes a structured pytest JSON report.
    pub fn parse_report<R: Read>(
        &self,
        r: R,
        opts: &ParseOptions,
    ) -> (ParseResult, Result<(), OathError>) {
        self.parse_report_opt(Some(r), opts)
    }

    /// Reads and strictly decodes a structured pytest JSON report from an optional reader.
    pub fn parse_report_opt<R: Read>(
        &self,
        r: Option<R>,
        opts: &ParseOptions,
    ) -> (ParseResult, Result<(), OathError>) {
        let mut res = ParseResult {
            stream_valid: false,
            ..Default::default()
        };

        let Some(reader) = r else {
            res.stream_error = "nil pytest report reader".to_string();
            res.zero_case_suite = true;
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        };

        let max_bytes = if opts.max_bytes == 0 {
            DEFAULT_MAX_BYTES
        } else {
            opts.max_bytes
        };

        let mut raw = Vec::new();
        let limit = (max_bytes as u64).saturating_add(1);
        if let Err(e) = reader.take(limit).read_to_end(&mut raw) {
            res.stream_error = format!("read pytest report: {e}");
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }
        if raw.len() > max_bytes {
            res.truncated = true;
            res.stream_error = format!("pytest report exceeds max allowed size of {max_bytes} bytes");
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_STREAM_TRUNCATED,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }
        if raw.iter().all(|b| b.is_ascii_whitespace()) {
            res.stream_error = "empty pytest JSON report".to_string();
            res.zero_case_suite = true;
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_ZERO_TEST_SUITE,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }

        if let Err(err) = validate_strict_json_no_case_collisions(&raw) {
            res.stream_error = err.to_string();
            return (res, Err(err));
        }

        let report: PytestReport = match serde_json::from_slice(&raw) {
            Ok(rep) => rep,
            Err(e) => {
                let err = OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("invalid pytest JSON report: {e}"),
                    false,
                );
                res.stream_error = err.to_string();
                return (res, Err(err));
            }
        };

        res.stream_valid = true;
        if let Err(err) = finalize_report(&mut res, &report, opts) {
            res.stream_valid = false;
            res.stream_error = err.to_string();
            return (res, Err(err));
        }
        (res, Ok(()))
    }
}

/// Strictly parses a structured pytest JSON report from `r`.
pub fn parse_report<R: Read>(r: R, opts: &ParseOptions) -> (ParseResult, Result<(), OathError>) {
    Adapter::new().parse_report(r, opts)
}

/// Strictly parses a structured pytest JSON report from an optional reader.
pub fn parse_report_opt<R: Read>(
    r: Option<R>,
    opts: &ParseOptions,
) -> (ParseResult, Result<(), OathError>) {
    Adapter::new().parse_report_opt(r, opts)
}

/// Validates pytest CLI arguments, environment, plugins, config paths,
/// and candidate shim files according to `cfg` (R23).
pub fn validate_invocation<S: AsRef<str>>(args: &[S], cfg: &PytestConfig) -> Result<(), OathError> {
    let allowed_plugins: BTreeSet<&str> = cfg
        .allowed_plugins
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();
    let protected_imports: BTreeSet<PathBuf> = cfg
        .protected_import_paths
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| clean_path(p))
        .collect();

    // Audit environment variables.
    let mut saw_disable_plugin_autoload = false;
    let mut seen_env_upper: BTreeMap<String, &str> = BTreeMap::new();
    for (k, v) in &cfg.env {
        let upper = k.to_ascii_uppercase();
        if let Some(prev) = seen_env_upper.insert(upper.clone(), k.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("case-colliding environment variables {prev:?} and {k:?}"),
                false,
            ));
        }
        if cfg.independent_acceptance {
            if INDEPENDENT_BLOCKED_ENV_VARS.contains(&upper.as_str()) || is_blocked_env_var(k) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!(
                        "unauthorized autoload environment variable {k:?} forbidden in independent acceptance run"
                    ),
                    false,
                ));
            }
            if upper == "PYTEST_DISABLE_PLUGIN_AUTOLOAD" {
                if v.trim() != "1" {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_PROHIBITED_CONTROL_MUTATION,
                        format!("PYTEST_DISABLE_PLUGIN_AUTOLOAD={v:?} forbidden; must be \"1\""),
                        false,
                    ));
                }
                saw_disable_plugin_autoload = true;
            }
        } else {
            if PROJECT_BLOCKED_ENV_VARS.contains(&upper.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!("unauthorized environment variable {k:?} forbidden in pytest run"),
                    false,
                ));
            }
            if upper == "PYTEST_PLUGINS" && !v.trim().is_empty() {
                for pl in v.split(',') {
                    let pl = pl.trim();
                    if !pl.is_empty() && !allowed_plugins.contains(pl) {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_PROHIBITED_CONTROL_MUTATION,
                            format!("unauthorized PYTEST_PLUGINS entry {pl:?}"),
                            false,
                        ));
                    }
                }
            }
        }
    }
    if cfg.independent_acceptance && !saw_disable_plugin_autoload {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            "independent acceptance pytest invocation requires env PYTEST_DISABLE_PLUGIN_AUTOLOAD=\"1\"",
            false,
        ));
    }

    // Reject candidate-supplied auto-discovered shims for independent acceptance runs.
    let mut auto_discovered_configs = Vec::new();
    if cfg.independent_acceptance {
        for f in &cfg.candidate_files {
            let norm = f.replace('\\', "/");
            let base = norm
                .rsplit('/')
                .next()
                .unwrap_or(&norm)
                .to_ascii_lowercase();
            if PROHIBITED_CANDIDATE_SHIMS.contains(&base.as_str()) || base.ends_with(".pth") {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!(
                        "candidate auto-discovered shim {f:?} forbidden in independent acceptance run"
                    ),
                    false,
                ));
            }
            if AUTO_DISCOVERED_CONFIG_FILES.contains(&base.as_str()) {
                auto_discovered_configs.push(f.as_str());
            }
        }
    }

    let mut saw_noconftest = false;
    let mut saw_empty_addopts = false;
    let mut saw_protected_config = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_ref();
        if arg == "--" {
            break;
        }

        if arg == "--noconftest" {
            saw_noconftest = true;
        } else if arg == "-o" || arg == "--override-ini" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("missing value for {arg}"),
                    false,
                ));
            }
            if inspect_override_ini(args[i].as_ref(), cfg.independent_acceptance)? {
                saw_empty_addopts = true;
            }
        } else if let Some(val) = arg
            .strip_prefix("-o=")
            .or_else(|| arg.strip_prefix("--override-ini="))
            .or_else(|| arg.strip_prefix("-o").filter(|s| !s.is_empty()))
        {
            if inspect_override_ini(val, cfg.independent_acceptance)? {
                saw_empty_addopts = true;
            }
        } else if arg == "-p" || arg == "--plugin" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("missing value for {arg}"),
                    false,
                ));
            }
            check_plugin(args[i].as_ref(), &allowed_plugins, cfg.independent_acceptance)?;
        } else if let Some(val) = arg
            .strip_prefix("--plugin=")
            .or_else(|| arg.strip_prefix("-p").filter(|s| !s.is_empty()))
        {
            check_plugin(val, &allowed_plugins, cfg.independent_acceptance)?;
        } else if arg == "-c" || arg == "--config-file" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("missing value for {arg}"),
                    false,
                ));
            }
            if cfg.independent_acceptance {
                check_protected_config(args[i].as_ref(), &cfg.protected_config_path)?;
                saw_protected_config = true;
            }
        } else if let Some(val) = arg
            .strip_prefix("--config-file=")
            .or_else(|| arg.strip_prefix("-c").filter(|s| !s.is_empty()))
        {
            if cfg.independent_acceptance {
                check_protected_config(val, &cfg.protected_config_path)?;
                saw_protected_config = true;
            }
        } else if arg == "--rootdir" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "missing value for --rootdir",
                    false,
                ));
            }
            let val = args[i].as_ref();
            if cfg.independent_acceptance
                && !protected_imports.is_empty()
                && !protected_imports.contains(&clean_path(val))
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!("--rootdir {val:?} outside protected import paths"),
                    false,
                ));
            }
        } else if let Some(val) = arg.strip_prefix("--rootdir=") {
            if cfg.independent_acceptance
                && !protected_imports.is_empty()
                && !protected_imports.contains(&clean_path(val))
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!("--rootdir {val:?} outside protected import paths"),
                    false,
                ));
            }
        } else if cfg.independent_acceptance && arg.starts_with('-') {
            if ALLOWED_INDEPENDENT_SINGLE_FLAGS.contains(&arg)
                || arg.starts_with("--json-report-file=")
            {
                i += 1;
                continue;
            }
            if arg == "--json-report-file" {
                i += 1;
                if i >= args.len() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        "missing value for --json-report-file",
                        false,
                    ));
                }
                i += 1;
                continue;
            }
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("disallowed or combined pytest flag {arg:?} in independent acceptance run"),
                false,
            ));
        }

        i += 1;
    }

    if cfg.independent_acceptance {
        if !saw_noconftest {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "independent acceptance pytest invocation must specify --noconftest",
                false,
            ));
        }
        if !saw_empty_addopts {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "independent acceptance pytest invocation must specify -o addopts=\"\"",
                false,
            ));
        }
        if cfg.require_protected_config && !saw_protected_config {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                "independent acceptance pytest invocation missing required protected -c/--config-file",
                false,
            ));
        }
        if !saw_protected_config
            && let Some(first) = auto_discovered_configs.first()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!(
                    "candidate auto-discovered config file {first:?} forbidden when -c/--config-file is omitted in independent acceptance run"
                ),
                false,
            ));
        }
    }
    Ok(())
}

fn inspect_override_ini(kv: &str, independent: bool) -> Result<bool, OathError> {
    let Some((k, v)) = kv.split_once('=') else {
        if independent {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid -o override {kv:?}"),
                false,
            ));
        }
        return Ok(false);
    };
    let key = k.trim().to_ascii_lowercase();
    let val = strip_matching_quotes(v.trim());
    if key == "addopts" {
        if val.is_empty() {
            return Ok(true);
        }
        if independent {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("non-empty -o addopts={val:?} forbidden in independent acceptance run"),
                false,
            ));
        }
        return Ok(false);
    }
    if independent {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            format!(
                "disallowed -o/--override-ini key {key:?} in independent acceptance run; only addopts=\"\" is allowed"
            ),
            false,
        ));
    }
    Ok(false)
}

fn strip_matching_quotes(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn check_plugin(
    plugin: &str,
    allowed: &BTreeSet<&str>,
    independent: bool,
) -> Result<(), OathError> {
    let p = plugin.trim();
    if p.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "empty -p plugin name",
            false,
        ));
    }
    if p.starts_with("no:") {
        return Ok(());
    }
    if independent && !allowed.contains(p) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            format!("unapproved pytest plugin {p:?} forbidden in independent acceptance run"),
            false,
        ));
    }
    if !independent && !allowed.is_empty() && !allowed.contains(p) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            format!("unapproved pytest plugin {p:?}"),
            false,
        ));
    }
    Ok(())
}

fn check_protected_config(actual: &str, expected: &str) -> Result<(), OathError> {
    if expected.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            format!("unexpected pytest config {actual:?}; no protected config configured"),
            false,
        ));
    }
    if clean_path(actual) != clean_path(expected) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            format!("pytest config {actual:?} does not match protected config {expected:?}"),
            false,
        ));
    }
    Ok(())
}

fn clean_path(p: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(p).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            _ => out.push(comp.as_os_str()),
        }
    }
    out
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PytestReport {
    #[serde(default)]
    #[allow(dead_code)]
    created: Option<f64>,
    #[serde(default)]
    #[allow(dead_code)]
    duration: Option<f64>,
    #[serde(default)]
    exitcode: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    root: String,
    #[serde(default)]
    #[allow(dead_code)]
    environment: Option<Box<RawValue>>,
    #[serde(default)]
    summary: Option<PytestSummary>,
    tests: Vec<PytestTest>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PytestSummary {
    #[serde(default)]
    #[allow(dead_code)]
    passed: i64,
    #[serde(default)]
    failed: i64,
    #[serde(default)]
    skipped: i64,
    #[serde(default)]
    xfailed: i64,
    #[serde(default)]
    xpassed: i64,
    #[serde(default)]
    error: i64,
    #[serde(default)]
    total: i64,
    #[serde(default)]
    collected: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PytestTest {
    nodeid: String,
    #[serde(default)]
    #[allow(dead_code)]
    lineno: Option<i64>,
    outcome: String,
    #[serde(default)]
    #[allow(dead_code)]
    keywords: Vec<String>,
    #[serde(default)]
    setup: Option<PytestPhase>,
    #[serde(default)]
    call: Option<PytestPhase>,
    #[serde(default)]
    teardown: Option<PytestPhase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PytestPhase {
    #[serde(default)]
    duration: f64,
    outcome: String,
    #[serde(default)]
    #[allow(dead_code)]
    longrepr: Option<Box<RawValue>>,
    #[serde(default)]
    #[allow(dead_code)]
    crash: Option<Box<RawValue>>,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    wasxfail: String,
}

fn finalize_report(
    res: &mut ParseResult,
    report: &PytestReport,
    opts: &ParseOptions,
) -> Result<(), OathError> {
    let mut seen_count: BTreeMap<String, u64> = BTreeMap::new();
    let mut observed_by_id: BTreeMap<String, ObservedCase> = BTreeMap::new();

    let mut dup_set = BTreeSet::new();
    let mut skipped_set = BTreeSet::new();
    let mut xfailed_set = BTreeSet::new();
    let mut xpassed_set = BTreeSet::new();
    let mut error_set = BTreeSet::new();

    let mut cnt_fail = 0i64;
    let mut cnt_skip = 0i64;
    let mut cnt_xfail = 0i64;
    let mut cnt_xpass = 0i64;
    let mut cnt_error = 0i64;

    for (i, tc) in report.tests.iter().enumerate() {
        let node_id = tc.nodeid.trim();
        if node_id.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("tests[{i}] missing required non-empty nodeid"),
                false,
            ));
        }

        let (status, is_err, diag, dur_sec) = classify_pytest_test(tc);
        if is_err {
            error_set.insert(node_id.to_string());
            cnt_error += 1;
        }
        match status {
            CaseOutcomeStatus::Fail if !is_err => cnt_fail += 1,
            CaseOutcomeStatus::Skip => {
                skipped_set.insert(node_id.to_string());
                cnt_skip += 1;
            }
            CaseOutcomeStatus::Xfail => {
                xfailed_set.insert(node_id.to_string());
                cnt_xfail += 1;
            }
            CaseOutcomeStatus::Xpass => {
                xpassed_set.insert(node_id.to_string());
                cnt_xpass += 1;
            }
            _ => {}
        }

        let count = {
            let entry = seen_count.entry(node_id.to_string()).or_insert(0);
            *entry += 1;
            *entry
        };
        let event_id = compute_event_id(node_id, status, i + 1);

        if count > 1 {
            dup_set.insert(node_id.to_string());
            if let Some(prev) = observed_by_id.get_mut(node_id) {
                prev.status = CaseOutcomeStatus::Duplicate;
                prev.terminal_count = Counter(count);
                prev.event_id = event_id;
                if !diag.is_empty() {
                    prev.diagnostic = diag;
                }
            }
            continue;
        }

        let (pkg, leaf) = split_node_id(node_id);
        observed_by_id.insert(
            node_id.to_string(),
            ObservedCase {
                id: node_id.to_string(),
                package: pkg.to_string(),
                test: node_id.to_string(),
                leaf: leaf.to_string(),
                purpose: opts.purpose.clone(),
                status,
                duration_ms: Counter((dur_sec * 1000.0).round() as u64),
                terminal_count: Counter(1),
                platform: opts.platform.clone(),
                independent: opts.independent_observer,
                event_id,
                diagnostic: sanitize_diagnostic(&diag),
            },
        );
    }

    res.zero_case_suite = report.tests.is_empty();

    // Check non-zero exit code conflict (P1-08).
    if let Some(exit_code) = report.exitcode
        && exit_code != 0
        && cnt_fail == 0
        && cnt_error == 0
        && cnt_xpass == 0
    {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_INCOMPLETE_EXECUTION,
            format!(
                "pytest report exited with non-zero exitcode={exit_code} while no tests reported failure/error"
            ),
            false,
        ));
    }

    // Check summary consistency if summary was provided.
    if let Some(ref s) = report.summary {
        let n_tests = report.tests.len() as i64;
        if s.total > 0 && s.total != n_tests {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("pytest summary.total={} does not match len(tests)={n_tests}", s.total),
                false,
            ));
        }
        if s.collected > 0 && report.tests.is_empty() {
            res.zero_case_suite = true;
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ZERO_TEST_SUITE,
                format!("pytest summary.collected={} but tests[] is empty", s.collected),
                false,
            ));
        }
        if s.collected > 0 && s.collected != n_tests {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INCOMPLETE_EXECUTION,
                format!(
                    "pytest summary.collected={} does not match len(tests)={n_tests}",
                    s.collected
                ),
                false,
            ));
        }
        if s.failed > cnt_fail {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("pytest summary.failed={} inconsistent with tests[]", s.failed),
                false,
            ));
        }
        if s.error > cnt_error {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("pytest summary.error={} inconsistent with tests[]", s.error),
                false,
            ));
        }
        if s.xfailed > cnt_xfail {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("pytest summary.xfailed={} inconsistent with tests[]", s.xfailed),
                false,
            ));
        }
        if s.xpassed > cnt_xpass {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("pytest summary.xpassed={} inconsistent with tests[]", s.xpassed),
                false,
            ));
        }
        if s.skipped > cnt_skip {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("pytest summary.skipped={} inconsistent with tests[]", s.skipped),
                false,
            ));
        }
    }

    res.duplicate_cases = dup_set.into_iter().collect();
    res.skipped_cases = skipped_set.into_iter().collect();
    res.xfailed_cases = xfailed_set.into_iter().collect();
    res.xpassed_cases = xpassed_set.into_iter().collect();
    res.error_cases = error_set.into_iter().collect();

    let mut missing_set = BTreeSet::new();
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

    res.observed_cases = observed_by_id.values().cloned().collect();

    // Reconcile ClaimMappings (R32).
    if !opts.claim_mappings.is_empty() {
        let mut claim_cases: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (cid, claims) in &opts.claim_mappings {
            for claim_id in claims {
                if !claim_id.is_empty() {
                    claim_cases.entry(claim_id.as_str()).or_default().push(cid.as_str());
                }
            }
        }
        let mut claim_satisfied: BTreeMap<&str, bool> = BTreeMap::new();
        let mut unmapped_set = BTreeSet::new();
        for (claim_id, cids) in &claim_cases {
            let mut all_pass = true;
            let mut has_missing = false;
            for cid in cids {
                match observed_by_id.get(*cid) {
                    Some(obs)
                        if !obs.event_id.is_empty()
                            && obs.status != CaseOutcomeStatus::Incomplete
                            && obs.status != CaseOutcomeStatus::Duplicate =>
                    {
                        if obs.status != CaseOutcomeStatus::Pass
                            || obs.terminal_count != Counter(1)
                            || !opts.independent_observer
                        {
                            all_pass = false;
                        }
                    }
                    _ => {
                        all_pass = false;
                        has_missing = true;
                    }
                }
            }
            claim_satisfied.insert(*claim_id, all_pass && !has_missing);
            if has_missing {
                unmapped_set.insert((*claim_id).to_string());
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
            let mut sorted_claims: Vec<&str> =
                claims.iter().map(String::as_str).filter(|s| !s.is_empty()).collect();
            sorted_claims.sort_unstable();
            for claim_id in sorted_claims {
                res.case_claim_links.push(CaseClaimLink {
                    case_id: cid.clone(),
                    claim_id: claim_id.to_string(),
                    event_id: obs.event_id.clone(),
                    satisfied: claim_satisfied.get(claim_id).copied().unwrap_or(false),
                });
            }
        }
        res.unmapped_claims = unmapped_set.into_iter().collect();
    }
    Ok(())
}

/// Evaluates top-level outcome AND `setup`/`call`/`teardown` phases.
/// Teardown or setup failure/error ALWAYS overrides a call pass (R23).
fn classify_pytest_test(tc: &PytestTest) -> (CaseOutcomeStatus, bool, String, f64) {
    let mut diag_buf = String::new();
    let mut duration_sec = 0.0;
    if let Some(ref s) = tc.setup
        && s.duration > 0.0
    {
        duration_sec += s.duration;
    }
    if let Some(ref c) = tc.call
        && c.duration > 0.0
    {
        duration_sec += c.duration;
    }
    if let Some(ref t) = tc.teardown
        && t.duration > 0.0
    {
        duration_sec += t.duration;
    }

    let top_outcome = tc.outcome.trim().to_ascii_lowercase();
    let mut is_err = top_outcome == "error";

    let phases = [
        ("setup", tc.setup.as_ref()),
        ("call", tc.call.as_ref()),
        ("teardown", tc.teardown.as_ref()),
    ];

    let mut phase_fail = false;
    let mut phase_error = false;
    let mut phase_xfail = false;
    let mut phase_xpass = false;
    let mut phase_skip = false;
    let mut phase_incomplete = false;

    for (name, phase_opt) in phases {
        let Some(p) = phase_opt else {
            continue;
        };
        let po = p.outcome.trim().to_ascii_lowercase();
        if !p.stderr.is_empty() {
            append_bounded(&mut diag_buf, &p.stderr, MAX_DIAGNOSTIC_BYTES);
        } else if !p.stdout.is_empty() {
            append_bounded(&mut diag_buf, &p.stdout, MAX_DIAGNOSTIC_BYTES);
        }
        match po.as_str() {
            "passed" => {
                if !p.wasxfail.trim().is_empty() {
                    phase_xpass = true;
                    append_bounded(
                        &mut diag_buf,
                        &format!("{name} xpassed: {}", p.wasxfail),
                        MAX_DIAGNOSTIC_BYTES,
                    );
                }
            }
            "failed" => {
                phase_fail = true;
                append_bounded(&mut diag_buf, &format!("{name} failed"), MAX_DIAGNOSTIC_BYTES);
            }
            "error" => {
                phase_error = true;
                is_err = true;
                append_bounded(&mut diag_buf, &format!("{name} error"), MAX_DIAGNOSTIC_BYTES);
            }
            "skipped" => {
                if !p.wasxfail.trim().is_empty() {
                    phase_xfail = true;
                    append_bounded(
                        &mut diag_buf,
                        &format!("{name} xfailed: {}", p.wasxfail),
                        MAX_DIAGNOSTIC_BYTES,
                    );
                } else {
                    phase_skip = true;
                    append_bounded(
                        &mut diag_buf,
                        &format!("{name} skipped"),
                        MAX_DIAGNOSTIC_BYTES,
                    );
                }
            }
            "xfailed" => phase_xfail = true,
            "xpassed" => phase_xpass = true,
            _ => {
                phase_incomplete = true;
                append_bounded(
                    &mut diag_buf,
                    &format!("{name} unknown outcome: {po}"),
                    MAX_DIAGNOSTIC_BYTES,
                );
            }
        }
    }

    if phase_error || phase_fail {
        return (CaseOutcomeStatus::Fail, is_err, diag_buf, duration_sec);
    }
    if top_outcome == "error" {
        return (CaseOutcomeStatus::Fail, true, diag_buf, duration_sec);
    }
    if top_outcome == "failed" {
        return (CaseOutcomeStatus::Fail, false, diag_buf, duration_sec);
    }
    if phase_xpass || top_outcome == "xpassed" {
        return (CaseOutcomeStatus::Xpass, false, diag_buf, duration_sec);
    }
    if phase_xfail || top_outcome == "xfailed" {
        return (CaseOutcomeStatus::Xfail, false, diag_buf, duration_sec);
    }
    if phase_skip || top_outcome == "skipped" {
        return (CaseOutcomeStatus::Skip, false, diag_buf, duration_sec);
    }
    if phase_incomplete {
        return (CaseOutcomeStatus::Incomplete, false, diag_buf, duration_sec);
    }
    if tc.setup.is_some() && tc.call.is_none() && top_outcome == "passed" {
        append_bounded(
            &mut diag_buf,
            "setup passed without call phase",
            MAX_DIAGNOSTIC_BYTES,
        );
        return (CaseOutcomeStatus::Incomplete, false, diag_buf, duration_sec);
    }
    if top_outcome == "passed" {
        return (CaseOutcomeStatus::Pass, false, diag_buf, duration_sec);
    }
    (
        CaseOutcomeStatus::Incomplete,
        false,
        format!("unknown pytest outcome: {top_outcome}"),
        duration_sec,
    )
}

fn split_node_id(node_id: &str) -> (&str, &str) {
    match node_id.split_once("::") {
        Some((pkg, leaf)) => (pkg, leaf),
        None => ("", node_id),
    }
}

fn case_status_str(status: CaseOutcomeStatus) -> &'static str {
    match status {
        CaseOutcomeStatus::Pass => "pass",
        CaseOutcomeStatus::Fail => "fail",
        CaseOutcomeStatus::Skip => "skip",
        CaseOutcomeStatus::Missing => "missing",
        CaseOutcomeStatus::Duplicate => "duplicate",
        CaseOutcomeStatus::Incomplete => "incomplete",
        CaseOutcomeStatus::Xfail => "xfail",
        CaseOutcomeStatus::Xpass => "xpass",
        CaseOutcomeStatus::BuildFail => "build_fail",
    }
}

fn compute_event_id(node_id: &str, status: CaseOutcomeStatus, seq: usize) -> String {
    let mut h = Sha256::new();
    h.update(b"pytest");
    h.update([0u8]);
    h.update(node_id.as_bytes());
    h.update([0u8]);
    h.update(case_status_str(status).as_bytes());
    h.update([0u8]);
    h.update(seq.to_string().as_bytes());
    let hex_digest = hex::encode(h.finalize());
    format!("evt-{}", &hex_digest[..24])
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn append_bounded(buf: &mut String, s: &str, limit: usize) {
    if buf.len() >= limit {
        return;
    }
    if !buf.is_empty() && !buf.ends_with("; ") && buf.len() + 2 <= limit {
        buf.push_str("; ");
    }
    let rem = limit - buf.len();
    buf.push_str(truncate_utf8(s, rem));
}

fn sanitize_diagnostic(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    truncate_utf8(&out, MAX_DIAGNOSTIC_BYTES).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::types::REASON_DUPLICATE_JSON_KEY;
    use std::io::Cursor;

    fn case_by_id<'a>(res: &'a ParseResult, id: &str) -> &'a ObservedCase {
        res.observed_cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("expected case {id:?} not found in {:?}", res.observed_cases))
    }

    #[test]
    fn validate_invocation_independent_acceptance() {
        let mut env = BTreeMap::new();
        env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(), "1".to_string());
        let cfg = PytestConfig {
            independent_acceptance: true,
            allowed_plugins: vec!["json-report".to_string()],
            protected_config_path: "/protected/pytest.ini".to_string(),
            require_protected_config: true,
            protected_import_paths: vec!["/protected/tests".to_string()],
            env,
            candidate_files: vec!["src/app.py".to_string(), "tests/test_app.py".to_string()],
        };

        let valid_args = [
            "--noconftest",
            "-o",
            "addopts=\"\"",
            "-p",
            "json-report",
            "-p",
            "no:cacheprovider",
            "-c",
            "/protected/pytest.ini",
            "--rootdir",
            "/protected/tests",
        ];
        validate_invocation(&valid_args, &cfg).expect("valid args should pass");

        let valid_args2 = ["--noconftest", "-o", "addopts=", "-c", "/protected/pytest.ini"];
        validate_invocation(&valid_args2, &cfg).expect("-o addopts= should pass");

        assert!(validate_invocation(&["-o", "addopts=\"\"", "-c", "/protected/pytest.ini"], &cfg).is_err());
        assert!(validate_invocation(&["--noconftest", "-c", "/protected/pytest.ini"], &cfg).is_err());
        assert!(
            validate_invocation(
                &[
                    "--noconftest",
                    "-o",
                    "addopts=\"\"",
                    "-o",
                    "addopts=\"-k only_one\"",
                    "-c",
                    "/protected/pytest.ini",
                ],
                &cfg
            )
            .is_err()
        );
        assert!(
            validate_invocation(
                &[
                    "--noconftest",
                    "-o",
                    "addopts=\"\"",
                    "-p",
                    "evil_plugin",
                    "-c",
                    "/protected/pytest.ini",
                ],
                &cfg
            )
            .is_err()
        );
        assert!(validate_invocation(&["--noconftest", "-o", "addopts=\"\""], &cfg).is_err());

        for env_key in [
            "PYTEST_ADDOPTS",
            "PYTEST_PLUGINS",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "PYTHONOPTIMIZE",
        ] {
            let mut bad_cfg = cfg.clone();
            bad_cfg.env.clear();
            bad_cfg.env.insert(env_key.to_string(), "anything".to_string());
            assert!(
                validate_invocation(&valid_args, &bad_cfg).is_err(),
                "{env_key} should be rejected"
            );
        }

        for shim in [
            "conftest.py",
            "tests/conftest.py",
            "pkg/sitecustomize.py",
            "usercustomize.py",
            "evil.pth",
        ] {
            let mut bad_cfg = cfg.clone();
            bad_cfg.candidate_files = vec![shim.to_string()];
            assert!(
                validate_invocation(&valid_args, &bad_cfg).is_err(),
                "shim {shim:?} should be rejected"
            );
        }

        let mut proj_env = BTreeMap::new();
        proj_env.insert("PYTHONPATH".to_string(), "/work/src".to_string());
        let proj_cfg = PytestConfig {
            independent_acceptance: false,
            candidate_files: vec!["tests/conftest.py".to_string()],
            env: proj_env,
            ..Default::default()
        };
        validate_invocation(&["tests/"], &proj_cfg).expect("project fixture run should pass");
    }

    #[test]
    fn parse_report_outcomes_and_teardown_failure_override() {
        let report = r#"{
  "exitcode": 1,
  "summary": {"passed": 1, "failed": 1, "skipped": 1, "xfailed": 1, "xpassed": 1, "error": 1, "total": 6, "collected": 6},
  "tests": [
    {
      "nodeid": "tests/test_a.py::test_pass",
      "outcome": "passed",
      "setup": {"outcome": "passed", "duration": 0.01},
      "call": {"outcome": "passed", "duration": 0.02},
      "teardown": {"outcome": "passed", "duration": 0.005}
    },
    {
      "nodeid": "tests/test_a.py::test_teardown_fail",
      "outcome": "passed",
      "setup": {"outcome": "passed"},
      "call": {"outcome": "passed"},
      "teardown": {"outcome": "failed", "stderr": "resource leak"}
    },
    {
      "nodeid": "tests/test_a.py::test_setup_error",
      "outcome": "error",
      "setup": {"outcome": "error", "stderr": "fixture boom"}
    },
    {
      "nodeid": "tests/test_a.py::test_skip",
      "outcome": "skipped",
      "setup": {"outcome": "skipped", "stdout": "windows only"}
    },
    {
      "nodeid": "tests/test_a.py::test_xfail",
      "outcome": "xfailed",
      "call": {"outcome": "skipped", "wasxfail": "known bug"}
    },
    {
      "nodeid": "tests/test_a.py::test_xpass",
      "outcome": "xpassed",
      "call": {"outcome": "passed", "wasxfail": "unexpected pass"}
    }
  ]
}"#;

        let mut pre_declared_platforms = BTreeMap::new();
        pre_declared_platforms.insert(
            "tests/test_a.py::test_win_exempt".to_string(),
            PlatformRule {
                required_platforms: Some(vec!["windows/amd64".to_string()]),
                excluded_platforms: None,
            },
        );
        let mut claim_mappings = BTreeMap::new();
        claim_mappings.insert("tests/test_a.py::test_pass".to_string(), vec!["C_PASS".to_string()]);
        claim_mappings.insert(
            "tests/test_a.py::test_teardown_fail".to_string(),
            vec!["C_TD".to_string()],
        );
        claim_mappings.insert("tests/test_a.py::test_xfail".to_string(), vec!["C_XF".to_string()]);
        claim_mappings.insert("tests/test_a.py::test_xpass".to_string(), vec!["C_XP".to_string()]);

        let (res, err) = parse_report(
            Cursor::new(report),
            &ParseOptions {
                platform: "linux/amd64".to_string(),
                purpose: "acceptance".to_string(),
                independent_observer: true,
                expected_cases: vec![
                    "tests/test_a.py::test_pass".to_string(),
                    "tests/test_a.py::test_win_exempt".to_string(),
                    "tests/test_a.py::test_missing".to_string(),
                ],
                pre_declared_platforms,
                claim_mappings,
                ..Default::default()
            },
        );
        err.expect("unexpected error");
        assert!(res.stream_valid && !res.zero_case_suite);
        assert_eq!(
            case_by_id(&res, "tests/test_a.py::test_pass").status,
            CaseOutcomeStatus::Pass
        );
        assert_eq!(
            case_by_id(&res, "tests/test_a.py::test_teardown_fail").status,
            CaseOutcomeStatus::Fail
        );
        assert_eq!(
            case_by_id(&res, "tests/test_a.py::test_setup_error").status,
            CaseOutcomeStatus::Fail
        );
        assert_eq!(
            case_by_id(&res, "tests/test_a.py::test_skip").status,
            CaseOutcomeStatus::Skip
        );
        assert_eq!(
            case_by_id(&res, "tests/test_a.py::test_xfail").status,
            CaseOutcomeStatus::Xfail
        );
        assert_eq!(
            case_by_id(&res, "tests/test_a.py::test_xpass").status,
            CaseOutcomeStatus::Xpass
        );
        assert_eq!(res.missing_cases, vec!["tests/test_a.py::test_missing"]);
        assert_eq!(res.xfailed_cases.len(), 1);
        assert_eq!(res.xpassed_cases.len(), 1);
        assert_eq!(res.skipped_cases.len(), 1);
        assert_eq!(res.error_cases.len(), 1);
        for link in &res.case_claim_links {
            if link.claim_id == "C_PASS" {
                assert!(link.satisfied);
            }
            if matches!(link.claim_id.as_str(), "C_TD" | "C_XF" | "C_XP") {
                assert!(!link.satisfied, "claim {} must not be satisfied", link.claim_id);
            }
        }
    }

    #[test]
    fn parse_report_duplicates_strict_json_and_zero_cases() {
        let dup_node = r#"{"tests":[
            {"nodeid":"tests/t.py::test_dup","outcome":"passed"},
            {"nodeid":"tests/t.py::test_dup","outcome":"passed"}
        ]}"#;
        let (res, err) = parse_report(Cursor::new(dup_node), &ParseOptions::default());
        err.expect("unexpected error");
        let dup = case_by_id(&res, "tests/t.py::test_dup");
        assert_eq!(dup.status, CaseOutcomeStatus::Duplicate);
        assert_eq!(dup.terminal_count, Counter(2));

        let dup_key = r#"{"tests":[{"nodeid":"t::a","outcome":"failed","outcome":"passed"}]}"#;
        let (res, err) = parse_report(Cursor::new(dup_key), &ParseOptions::default());
        let err = err.expect_err("expected duplicate JSON key rejection");
        assert!(!res.stream_valid);
        let (_, reason, _) =
            err.gate_details(GateStatus::Failed, REASON_INVALID_SIGNATURE_OR_SCHEMA);
        assert_eq!(reason, REASON_DUPLICATE_JSON_KEY);

        let bad_case = r#"{"tests":[{"nodeid":"t::a","Outcome":"passed"}]}"#;
        assert!(parse_report(Cursor::new(bad_case), &ParseOptions::default()).1.is_err());

        let (res, err) = parse_report(Cursor::new(r#"{"tests":[]}"#), &ParseOptions::default());
        err.expect("unexpected error");
        assert!(res.zero_case_suite);

        let mismatch = r#"{"summary":{"total":2,"failed":1},"tests":[{"nodeid":"t::a","outcome":"passed"}]}"#;
        assert!(parse_report(Cursor::new(mismatch), &ParseOptions::default()).1.is_err());

        let big = format!(r#"{{"tests":[{{"nodeid":"{}","outcome":"passed"}}]}}"#, "a".repeat(128));
        let (res, err) = parse_report(
            Cursor::new(big),
            &ParseOptions {
                max_bytes: 32,
                ..Default::default()
            },
        );
        assert!(err.is_err() && res.truncated);
    }

    #[test]
    fn validate_invocation_p015_hardening() {
        let base_cfg = || {
            let mut env = BTreeMap::new();
            env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(), "1".to_string());
            PytestConfig {
                independent_acceptance: true,
                allowed_plugins: vec!["json-report".to_string()],
                protected_config_path: "/protected/pytest.ini".to_string(),
                require_protected_config: true,
                protected_import_paths: vec!["/protected/tests".to_string()],
                env,
                candidate_files: vec!["src/app.py".to_string()],
            }
        };
        let base_args = ["--noconftest", "-o", "addopts=\"\"", "-c", "/protected/pytest.ini"];
        let extend = |extra: &[&'static str]| {
            let mut v = base_args.to_vec();
            v.extend_from_slice(extra);
            v
        };

        let bad_cases: Vec<(&str, Vec<&str>)> = vec![
            ("o_pythonpath", vec!["--noconftest", "-o", "addopts=\"\"", "-o", "pythonpath=/evil", "-c", "/protected/pytest.ini"]),
            ("o_python_files", vec!["--noconftest", "-o", "addopts=\"\"", "-o", "python_files=none.py", "-c", "/protected/pytest.ini"]),
            ("o_norecursedirs", vec!["--noconftest", "-o", "addopts=\"\"", "-o", "norecursedirs=*", "-c", "/protected/pytest.ini"]),
            ("override_ini_pypath", vec!["--noconftest", "-o", "addopts=\"\"", "--override-ini=pythonpath=/evil", "-c", "/protected/pytest.ini"]),
            ("combined_qp", vec!["--noconftest", "-o", "addopts=\"\"", "-qp", "evil_plugin", "-c", "/protected/pytest.ini"]),
            ("combined_vc", vec!["--noconftest", "-o", "addopts=\"\"", "-vc", "/evil/pytest.ini", "-c", "/protected/pytest.ini"]),
            ("combined_qo", vec!["--noconftest", "-o", "addopts=\"\"", "-qo", "addopts=\"-k none\"", "-c", "/protected/pytest.ini"]),
            ("filter_k", extend(&["-k", "only_one"])),
            ("filter_m", extend(&["-m", "smoke"])),
            ("deselect", extend(&["--deselect", "tests/t.py::a"])),
            ("ignore", extend(&["--ignore", "tests/"])),
            ("ignore_glob", extend(&["--ignore-glob=*.py"])),
            ("short_x", extend(&["-x"])),
            ("exitfirst", extend(&["--exitfirst"])),
            ("maxfail", extend(&["--maxfail=1"])),
            ("last_failed", extend(&["--lf"])),
            ("failed_first", extend(&["--ff"])),
            ("collect_only", extend(&["--collect-only"])),
            ("confcutdir", extend(&["--confcutdir=/tmp"])),
            ("import_mode", extend(&["--import-mode=importlib"])),
        ];
        for (name, args) in bad_cases {
            assert!(
                validate_invocation(&args, &base_cfg()).is_err(),
                "{name}: expected rejection"
            );
        }

        let mut no_autoload_cfg = base_cfg();
        no_autoload_cfg.env.clear();
        assert!(validate_invocation(&base_args, &no_autoload_cfg).is_err());

        for k in ["PYTHONUSERBASE", "PYTHONHOME", "VIRTUAL_ENV", "LD_PRELOAD", "RUSTFLAGS"] {
            let mut bad_env = base_cfg();
            bad_env.env.insert(k.to_string(), "/evil".to_string());
            assert!(
                validate_invocation(&base_args, &bad_env).is_err(),
                "expected {k} rejected"
            );
        }

        for shim in [r"tests\conftest.py", r"pkg\sitecustomize.py", r"sub\evil.pth"] {
            let mut bad_cfg = base_cfg();
            bad_cfg.candidate_files = vec![shim.to_string()];
            assert!(
                validate_invocation(&base_args, &bad_cfg).is_err(),
                "expected shim {shim:?} rejected"
            );
        }

        for cfg_file in ["pytest.ini", "sub/pyproject.toml", r"dir\setup.cfg", "tox.ini"] {
            let mut env = BTreeMap::new();
            env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(), "1".to_string());
            let no_c_cfg = PytestConfig {
                independent_acceptance: true,
                require_protected_config: false,
                env,
                candidate_files: vec![cfg_file.to_string()],
                ..Default::default()
            };
            assert!(
                validate_invocation(&["--noconftest", "-o", "addopts=\"\""], &no_c_cfg).is_err(),
                "expected auto-discovered config {cfg_file:?} rejected"
            );
        }
    }

    #[test]
    fn parse_report_p108_hardening() {
        let nonzero_pass = r#"{"exitcode":2,"summary":{"passed":1,"total":1,"collected":1},"tests":[{"nodeid":"t::a","outcome":"passed","setup":{"outcome":"passed"},"call":{"outcome":"passed"},"teardown":{"outcome":"passed"}}]}"#;
        let (res, err) = parse_report(Cursor::new(nonzero_pass), &ParseOptions::default());
        assert!(err.is_err() && !res.stream_valid);

        let partial = r#"{"exitcode":0,"summary":{"passed":1,"total":1,"collected":10},"tests":[{"nodeid":"t::a","outcome":"passed","setup":{"outcome":"passed"},"call":{"outcome":"passed"},"teardown":{"outcome":"passed"}}]}"#;
        let (res, err) = parse_report(Cursor::new(partial), &ParseOptions::default());
        assert!(err.is_err() && !res.stream_valid);

        let no_call = r#"{"exitcode":0,"tests":[{"nodeid":"t::nocall","outcome":"passed","setup":{"outcome":"passed"}}]}"#;
        let (res, err) = parse_report(Cursor::new(no_call), &ParseOptions::default());
        err.expect("unexpected error");
        assert_eq!(
            case_by_id(&res, "t::nocall").status,
            CaseOutcomeStatus::Incomplete
        );
    }
}
