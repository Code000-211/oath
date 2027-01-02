//! Pinned Rust `cargo-nextest` adapter (`docs/SPEC.md` §4, R23).
//!
//! Pins the minimum nextest binary version (`>= 0.9.80`) and the experimental
//! `libtest-json-plus` output format version (`"0.1"`), verifies invocation flags
//! (`--retries 0`, `--no-fail-fast`, `--ignore-default-filter`, approved profiles,
//! protected config-file, and partitions), and parses `libtest-json-plus` 0.1 streams
//! with strict duplicate-key and case-collision rejection via
//! `oath_core::jcs::validate_strict_json_no_case_collisions`.

use crate::adapter::is_case_platform_exempt;
use crate::env::is_blocked_env_var;
use oath_core::jcs::validate_strict_json_no_case_collisions;
use oath_core::types::{
    CaseClaimLink, CaseOutcomeStatus, Counter, GateStatus, OathError, ObservedCase, PlatformRule,
    REASON_ASSURANCE_DOWNGRADE, REASON_CONTROL_CHANGE_UNAPPROVED, REASON_DUPLICATE_JSON_KEY,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_POLICY_VIOLATION, REASON_PROHIBITED_CONTROL_MUTATION,
    REASON_STREAM_TRUNCATED, REASON_ZERO_TEST_SUITE,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};

/// Minimum pinned `cargo-nextest` major version (`>= 0.9.80`).
pub const MIN_NEXTEST_MAJOR: u64 = 0;
/// Minimum pinned `cargo-nextest` minor version (`>= 0.9.80`).
pub const MIN_NEXTEST_MINOR: u64 = 9;
/// Minimum pinned `cargo-nextest` patch version (`>= 0.9.80`).
pub const MIN_NEXTEST_PATCH: u64 = 80;
/// Minimum pinned `cargo-nextest` version string.
pub const MIN_NEXTEST_VERSION: &str = "0.9.80";
/// Sole pinned experimental `libtest-json-plus` format version.
pub const PINNED_FORMAT_VERSION: &str = "0.1";
/// Default byte limit for `libtest-json-plus` stream reads when `ParseOptions::max_bytes == 0`.
pub const DEFAULT_MAX_BYTES: usize = 32 * 1024 * 1024;

const MAX_DIAGNOSTIC_BYTES: usize = 512;

const KNOWN_EVENT_KEYS: &[&str] = &[
    "type",
    "event",
    "format_version",
    "suite",
    "name",
    "partition",
    "test_count",
    "exec_time",
    "passed",
    "failed",
    "ignored",
    "measured",
    "filtered_out",
    "attempt",
    "retries",
    "flaky",
    "stdout",
    "stderr",
    "reason",
    "nextest",
];

const KNOWN_NEXTEST_META_KEYS: &[&str] = &[
    "crate",
    "test_binary",
    "kind",
    "format_version",
    "partition",
    "attempt",
    "tries",
    "flaky",
];

/// Pinned version, format, profile, config, and partition policy enforced by `validate_invocation`.
#[derive(Debug, Clone, Default)]
pub struct NextestConfig {
    pub nextest_version: String,
    pub format_version: String,
    pub protected_config_path: String,
    pub require_protected_config: bool,
    pub approved_profiles: Vec<String>,
    pub expected_partitions: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// Configures strict `libtest-json-plus` 0.1 stream parsing.
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    pub platform: String,
    pub purpose: String,
    pub independent_observer: bool,
    pub max_bytes: usize,
    pub expected_format_version: String,
    pub require_format_version: bool,
    pub allow_missing_format_version: bool,
    pub expected_suites: Vec<String>,
    pub expected_partitions: Vec<String>,
    pub expected_cases: Vec<String>,
    pub pre_declared_platforms: BTreeMap<String, PlatformRule>,
    pub claim_mappings: BTreeMap<String, Vec<String>>,
}

/// Normalized per-case outcomes and integrity signals from `cargo-nextest`.
#[derive(Debug, Clone, Default)]
pub struct ParseResult {
    pub format_version: String,
    pub observed_cases: Vec<ObservedCase>,
    pub case_claim_links: Vec<CaseClaimLink>,
    pub missing_cases: Vec<String>,
    pub missing_suites: Vec<String>,
    pub missing_partitions: Vec<String>,
    pub unmapped_claims: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub retried_cases: Vec<String>,
    pub flaky_cases: Vec<String>,
    pub ignored_cases: Vec<String>,
    pub incomplete_cases: Vec<String>,
    pub zero_case_suite: bool,
    pub stream_valid: bool,
    pub stream_error: String,
    pub truncated: bool,
}

/// Pinned `cargo-nextest` validation and stream parsing adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct Adapter;

impl Adapter {
    /// Returns a new `cargo-nextest` `Adapter`.
    pub fn new() -> Self {
        Self
    }

    /// Parses a `libtest-json-plus` 0.1 stream strictly rejecting duplicate keys.
    pub fn parse_stream<R: Read>(
        &self,
        r: R,
        opts: &ParseOptions,
    ) -> (ParseResult, Result<(), OathError>) {
        self.parse_stream_opt(Some(r), opts)
    }

    /// Parses a `libtest-json-plus` 0.1 stream from an optional reader.
    pub fn parse_stream_opt<R: Read>(
        &self,
        r: Option<R>,
        opts: &ParseOptions,
    ) -> (ParseResult, Result<(), OathError>) {
        let mut res = ParseResult {
            stream_valid: true,
            ..Default::default()
        };

        let expected_fmt = if opts.expected_format_version.is_empty() {
            PINNED_FORMAT_VERSION
        } else {
            &opts.expected_format_version
        };
        if let Err(err) = check_format_version(expected_fmt) {
            res.stream_valid = false;
            res.stream_error = err.to_string();
            res.zero_case_suite = true;
            return (res, Err(err));
        }

        let Some(reader) = r else {
            res.stream_valid = false;
            res.stream_error = "nil nextest stream reader".to_string();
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

        let limited = reader.take((max_bytes as u64).saturating_add(1));
        let mut br = BufReader::with_capacity(64 * 1024, limited);

        let mut suites: BTreeMap<String, SuiteState> = BTreeMap::new();
        let mut open_suites: BTreeSet<String> = BTreeSet::new();
        let mut tests: BTreeMap<String, TestState> = BTreeMap::new();
        let mut observed_partitions: BTreeSet<String> = BTreeSet::new();
        let mut active_suite_name = String::new();

        let mut total_bytes = 0usize;
        let mut line_num = 0usize;
        let mut non_empty_lines = 0usize;
        let mut raw_line = Vec::new();

        loop {
            raw_line.clear();
            let read_res = br.read_until(b'\n', &mut raw_line);
            total_bytes += raw_line.len();
            if total_bytes > max_bytes {
                res.truncated = true;
                res.stream_valid = false;
                res.stream_error =
                    format!("nextest stream exceeds max allowed size of {max_bytes} bytes");
                finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
                let err = OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_STREAM_TRUNCATED,
                    res.stream_error.clone(),
                    false,
                );
                return (res, Err(err));
            }
            if raw_line.is_empty() && matches!(read_res, Ok(0)) {
                break;
            }
            line_num += 1;

            let trimmed = trim_ascii_bytes(&raw_line);
            if !trimmed.is_empty() {
                non_empty_lines += 1;
                let ev = match decode_strict_nextest_event(trimmed) {
                    Ok(ev) => ev,
                    Err(parse_err) => {
                        res.stream_valid = false;
                        res.stream_error = format!("line {line_num}: {parse_err}");
                        finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
                        return (res, Err(parse_err));
                    }
                };

                let fv = if !ev.format_version.trim().is_empty() {
                    ev.format_version.trim()
                } else if let Some(ref nx) = ev.nextest {
                    nx.format_version.trim()
                } else {
                    ""
                };
                if !fv.is_empty() {
                    if let Err(fv_err) = check_format_version(fv) {
                        res.stream_valid = false;
                        res.stream_error = format!("line {line_num}: {fv_err}");
                        finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
                        return (res, Err(fv_err));
                    }
                    if !res.format_version.is_empty() && res.format_version != fv {
                        res.stream_valid = false;
                        res.stream_error = format!(
                            "line {line_num}: conflicting format_version {:?} vs {fv:?}",
                            res.format_version
                        );
                        finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
                        let err = OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            res.stream_error.clone(),
                            false,
                        );
                        return (res, Err(err));
                    }
                    res.format_version = fv.to_string();
                }

                if let Some(p) = event_partition(&ev) {
                    observed_partitions.insert(p.to_string());
                }

                match ev.ev_type.as_str() {
                    "suite" => {
                        let mut s_name = resolve_suite_name(&ev).to_string();
                        if s_name.is_empty() {
                            if open_suites.len() == 1 {
                                s_name = open_suites.iter().next().cloned().unwrap_or_default();
                            } else if !active_suite_name.is_empty() && open_suites.is_empty() {
                                s_name = active_suite_name.clone();
                            } else if open_suites.len() > 1 {
                                res.stream_valid = false;
                                res.stream_error = format!(
                                    "line {line_num}: ambiguous suite event {:?} with {} suites open",
                                    ev.event,
                                    open_suites.len()
                                );
                                finalize_result(
                                    &mut res,
                                    &suites,
                                    &mut tests,
                                    &observed_partitions,
                                    opts,
                                );
                                let err = OathError::gate(
                                    GateStatus::PolicyViolation,
                                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                    res.stream_error.clone(),
                                    false,
                                );
                                return (res, Err(err));
                            }
                        }
                        if s_name.is_empty() {
                            s_name = "<default>".to_string();
                        }

                        let ss = suites
                            .entry(s_name.clone())
                            .or_insert_with(|| SuiteState::new(&s_name));
                        if let Some(p) = event_partition(&ev) {
                            ss.partition = p.to_string();
                        }

                        match ev.event.as_str() {
                            "started" => {
                                if ss.started {
                                    res.stream_valid = false;
                                    res.stream_error = format!(
                                        "line {line_num}: suite {s_name:?} started more than once"
                                    );
                                }
                                ss.started = true;
                                open_suites.insert(s_name.clone());
                                active_suite_name = s_name;
                                if let Some(tc) = ev.test_count {
                                    ss.has_test_count = true;
                                    ss.test_count = tc;
                                }
                            }
                            "ok" | "failed" => {
                                if !ss.started {
                                    res.stream_valid = false;
                                    if res.stream_error.is_empty() {
                                        res.stream_error = format!(
                                            "line {line_num}: suite {s_name:?} closed with {:?} without preceding started event",
                                            ev.event
                                        );
                                    }
                                }
                                open_suites.remove(&s_name);
                                if active_suite_name == s_name {
                                    active_suite_name.clear();
                                    if open_suites.len() == 1 {
                                        active_suite_name =
                                            open_suites.iter().next().cloned().unwrap_or_default();
                                    }
                                }
                                ss.terminal_count += 1;
                                ss.terminal_event = ev.event.clone();
                                if let Some(v) = ev.passed {
                                    ss.has_passed = true;
                                    ss.passed = v;
                                }
                                if let Some(v) = ev.failed {
                                    ss.has_failed = true;
                                    ss.failed = v;
                                }
                                if let Some(v) = ev.ignored {
                                    ss.has_ignored = true;
                                    ss.ignored = v;
                                }
                                if let Some(v) = ev.filtered_out {
                                    ss.has_filtered_out = true;
                                    ss.filtered_out = v;
                                }
                            }
                            other => {
                                res.stream_valid = false;
                                res.stream_error =
                                    format!("line {line_num}: unknown suite event {other:?}");
                                finalize_result(
                                    &mut res,
                                    &suites,
                                    &mut tests,
                                    &observed_partitions,
                                    opts,
                                );
                                let err = OathError::gate(
                                    GateStatus::PolicyViolation,
                                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                    res.stream_error.clone(),
                                    false,
                                );
                                return (res, Err(err));
                            }
                        }
                    }
                    "test" => {
                        if ev.name.trim().is_empty() {
                            res.stream_valid = false;
                            res.stream_error = format!("line {line_num}: test event missing name");
                            finalize_result(
                                &mut res,
                                &suites,
                                &mut tests,
                                &observed_partitions,
                                opts,
                            );
                            let err = OathError::gate(
                                GateStatus::PolicyViolation,
                                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                res.stream_error.clone(),
                                false,
                            );
                            return (res, Err(err));
                        }

                        let mut s_name = resolve_suite_name(&ev).to_string();
                        if s_name.is_empty() {
                            if open_suites.len() > 1 {
                                res.stream_valid = false;
                                res.stream_error = format!(
                                    "line {line_num}: ambiguous suite attribution for test {:?} with {} suites open",
                                    ev.name,
                                    open_suites.len()
                                );
                                finalize_result(
                                    &mut res,
                                    &suites,
                                    &mut tests,
                                    &observed_partitions,
                                    opts,
                                );
                                let err = OathError::gate(
                                    GateStatus::PolicyViolation,
                                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                    res.stream_error.clone(),
                                    false,
                                );
                                return (res, Err(err));
                            }
                            if open_suites.len() == 1 {
                                s_name = open_suites.iter().next().cloned().unwrap_or_default();
                            } else {
                                s_name = active_suite_name.clone();
                            }
                        }

                        let case_id = format_case_id(&s_name, &ev.name);
                        let ts = tests.entry(case_id.clone()).or_insert_with(|| TestState {
                            suite: s_name,
                            name: ev.name.clone(),
                            case_id,
                            ..Default::default()
                        });

                        if !ev.stdout.is_empty() {
                            append_bounded(&mut ts.diag, &ev.stdout, MAX_DIAGNOSTIC_BYTES);
                        }
                        if !ev.stderr.is_empty() {
                            append_bounded(&mut ts.diag, &ev.stderr, MAX_DIAGNOSTIC_BYTES);
                        }
                        if !ev.reason.is_empty() {
                            append_bounded(&mut ts.diag, &ev.reason, MAX_DIAGNOSTIC_BYTES);
                        }

                        let is_flaky_meta = ev.flaky.unwrap_or(false)
                            || ev.nextest.as_ref().is_some_and(|nx| nx.flaky);
                        let is_retry_meta = ev.attempt.is_some_and(|a| a > 1)
                            || ev.retries.is_some_and(|r| r > 0)
                            || is_flaky_meta
                            || ev
                                .nextest
                                .as_ref()
                                .is_some_and(|nx| nx.attempt > 1 || nx.tries > 1);
                        if is_retry_meta {
                            ts.retried = true;
                        }
                        if is_flaky_meta {
                            ts.flaky = true;
                        }

                        match ev.event.as_str() {
                            "started" => {
                                ts.started_count += 1;
                                if ts.started_count > 1 || ts.terminal_count > 0 {
                                    ts.retried = true;
                                }
                            }
                            "ok" | "failed" | "ignored" => {
                                let status = event_to_case_status(&ev.event);
                                let event_id = compute_event_id(&ts.case_id, &ev.event, trimmed);
                                ts.terminal_count += 1;
                                if status == CaseOutcomeStatus::Skip {
                                    ts.ignored = true;
                                }
                                if ts.terminal_count == 1 {
                                    ts.first_terminal = Some(status);
                                    ts.status = status;
                                    ts.first_event_id = event_id.clone();
                                    ts.event_id = event_id;
                                    if let Some(t) = ev.exec_time
                                        && t.is_finite()
                                        && t >= 0.0
                                    {
                                        ts.exec_time_sec = t;
                                    }
                                } else {
                                    if ts.first_terminal == Some(CaseOutcomeStatus::Fail)
                                        && status == CaseOutcomeStatus::Pass
                                    {
                                        ts.retried = true;
                                        ts.flaky = true;
                                    }
                                    ts.status = CaseOutcomeStatus::Duplicate;
                                    ts.event_id = event_id;
                                }
                                if is_retry_meta {
                                    if status == CaseOutcomeStatus::Pass {
                                        ts.flaky = true;
                                    }
                                    ts.status = CaseOutcomeStatus::Duplicate;
                                }
                            }
                            other => {
                                res.stream_valid = false;
                                res.stream_error =
                                    format!("line {line_num}: unknown test event {other:?}");
                                finalize_result(
                                    &mut res,
                                    &suites,
                                    &mut tests,
                                    &observed_partitions,
                                    opts,
                                );
                                let err = OathError::gate(
                                    GateStatus::PolicyViolation,
                                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                    res.stream_error.clone(),
                                    false,
                                );
                                return (res, Err(err));
                            }
                        }
                    }
                    other => {
                        res.stream_valid = false;
                        res.stream_error =
                            format!("line {line_num}: unknown nextest event type {other:?}");
                        finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
                        let err = OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            res.stream_error.clone(),
                            false,
                        );
                        return (res, Err(err));
                    }
                }
            }

            if let Err(e) = read_res {
                res.stream_valid = false;
                res.stream_error = format!("read error at line {line_num}: {e}");
                finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
                let err = OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    res.stream_error.clone(),
                    false,
                );
                return (res, Err(err));
            }
        }

        if non_empty_lines == 0 {
            res.stream_valid = false;
            res.stream_error = "empty nextest libtest-json-plus stream".to_string();
            res.zero_case_suite = true;
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_ZERO_TEST_SUITE,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }

        if !opts.allow_missing_format_version && res.format_version.is_empty() {
            res.stream_valid = false;
            res.stream_error =
                "nextest stream missing required format_version \"0.1\"".to_string();
            finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
            let err = OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }

        finalize_result(&mut res, &suites, &mut tests, &observed_partitions, opts);
        (res, Ok(()))
    }
}

/// Parses a `libtest-json-plus` 0.1 JSON-lines stream from `r`.
pub fn parse_stream<R: Read>(r: R, opts: &ParseOptions) -> (ParseResult, Result<(), OathError>) {
    Adapter::new().parse_stream(r, opts)
}

/// Verifies that `raw` is a valid `cargo-nextest` version `>= 0.9.80`.
/// Accepts formats like `"0.9.85"` or `"cargo-nextest 0.9.85 (abc123 2025-01-01)"`.
pub fn check_version(raw: &str) -> Result<(), OathError> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("empty nextest version; pinned version >= {MIN_NEXTEST_VERSION} required"),
            false,
        ));
    }
    if let Some(rest) = s.strip_prefix("cargo-nextest ") {
        s = rest.trim();
    }
    if let Some(idx) = s.find([' ', '\t', '(']) {
        s = &s[..idx];
    }
    if let Some(rest) = s.strip_prefix('v') {
        s = rest;
    }
    if let Some((core, _)) = s.split_once('+') {
        s = core;
    }
    let (core, pre_release) = match s.split_once('-') {
        Some((c, p)) => (c, p),
        None => (s, ""),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unparseable nextest semver {raw:?}"),
            false,
        ));
    }
    let major = parse_semver_part(parts[0]).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid nextest semver {raw:?}"),
            false,
        )
    })?;
    let minor = parse_semver_part(parts[1]).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid nextest semver {raw:?}"),
            false,
        )
    })?;
    let patch = parse_semver_part(parts[2]).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid nextest semver {raw:?}"),
            false,
        )
    })?;

    if (major, minor, patch) < (MIN_NEXTEST_MAJOR, MIN_NEXTEST_MINOR, MIN_NEXTEST_PATCH) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("nextest version {raw:?} is below pinned minimum {MIN_NEXTEST_VERSION}"),
            false,
        ));
    }
    if !pre_release.is_empty()
        && (major, minor, patch) == (MIN_NEXTEST_MAJOR, MIN_NEXTEST_MINOR, MIN_NEXTEST_PATCH)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("nextest prerelease {raw:?} is below pinned minimum {MIN_NEXTEST_VERSION}"),
            false,
        ));
    }
    Ok(())
}

fn parse_semver_part(p: &str) -> Result<u64, ()> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    p.parse::<u64>().map_err(|_| ())
}

/// Verifies that `format_version` matches the pinned `libtest-json-plus` version (`"0.1"`).
pub fn check_format_version(format_version: &str) -> Result<(), OathError> {
    if format_version.trim() != PINNED_FORMAT_VERSION {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "unpinned libtest-json-plus format version {format_version:?}; required {PINNED_FORMAT_VERSION:?}"
            ),
            false,
        ));
    }
    Ok(())
}

/// Strictly validates a `cargo-nextest` command line and environment (R23).
pub fn validate_invocation<S: AsRef<str>>(args: &[S], cfg: &NextestConfig) -> Result<(), OathError> {
    check_version(&cfg.nextest_version)?;
    check_format_version(&cfg.format_version)?;

    let approved_profiles: BTreeSet<&str> = cfg
        .approved_profiles
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();
    let expected_partitions: BTreeSet<&str> = cfg
        .expected_partitions
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();

    // Audit environment overrides before parsing CLI flags (P0-13).
    for (k, v) in &cfg.env {
        let upper = k.to_ascii_uppercase();
        if is_blocked_env_var(k) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("blocked dangerous environment variable {k:?} in nextest invocation"),
                false,
            ));
        }
        match upper.as_str() {
            "NEXTEST_FAIL_FAST"
            | "NEXTEST_MAX_FAIL"
            | "NEXTEST_PARTITION"
            | "NEXTEST_RUN_IGNORED" => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!("{k} environment override forbidden in nextest invocation"),
                    false,
                ));
            }
            "NEXTEST_RETRIES" => {
                if v.trim() != "0" {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ASSURANCE_DOWNGRADE,
                        format!("NEXTEST_RETRIES={v:?} forbidden; must be \"0\""),
                        false,
                    ));
                }
            }
            "NEXTEST_NO_FAIL_FAST" => {
                if v.trim() != "1" {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ASSURANCE_DOWNGRADE,
                        format!("NEXTEST_NO_FAIL_FAST={v:?} forbidden; must be \"1\""),
                        false,
                    ));
                }
            }
            "NEXTEST_CONFIG" | "NEXTEST_CONFIG_FILE"
                if cfg.protected_config_path.is_empty()
                    || clean_path(v) != clean_path(&cfg.protected_config_path) =>
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!("unapproved {k} override {v:?}"),
                    false,
                ));
            }
            _ => {}
        }
    }

    let mut saw_retries = false;
    let mut retries_value = String::new();
    let mut saw_no_fail_fast = false;
    let mut saw_ignore_default_filter = false;
    let mut saw_profile = false;
    let mut saw_config_file = false;
    let mut saw_partition = false;
    let mut saw_message_format = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_ref();
        if i == 0 && arg == "run" {
            i += 1;
            continue;
        }
        if arg == "--" {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                "extra positional arguments after -- are forbidden in cargo-nextest invocation",
                false,
            ));
        }

        if arg == "--retries" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "missing value for --retries",
                    false,
                ));
            }
            let val = args[i].as_ref().trim();
            check_retries_zero(val)?;
            saw_retries = true;
            retries_value = val.to_string();
        } else if let Some(val) = arg.strip_prefix("--retries=") {
            let val = val.trim();
            check_retries_zero(val)?;
            saw_retries = true;
            retries_value = val.to_string();
        } else if arg == "--no-fail-fast" {
            saw_no_fail_fast = true;
        } else if arg == "--ignore-default-filter" {
            saw_ignore_default_filter = true;
        } else if matches!(
            arg,
            "--workspace" | "--all-targets" | "--locked" | "--offline" | "--frozen" | "--no-capture"
        ) {
            // Allowed safe non-filtering flags.
        } else if arg == "--profile" || arg == "-P" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "missing value for --profile",
                    false,
                ));
            }
            let prof = args[i].as_ref().trim();
            if !approved_profiles.contains(prof) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!("unapproved nextest profile {prof:?}"),
                    false,
                ));
            }
            saw_profile = true;
        } else if let Some(prof) = arg
            .strip_prefix("--profile=")
            .or_else(|| arg.strip_prefix("-P").filter(|s| !s.is_empty()))
        {
            let prof = prof.trim();
            if !approved_profiles.contains(prof) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!("unapproved nextest profile {prof:?}"),
                    false,
                ));
            }
            saw_profile = true;
        } else if arg == "--config-file" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "missing value for --config-file",
                    false,
                ));
            }
            check_protected_config(args[i].as_ref(), &cfg.protected_config_path)?;
            saw_config_file = true;
        } else if let Some(val) = arg.strip_prefix("--config-file=") {
            check_protected_config(val, &cfg.protected_config_path)?;
            saw_config_file = true;
        } else if arg == "--partition" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "missing value for --partition",
                    false,
                ));
            }
            let part = args[i].as_ref().trim();
            if !expected_partitions.is_empty() && !expected_partitions.contains(part) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("unexpected nextest partition {part:?}"),
                    false,
                ));
            }
            saw_partition = true;
        } else if let Some(part) = arg.strip_prefix("--partition=") {
            let part = part.trim();
            if !expected_partitions.is_empty() && !expected_partitions.contains(part) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("unexpected nextest partition {part:?}"),
                    false,
                ));
            }
            saw_partition = true;
        } else if arg == "--message-format" {
            i += 1;
            if i >= args.len() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "missing value for --message-format",
                    false,
                ));
            }
            let mf = args[i].as_ref().trim();
            if mf != "libtest-json-plus" {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("unsupported nextest message-format {mf:?}; required libtest-json-plus"),
                    false,
                ));
            }
            saw_message_format = true;
        } else if let Some(mf) = arg.strip_prefix("--message-format=") {
            let mf = mf.trim();
            if mf != "libtest-json-plus" {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("unsupported nextest message-format {mf:?}; required libtest-json-plus"),
                    false,
                ));
            }
            saw_message_format = true;
        } else if arg == "--fail-fast" || arg == "--max-fail" || arg.starts_with("--max-fail=") {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ASSURANCE_DOWNGRADE,
                format!("nextest flag {arg:?} forbidden; --no-fail-fast is mandatory"),
                false,
            ));
        } else if arg == "-E"
            || arg.starts_with("-E")
            || arg == "--filterset"
            || arg.starts_with("--filterset=")
            || arg == "--filter-expr"
            || arg.starts_with("--filter-expr=")
            || arg == "--run-ignored"
            || arg.starts_with("--run-ignored=")
            || arg == "--skip"
            || arg.starts_with("--skip=")
            || arg == "--tool-config-file"
            || arg.starts_with("--tool-config-file=")
            || arg == "--user-config-file"
            || arg.starts_with("--user-config-file=")
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("disallowed nextest flag {arg:?}"),
                false,
            ));
        } else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("unallowlisted cargo-nextest argument {arg:?}"),
                false,
            ));
        }
        i += 1;
    }

    if !saw_retries || retries_value != "0" {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            "cargo-nextest invocation must explicitly specify --retries 0",
            false,
        ));
    }
    if !saw_no_fail_fast {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            "cargo-nextest invocation must explicitly specify --no-fail-fast",
            false,
        ));
    }
    if !saw_ignore_default_filter {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "cargo-nextest invocation must explicitly specify --ignore-default-filter (CLI filtersets intersect with default-filter)",
            false,
        ));
    }
    if !saw_message_format {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "cargo-nextest invocation must explicitly specify --message-format libtest-json-plus",
            false,
        ));
    }
    if !approved_profiles.is_empty() && !saw_profile {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            "cargo-nextest invocation must explicitly specify --profile matching ApprovedProfiles",
            false,
        ));
    }
    if cfg.require_protected_config && !saw_config_file {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CONTROL_CHANGE_UNAPPROVED,
            "cargo-nextest invocation missing required protected --config-file",
            false,
        ));
    }
    if !expected_partitions.is_empty() && !saw_partition {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "cargo-nextest invocation missing required --partition specification",
            false,
        ));
    }
    Ok(())
}

fn check_retries_zero(val: &str) -> Result<(), OathError> {
    let n: i64 = val.parse().map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid --retries value {val:?}"),
            false,
        )
    })?;
    if n < 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid --retries value {val:?}"),
            false,
        ));
    }
    if n != 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            format!("--retries {n} forbidden; retries must be 0"),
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
            format!("unexpected --config-file {actual:?}; no protected config configured"),
            false,
        ));
    }
    if clean_path(actual) != clean_path(expected) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
            format!("--config-file {actual:?} does not match protected config {expected:?}"),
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

#[derive(Debug, Default, Deserialize)]
struct NextestMeta {
    #[serde(default, rename = "crate")]
    krate: String,
    #[serde(default)]
    test_binary: String,
    #[serde(default)]
    #[allow(dead_code)]
    kind: String,
    #[serde(default)]
    format_version: String,
    #[serde(default)]
    partition: String,
    #[serde(default)]
    attempt: i64,
    #[serde(default)]
    tries: i64,
    #[serde(default)]
    flaky: bool,
}

#[derive(Debug, Default, Deserialize)]
struct RawEvent {
    #[serde(default, rename = "type")]
    ev_type: String,
    #[serde(default)]
    event: String,
    #[serde(default)]
    format_version: String,
    #[serde(default)]
    suite: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    partition: String,
    #[serde(default)]
    test_count: Option<i64>,
    #[serde(default)]
    exec_time: Option<f64>,
    #[serde(default)]
    passed: Option<i64>,
    #[serde(default)]
    failed: Option<i64>,
    #[serde(default)]
    ignored: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    measured: Option<i64>,
    #[serde(default)]
    filtered_out: Option<i64>,
    #[serde(default)]
    attempt: Option<i64>,
    #[serde(default)]
    retries: Option<i64>,
    #[serde(default)]
    flaky: Option<bool>,
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    nextest: Option<NextestMeta>,
}

#[derive(Debug, Default)]
struct SuiteState {
    #[allow(dead_code)]
    name: String,
    started: bool,
    terminal_count: usize,
    terminal_event: String,
    test_count: i64,
    has_test_count: bool,
    passed: i64,
    has_passed: bool,
    failed: i64,
    has_failed: bool,
    ignored: i64,
    has_ignored: bool,
    filtered_out: i64,
    has_filtered_out: bool,
    partition: String,
}

impl SuiteState {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            ..Default::default()
        }
    }
}

#[derive(Debug)]
struct TestState {
    suite: String,
    name: String,
    case_id: String,
    started_count: usize,
    terminal_count: usize,
    first_terminal: Option<CaseOutcomeStatus>,
    status: CaseOutcomeStatus,
    retried: bool,
    flaky: bool,
    ignored: bool,
    exec_time_sec: f64,
    first_event_id: String,
    event_id: String,
    diag: String,
}

impl Default for TestState {
    fn default() -> Self {
        Self {
            suite: String::new(),
            name: String::new(),
            case_id: String::new(),
            started_count: 0,
            terminal_count: 0,
            first_terminal: None,
            status: CaseOutcomeStatus::Incomplete,
            retried: false,
            flaky: false,
            ignored: false,
            exec_time_sec: 0.0,
            first_event_id: String::new(),
            event_id: String::new(),
            diag: String::new(),
        }
    }
}

fn decode_strict_nextest_event(line: &[u8]) -> Result<RawEvent, OathError> {
    validate_strict_json_no_case_collisions(line)?;
    validate_exact_event_keys(line)?;
    let ev: RawEvent = serde_json::from_slice(line).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid nextest JSON event: {e}"),
            false,
        )
    })?;
    if ev.ev_type.is_empty() || ev.event.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "nextest event missing required type or event field",
            false,
        ));
    }
    Ok(ev)
}

fn validate_exact_event_keys(line: &[u8]) -> Result<(), OathError> {
    let value: serde_json::Value = serde_json::from_slice(line).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "nextest event must be a JSON object",
            false,
        )
    })?;
    let Some(obj) = value.as_object() else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "nextest event must be a JSON object",
            false,
        ));
    };

    let mut seen_fold: BTreeMap<String, &str> = BTreeMap::new();
    for (k, v) in obj {
        let lk = k.to_ascii_lowercase();
        if let Some(prev) = seen_fold.insert(lk.clone(), k.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_DUPLICATE_JSON_KEY,
                format!("case-colliding JSON keys {prev:?} and {k:?}"),
                false,
            ));
        }
        if KNOWN_EVENT_KEYS.contains(&lk.as_str()) && k != &lk {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("non-exact-case JSON key {k:?}; expected {lk:?}"),
                false,
            ));
        }
        if k == "nextest" && !v.is_null() {
            let Some(meta) = v.as_object() else {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "nextest metadata field must be a JSON object",
                    false,
                ));
            };
            let mut m_fold: BTreeMap<String, &str> = BTreeMap::new();
            for mk in meta.keys() {
                let lmk = mk.to_ascii_lowercase();
                if let Some(prev) = m_fold.insert(lmk.clone(), mk.as_str()) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_DUPLICATE_JSON_KEY,
                        format!("case-colliding nextest metadata keys {prev:?} and {mk:?}"),
                        false,
                    ));
                }
                if KNOWN_NEXTEST_META_KEYS.contains(&lmk.as_str()) && mk != &lmk {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("non-exact-case nextest metadata key {mk:?}; expected {lmk:?}"),
                        false,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn event_partition(ev: &RawEvent) -> Option<&str> {
    if !ev.partition.is_empty() {
        return Some(&ev.partition);
    }
    if let Some(ref nx) = ev.nextest
        && !nx.partition.is_empty()
    {
        return Some(&nx.partition);
    }
    None
}

fn resolve_suite_name(ev: &RawEvent) -> &str {
    if !ev.suite.is_empty() {
        return &ev.suite;
    }
    if let Some(ref nx) = ev.nextest {
        if !nx.test_binary.is_empty() {
            return &nx.test_binary;
        }
        if !nx.krate.is_empty() {
            return &nx.krate;
        }
    }
    ""
}

fn event_to_case_status(event: &str) -> CaseOutcomeStatus {
    match event {
        "ok" => CaseOutcomeStatus::Pass,
        "failed" => CaseOutcomeStatus::Fail,
        "ignored" => CaseOutcomeStatus::Skip,
        _ => CaseOutcomeStatus::Incomplete,
    }
}

fn finalize_result(
    res: &mut ParseResult,
    suites: &BTreeMap<String, SuiteState>,
    tests: &mut BTreeMap<String, TestState>,
    observed_partitions: &BTreeSet<String>,
    opts: &ParseOptions,
) {
    let mut dup_set = BTreeSet::new();
    let mut retried_set = BTreeSet::new();
    let mut flaky_set = BTreeSet::new();
    let mut ignored_set = BTreeSet::new();
    let mut incomplete_set = BTreeSet::new();
    let mut observed_by_id: BTreeMap<String, ObservedCase> = BTreeMap::new();

    let mut total_terminal = 0usize;
    for (case_id, ts) in tests.iter_mut() {
        if ts.terminal_count == 0 {
            ts.status = CaseOutcomeStatus::Incomplete;
            incomplete_set.insert(case_id.clone());
        } else {
            total_terminal += 1;
        }
        if ts.retried {
            retried_set.insert(case_id.clone());
        }
        if ts.flaky {
            flaky_set.insert(case_id.clone());
        }
        if ts.ignored {
            ignored_set.insert(case_id.clone());
        }
        if ts.status == CaseOutcomeStatus::Duplicate {
            dup_set.insert(case_id.clone());
        }
        if (ts.retried || ts.flaky) && ts.status == CaseOutcomeStatus::Pass {
            ts.status = CaseOutcomeStatus::Duplicate;
            dup_set.insert(case_id.clone());
        }

        let event_id = if ts.first_event_id.is_empty() {
            ts.event_id.clone()
        } else {
            ts.first_event_id.clone()
        };
        let obs = ObservedCase {
            id: case_id.clone(),
            package: ts.suite.clone(),
            test: ts.name.clone(),
            leaf: ts.name.clone(),
            purpose: opts.purpose.clone(),
            status: ts.status,
            duration_ms: Counter((ts.exec_time_sec * 1000.0).round() as u64),
            terminal_count: Counter(ts.terminal_count as u64),
            platform: opts.platform.clone(),
            independent: opts.independent_observer,
            event_id,
            diagnostic: sanitize_diagnostic(&ts.diag),
        };
        observed_by_id.insert(case_id.clone(), obs);
    }

    res.observed_cases = observed_by_id.values().cloned().collect();

    #[derive(Default)]
    struct SuiteCounts {
        total: i64,
        passed: i64,
        failed: i64,
        ignored: i64,
    }
    let mut obs_counts: BTreeMap<&str, SuiteCounts> = BTreeMap::new();
    for ts in tests.values() {
        let sc = obs_counts.entry(ts.suite.as_str()).or_default();
        sc.total += 1;
        match ts.status {
            CaseOutcomeStatus::Pass => sc.passed += 1,
            CaseOutcomeStatus::Fail => sc.failed += 1,
            CaseOutcomeStatus::Skip => sc.ignored += 1,
            _ => {}
        }
    }

    let set_invalid = |r: &mut ParseResult, msg: String| {
        r.stream_valid = false;
        if r.stream_error.is_empty() {
            r.stream_error = msg;
        }
    };

    for (name, ss) in suites {
        if !ss.started && ss.terminal_count > 0 {
            set_invalid(
                res,
                format!("suite {name:?} emitted terminal event without preceding started event"),
            );
        }
        if ss.started && ss.terminal_count == 0 {
            set_invalid(res, format!("suite {name:?} started without terminal event"));
        }
        if ss.terminal_count > 1 {
            set_invalid(
                res,
                format!("suite {name:?} emitted {} terminal events", ss.terminal_count),
            );
        }
        if ss.has_filtered_out && ss.filtered_out > 0 {
            set_invalid(
                res,
                format!("suite {name:?} reported unexpected filtered_out={}", ss.filtered_out),
            );
        }
        let sc = obs_counts.get(name.as_str());
        let (total, passed, failed, ignored) = match sc {
            Some(c) => (c.total, c.passed, c.failed, c.ignored),
            None => (0, 0, 0, 0),
        };
        if ss.has_test_count && total != ss.test_count {
            set_invalid(
                res,
                format!(
                    "suite {name:?} declared test_count={} but observed {total} tests",
                    ss.test_count
                ),
            );
        }
        if ss.has_passed && passed != ss.passed {
            set_invalid(
                res,
                format!(
                    "suite {name:?} declared passed={} but observed {passed} passing tests",
                    ss.passed
                ),
            );
        }
        if ss.has_failed && failed != ss.failed {
            set_invalid(
                res,
                format!(
                    "suite {name:?} declared failed={} but observed {failed} failing tests",
                    ss.failed
                ),
            );
        }
        if ss.has_ignored && ignored != ss.ignored {
            set_invalid(
                res,
                format!(
                    "suite {name:?} declared ignored={} but observed {ignored} ignored tests",
                    ss.ignored
                ),
            );
        }
        if ss.terminal_event == "failed" && failed == 0 {
            set_invalid(
                res,
                format!("suite {name:?} closed with event=failed but zero failing observed tests"),
            );
        }
        if ss.terminal_event == "ok" && failed > 0 {
            set_invalid(
                res,
                format!("suite {name:?} closed with event=ok despite {failed} failing observed tests"),
            );
        }
    }

    let mut missing_suites = BTreeSet::new();
    for exp_suite in &opts.expected_suites {
        match suites.get(exp_suite) {
            Some(ss) if ss.terminal_count > 0 => {}
            _ => {
                missing_suites.insert(exp_suite.clone());
            }
        }
    }
    res.missing_suites = missing_suites.into_iter().collect();

    let mut missing_parts = BTreeSet::new();
    for exp_part in &opts.expected_partitions {
        if !observed_partitions.contains(exp_part) {
            missing_parts.insert(exp_part.clone());
        }
    }
    res.missing_partitions = missing_parts.into_iter().collect();

    res.zero_case_suite = total_terminal == 0;

    let mut missing_cases = BTreeSet::new();
    for exp in &opts.expected_cases {
        if observed_by_id.contains_key(exp) {
            continue;
        }
        if is_case_platform_exempt(exp, &opts.platform, &opts.pre_declared_platforms) {
            continue;
        }
        missing_cases.insert(exp.clone());
    }
    res.missing_cases = missing_cases.into_iter().collect();

    res.duplicate_cases = dup_set.into_iter().collect();
    res.retried_cases = retried_set.into_iter().collect();
    res.flaky_cases = flaky_set.into_iter().collect();
    res.ignored_cases = ignored_set.into_iter().collect();
    res.incomplete_cases = incomplete_set.into_iter().collect();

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
}

fn format_case_id(suite_name: &str, test_name: &str) -> String {
    let s = suite_name.trim();
    let t = test_name.trim();
    if s.is_empty() {
        t.to_string()
    } else {
        format!("{s}/{t}")
    }
}

fn compute_event_id(case_id: &str, event: &str, raw_line: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"nextest");
    h.update([0u8]);
    h.update(case_id.as_bytes());
    h.update([0u8]);
    h.update(event.as_bytes());
    h.update([0u8]);
    h.update(raw_line);
    let hex_digest = hex::encode(h.finalize());
    format!("evt-{}", &hex_digest[..24])
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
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
    use std::io::Cursor;

    fn base_config() -> NextestConfig {
        NextestConfig {
            nextest_version: "cargo-nextest 0.9.85 (abc123 2026-01-01)".to_string(),
            format_version: PINNED_FORMAT_VERSION.to_string(),
            protected_config_path: "/protected/nextest.toml".to_string(),
            require_protected_config: true,
            approved_profiles: vec!["ci".to_string()],
            expected_partitions: vec!["count:1/2".to_string()],
            env: BTreeMap::new(),
        }
    }

    fn base_args() -> Vec<&'static str> {
        vec![
            "run",
            "--retries",
            "0",
            "--no-fail-fast",
            "--ignore-default-filter",
            "--profile",
            "ci",
            "--config-file",
            "/protected/nextest.toml",
            "--partition",
            "count:1/2",
            "--message-format",
            "libtest-json-plus",
        ]
    }

    #[test]
    fn version_and_format_pinning() {
        for ok in [
            "0.9.80",
            "0.9.85",
            "cargo-nextest 0.9.91 (sha 2026-05-01)",
            "1.0.0",
        ] {
            check_version(ok).unwrap_or_else(|e| panic!("expected {ok:?} valid, got {e}"));
        }
        for bad in [
            "",
            "0.9.79",
            "cargo-nextest 0.9.72",
            "0.9.80-alpha.1",
            "0.8.99",
            "not-a-version",
            "0.9",
        ] {
            assert!(check_version(bad).is_err(), "expected {bad:?} rejected");
        }
        check_format_version("0.1").expect("0.1 should be valid");
        for bad in ["", "0.0", "0.2", "1.0", "libtest-json"] {
            assert!(
                check_format_version(bad).is_err(),
                "expected format {bad:?} rejected"
            );
        }
    }

    #[test]
    fn validate_invocation_cases() {
        validate_invocation(&base_args(), &base_config()).expect("valid invocation should pass");

        let no_ignore_default = [
            "run",
            "--retries",
            "0",
            "--no-fail-fast",
            "-E",
            "all()",
            "--profile",
            "ci",
            "--config-file",
            "/protected/nextest.toml",
            "--partition",
            "count:1/2",
        ];
        assert!(validate_invocation(&no_ignore_default, &base_config()).is_err());

        let with_retries = [
            "run",
            "--retries",
            "2",
            "--no-fail-fast",
            "--ignore-default-filter",
            "--profile",
            "ci",
            "--config-file",
            "/protected/nextest.toml",
            "--partition",
            "count:1/2",
        ];
        assert!(validate_invocation(&with_retries, &base_config()).is_err());

        let last_wins = [
            "run",
            "--retries",
            "1",
            "--retries",
            "0",
            "--no-fail-fast",
            "--ignore-default-filter",
            "--profile",
            "ci",
            "--config-file",
            "/protected/nextest.toml",
            "--partition",
            "count:1/2",
        ];
        assert!(validate_invocation(&last_wins, &base_config()).is_err());

        let missing_no_fail_fast = [
            "run",
            "--retries",
            "0",
            "--ignore-default-filter",
            "--profile",
            "ci",
            "--config-file",
            "/protected/nextest.toml",
            "--partition",
            "count:1/2",
        ];
        assert!(validate_invocation(&missing_no_fail_fast, &base_config()).is_err());

        let mut fail_fast = base_args();
        fail_fast.push("--fail-fast");
        assert!(validate_invocation(&fail_fast, &base_config()).is_err());

        let mut cfg_bad_env = base_config();
        cfg_bad_env
            .env
            .insert("NEXTEST_PROFILE".to_string(), "skip-slow".to_string());
        assert!(validate_invocation(&base_args(), &cfg_bad_env).is_err());

        let mut cfg_bad_retries_env = base_config();
        cfg_bad_retries_env
            .env
            .insert("NEXTEST_RETRIES".to_string(), "3".to_string());
        assert!(validate_invocation(&base_args(), &cfg_bad_retries_env).is_err());

        let no_cfg = [
            "run",
            "--retries",
            "0",
            "--no-fail-fast",
            "--ignore-default-filter",
            "--partition",
            "count:1/2",
        ];
        assert!(validate_invocation(&no_cfg, &base_config()).is_err());

        let no_part = [
            "run",
            "--retries",
            "0",
            "--no-fail-fast",
            "--ignore-default-filter",
            "--config-file",
            "/protected/nextest.toml",
        ];
        assert!(validate_invocation(&no_part, &base_config()).is_err());

        let mut cfg_bad_fmt = base_config();
        cfg_bad_fmt.format_version = "0.2".to_string();
        assert!(validate_invocation(&base_args(), &cfg_bad_fmt).is_err());

        let mut cfg_old_bin = base_config();
        cfg_old_bin.nextest_version = "0.9.79".to_string();
        assert!(validate_invocation(&base_args(), &cfg_old_bin).is_err());
    }

    #[test]
    fn parse_stream_clean_and_partitions() {
        let stream = [
            r#"{"type":"suite","event":"started","test_count":2,"format_version":"0.1","partition":"count:1/2","nextest":{"crate":"demo","test_binary":"demo_bin","kind":"lib"}}"#,
            r#"{"type":"test","event":"started","name":"demo::t_ok"}"#,
            r#"{"type":"test","event":"ok","name":"demo::t_ok","exec_time":0.015}"#,
            r#"{"type":"test","event":"started","name":"demo::t_ign"}"#,
            r#"{"type":"test","event":"ignored","name":"demo::t_ign"}"#,
            r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":1,"filtered_out":0}"#,
        ]
        .join("\n")
            + "\n";

        let mut claim_mappings = BTreeMap::new();
        claim_mappings.insert("demo_bin/demo::t_ok".to_string(), vec!["C1".to_string()]);
        claim_mappings.insert("demo_bin/demo::t_ign".to_string(), vec!["C2".to_string()]);

        let (res, err) = parse_stream(
            Cursor::new(stream),
            &ParseOptions {
                platform: "linux/amd64".to_string(),
                purpose: "unit".to_string(),
                independent_observer: true,
                require_format_version: true,
                expected_suites: vec!["demo_bin".to_string()],
                expected_partitions: vec!["count:1/2".to_string(), "count:2/2".to_string()],
                expected_cases: vec![
                    "demo_bin/demo::t_ok".to_string(),
                    "demo_bin/demo::t_ign".to_string(),
                ],
                claim_mappings,
                ..Default::default()
            },
        );
        err.expect("unexpected error");
        assert!(res.stream_valid && !res.zero_case_suite && res.format_version == "0.1");
        assert_eq!(res.missing_partitions, vec!["count:2/2"]);
        assert_eq!(res.ignored_cases, vec!["demo_bin/demo::t_ign"]);
        assert!(res.missing_cases.is_empty() && res.missing_suites.is_empty());
        for link in &res.case_claim_links {
            if link.claim_id == "C1" {
                assert!(link.satisfied);
            }
            if link.claim_id == "C2" {
                assert!(!link.satisfied);
            }
        }
    }

    #[test]
    fn parse_stream_hidden_retries_flaky_and_duplicates() {
        let stream = [
            r#"{"type":"suite","event":"started","test_count":3,"nextest":{"format_version":"0.1","test_binary":"bin1"}}"#,
            r#"{"type":"test","event":"started","name":"t_flaky"}"#,
            r#"{"type":"test","event":"failed","name":"t_flaky"}"#,
            r#"{"type":"test","event":"started","name":"t_flaky"}"#,
            r#"{"type":"test","event":"ok","name":"t_flaky"}"#,
            r#"{"type":"test","event":"started","name":"t_retry_meta"}"#,
            r#"{"type":"test","event":"ok","name":"t_retry_meta","attempt":2}"#,
            r#"{"type":"test","event":"started","name":"t_hung"}"#,
            r#"{"type":"suite","event":"ok","passed":2,"failed":0,"ignored":0}"#,
        ]
        .join("\n")
            + "\n";

        let (res, err) = parse_stream(
            Cursor::new(stream),
            &ParseOptions {
                platform: "linux/amd64".to_string(),
                independent_observer: true,
                ..Default::default()
            },
        );
        err.expect("unexpected error");
        for c in &res.observed_cases {
            if c.id == "bin1/t_flaky" || c.id == "bin1/t_retry_meta" {
                assert_eq!(c.status, CaseOutcomeStatus::Duplicate);
            }
            if c.id == "bin1/t_hung" {
                assert_eq!(c.status, CaseOutcomeStatus::Incomplete);
            }
        }
        assert_eq!(res.retried_cases.len(), 2);
        assert_eq!(res.flaky_cases.len(), 2);
        assert_eq!(res.incomplete_cases, vec!["bin1/t_hung"]);
    }

    #[test]
    fn parse_stream_rejects_duplicate_keys_and_unpinned_format() {
        let dup = "{\"type\":\"test\",\"event\":\"failed\",\"event\":\"ok\",\"name\":\"t1\"}\n";
        let (res, err) = parse_stream(Cursor::new(dup), &ParseOptions::default());
        let err = err.expect_err("expected duplicate key rejection");
        assert!(!res.stream_valid);
        let (_, reason, _) =
            err.gate_details(GateStatus::Failed, REASON_INVALID_SIGNATURE_OR_SCHEMA);
        assert_eq!(reason, REASON_DUPLICATE_JSON_KEY);

        let case_dup =
            "{\"type\":\"test\",\"EVENT\":\"failed\",\"event\":\"ok\",\"name\":\"t1\"}\n";
        let (res, err) = parse_stream(Cursor::new(case_dup), &ParseOptions::default());
        assert!(err.is_err() && !res.stream_valid);

        let bad_fmt =
            "{\"type\":\"suite\",\"event\":\"started\",\"format_version\":\"0.2\",\"test_count\":0}\n";
        let (res, err) = parse_stream(Cursor::new(bad_fmt), &ParseOptions::default());
        assert!(err.is_err() && !res.stream_valid);

        let empty_suite = [
            r#"{"type":"suite","event":"started","format_version":"0.1","test_count":0}"#,
            r#"{"type":"suite","event":"ok","passed":0,"failed":0,"ignored":0}"#,
        ]
        .join("\n")
            + "\n";
        let (res, err) = parse_stream(Cursor::new(empty_suite), &ParseOptions::default());
        err.expect("valid empty suite should parse");
        assert!(res.zero_case_suite);

        let unclosed = "{\"type\":\"suite\",\"event\":\"started\",\"format_version\":\"0.1\",\"test_count\":1,\"nextest\":{\"test_binary\":\"b\"}}\n{\"type\":\"test\",\"event\":\"ok\",\"name\":\"t1\"}\n";
        let (res, err) = parse_stream(Cursor::new(unclosed), &ParseOptions::default());
        err.expect("unexpected parse error");
        assert!(!res.stream_valid);
    }

    #[test]
    fn validate_invocation_strict_allowlist_and_env() {
        let extend = |extra: &[&'static str]| {
            let mut v = base_args();
            v.extend_from_slice(extra);
            v
        };
        let bad_invocations: Vec<(&str, Vec<&str>)> = vec![
            ("max_fail_space", extend(&["--max-fail", "1"])),
            ("max_fail_eq", extend(&["--max-fail=1"])),
            ("filter_short_E", extend(&["-E", "none()"])),
            ("filterset", extend(&["--filterset", "none()"])),
            ("filter_expr", extend(&["--filter-expr", "none()"])),
            ("run_ignored", extend(&["--run-ignored", "ignored-only"])),
            ("skip_flag", extend(&["--skip", "important"])),
            ("tool_config_file", extend(&["--tool-config-file", "evil:/tmp/c.toml"])),
            ("user_config_file", extend(&["--user-config-file", "/tmp/u.toml"])),
            ("package_drop", extend(&["-p", "single-crate"])),
            ("lib_drop", extend(&["--lib"])),
            ("test_drop", extend(&["--test", "only_one"])),
            ("trailing_positional", extend(&["--", "single_test"])),
            ("unknown_flag", extend(&["--mystery-flag"])),
            (
                "missing_profile",
                vec![
                    "run",
                    "--retries",
                    "0",
                    "--no-fail-fast",
                    "--ignore-default-filter",
                    "--config-file",
                    "/protected/nextest.toml",
                    "--partition",
                    "count:1/2",
                    "--message-format",
                    "libtest-json-plus",
                ],
            ),
            (
                "missing_message_format",
                vec![
                    "run",
                    "--retries",
                    "0",
                    "--no-fail-fast",
                    "--ignore-default-filter",
                    "--profile",
                    "ci",
                    "--config-file",
                    "/protected/nextest.toml",
                    "--partition",
                    "count:1/2",
                ],
            ),
        ];
        for (name, args) in bad_invocations {
            assert!(
                validate_invocation(&args, &base_config()).is_err(),
                "{name}: expected rejection"
            );
        }

        for (k, v) in [
            ("NEXTEST_FAIL_FAST", "1"),
            ("NEXTEST_MAX_FAIL", "1"),
            ("NEXTEST_PARTITION", "count:1/1"),
            ("NEXTEST_RUN_IGNORED", "ignored-only"),
            ("NEXTEST_NO_FAIL_FAST", "true"),
            ("NEXTEST_NO_FAIL_FAST", "0"),
            ("RUSTFLAGS", "-C debug-assertions=no"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cfg=skip_tests"),
            ("RUSTC_WRAPPER", "/tmp/evil"),
            ("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", "/tmp/evil"),
            ("LD_PRELOAD", "/tmp/evil.so"),
        ] {
            let mut cfg = base_config();
            cfg.env.insert(k.to_string(), v.to_string());
            assert!(
                validate_invocation(&base_args(), &cfg).is_err(),
                "expected env {k}={v} rejected"
            );
        }
        let mut ok_cfg = base_config();
        ok_cfg
            .env
            .insert("NEXTEST_NO_FAIL_FAST".to_string(), "1".to_string());
        validate_invocation(&base_args(), &ok_cfg).expect("NEXTEST_NO_FAIL_FAST=1 allowed");
    }

    #[test]
    fn parse_stream_suite_counter_reconciliation_and_p107() {
        let cases = [
            (
                "filtered_out_nonzero",
                [
                    r#"{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}"#,
                    r#"{"type":"test","event":"ok","name":"t1"}"#,
                    r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":5}"#,
                ]
                .join("\n"),
            ),
            (
                "suite_failed_no_failed_test",
                [
                    r#"{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}"#,
                    r#"{"type":"test","event":"ok","name":"t1"}"#,
                    r#"{"type":"suite","event":"failed","passed":1,"failed":9,"ignored":0,"filtered_out":0}"#,
                ]
                .join("\n"),
            ),
            (
                "test_count_mismatch",
                [
                    r#"{"type":"suite","event":"started","format_version":"0.1","test_count":10,"nextest":{"test_binary":"b"}}"#,
                    r#"{"type":"test","event":"ok","name":"t1"}"#,
                    r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}"#,
                ]
                .join("\n"),
            ),
            (
                "passed_count_mismatch",
                [
                    r#"{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}"#,
                    r#"{"type":"test","event":"failed","name":"t1"}"#,
                    r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}"#,
                ]
                .join("\n"),
            ),
            (
                "ignored_count_mismatch",
                [
                    r#"{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}"#,
                    r#"{"type":"test","event":"ignored","name":"t1"}"#,
                    r#"{"type":"suite","event":"ok","passed":0,"failed":0,"ignored":0,"filtered_out":0}"#,
                ]
                .join("\n"),
            ),
            (
                "suite_closed_without_started",
                r#"{"type":"suite","event":"ok","format_version":"0.1","passed":0,"failed":0,"ignored":0,"nextest":{"test_binary":"b"}}"#.to_string(),
            ),
        ];
        for (name, stream) in cases {
            let (res, err) = parse_stream(Cursor::new(stream), &ParseOptions::default());
            err.unwrap_or_else(|e| panic!("{name}: unexpected parse error: {e}"));
            assert!(!res.stream_valid, "{name}: expected stream_valid=false");
        }

        let no_fmt = [
            r#"{"type":"suite","event":"started","test_count":1,"nextest":{"test_binary":"b"}}"#,
            r#"{"type":"test","event":"ok","name":"t1"}"#,
            r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0}"#,
        ]
        .join("\n");
        let (res, err) = parse_stream(Cursor::new(&no_fmt), &ParseOptions::default());
        assert!(err.is_err() && !res.stream_valid);

        let (res, err) = parse_stream(
            Cursor::new(&no_fmt),
            &ParseOptions {
                allow_missing_format_version: true,
                ..Default::default()
            },
        );
        err.expect("allow_missing_format_version=true should pass");
        assert!(res.stream_valid);

        let ambig = [
            r#"{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b1"}}"#,
            r#"{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b2"}}"#,
            r#"{"type":"test","event":"ok","name":"orphan_test"}"#,
            r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"nextest":{"test_binary":"b1"}}"#,
            r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"nextest":{"test_binary":"b2"}}"#,
        ]
        .join("\n");
        let (res, err) = parse_stream(Cursor::new(ambig), &ParseOptions::default());
        assert!(err.is_err() && !res.stream_valid);
    }
}
