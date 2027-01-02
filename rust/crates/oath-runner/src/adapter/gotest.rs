//! Strict streaming parser for `go test -json` matching `internal/adapter/gotest/gotest.go`.

use crate::adapter::is_case_platform_exempt;
use oath_core::jcs::validate_strict_json_no_case_collisions;
use oath_core::types::{
    CaseClaimLink, CaseOutcomeStatus, Counter, GateStatus, OathError, ObservedCase, PlatformRule,
    REASON_INCOMPLETE_EXECUTION,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read};

const MAX_DIAGNOSTIC_BYTES: usize = 512;

/// Options controlling `go test -json` stream parsing and reconciliation.
#[derive(Debug, Clone, Default)]
pub struct GoTestParseOptions {
    pub platform: String,
    pub purpose: String,
    pub independent_observer: bool,
    pub expected_packages: Vec<String>,
    pub expected_cases: Vec<String>,
    pub pre_declared_platforms: BTreeMap<String, PlatformRule>,
    pub claim_mappings: BTreeMap<String, Vec<String>>,
}

/// Normalized per-case outcomes and integrity signals from `go test -json`.
#[derive(Debug, Clone, Default)]
pub struct GoTestParseResult {
    pub observed_cases: Vec<ObservedCase>,
    pub case_claim_links: Vec<CaseClaimLink>,
    pub build_failed_pkgs: Vec<String>,
    pub early_exit_pkgs: Vec<String>,
    pub missing_cases: Vec<String>,
    pub unmapped_claims: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub zero_case_suite: bool,
    pub stream_valid: bool,
    pub stream_error: String,
}

/// Trait implemented by Go test stream adapters (used by `Supervisor`).
pub trait GoTestAdapter: Send + Sync {
    fn parse_stream(
        &self,
        reader: &mut dyn Read,
        opts: &GoTestParseOptions,
    ) -> Result<GoTestParseResult, OathError>;
}

/// Strict streaming parser adapter for `go test -json`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Adapter;

impl Adapter {
    pub fn new() -> Self {
        Self
    }

    pub fn parse_stream(
        &self,
        reader: &mut dyn Read,
        opts: &GoTestParseOptions,
    ) -> Result<GoTestParseResult, OathError> {
        parse_stream_impl(reader, opts)
    }
}

impl GoTestAdapter for Adapter {
    fn parse_stream(
        &self,
        reader: &mut dyn Read,
        opts: &GoTestParseOptions,
    ) -> Result<GoTestParseResult, OathError> {
        parse_stream_impl(reader, opts)
    }
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct RawTestEvent {
    #[serde(rename = "Time", default)]
    time: Option<String>,
    #[serde(rename = "Action", default)]
    action: String,
    #[serde(rename = "Package", default)]
    package: String,
    #[serde(rename = "ImportPath", default)]
    import_path: String,
    #[serde(rename = "Test", default)]
    test: String,
    #[serde(rename = "Elapsed", default)]
    elapsed: Option<f64>,
    #[serde(rename = "Output", default)]
    output: String,
    #[serde(rename = "FailedBuild", default)]
    failed_build: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct TestKey {
    pkg: String,
    test: String,
}

#[derive(Debug, Default)]
struct TestState {
    started: bool,
    terminal_count: u64,
    status: Option<CaseOutcomeStatus>,
    elapsed_sec: f64,
    event_id: String,
    first_event_id: String,
    output_buf: String,
}

#[derive(Debug, Default)]
struct PkgState {
    started: bool,
    terminal_seen: bool,
    terminal_act: String,
    saw_no_tests: bool,
    saw_no_test_files: bool,
    saw_build_fail: bool,
    failed_build: String,
}

fn parse_stream_impl(
    reader: &mut dyn Read,
    opts: &GoTestParseOptions,
) -> Result<GoTestParseResult, OathError> {
    let mut res = GoTestParseResult {
        stream_valid: true,
        ..Default::default()
    };

    let mut br = BufReader::with_capacity(64 * 1024, reader);
    let mut tests: BTreeMap<TestKey, TestState> = BTreeMap::new();
    let mut pkgs: BTreeMap<String, PkgState> = BTreeMap::new();
    let mut build_failed_set: BTreeSet<String> = BTreeSet::new();
    let mut active_by_pkg: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut is_parent: BTreeSet<TestKey> = BTreeSet::new();

    let mut line_num: usize = 0;
    let mut non_empty_lines: usize = 0;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = match br.read_until(b'\n', &mut buf) {
            Ok(n) => n,
            Err(e) => {
                res.stream_valid = false;
                res.stream_error = format!("stream read error at line {}: {e}", line_num + 1);
                finalize_result(
                    &mut res,
                    &mut tests,
                    &pkgs,
                    &build_failed_set,
                    &is_parent,
                    opts,
                );
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    res.stream_error.clone(),
                    false,
                ));
            }
        };
        if n == 0 {
            break;
        }
        line_num += 1;
        let trimmed = trim_ascii_ws(&buf);
        if trimmed.is_empty() {
            continue;
        }
        non_empty_lines += 1;

        let ev = match decode_strict_event(trimmed) {
            Ok(ev) => ev,
            Err(msg) => {
                res.stream_valid = false;
                res.stream_error = format!("line {line_num}: {msg}");
                finalize_result(
                    &mut res,
                    &mut tests,
                    &pkgs,
                    &build_failed_set,
                    &is_parent,
                    opts,
                );
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    res.stream_error.clone(),
                    false,
                ));
            }
        };

        let pkg_name = if !ev.package.is_empty() {
            ev.package.as_str()
        } else {
            ev.import_path.as_str()
        };

        if !ev.failed_build.is_empty() {
            build_failed_set.insert(ev.failed_build.clone());
            if !pkg_name.is_empty() {
                let ps = pkgs.entry(pkg_name.to_string()).or_default();
                ps.saw_build_fail = true;
                ps.failed_build = ev.failed_build.clone();
                build_failed_set.insert(pkg_name.to_string());
            }
        }

        match ev.action.as_str() {
            "build-output" => {
                if !pkg_name.is_empty() {
                    pkgs.entry(pkg_name.to_string()).or_default();
                }
            }
            "build-fail" => {
                if !pkg_name.is_empty() {
                    let ps = pkgs.entry(pkg_name.to_string()).or_default();
                    ps.saw_build_fail = true;
                    build_failed_set.insert(pkg_name.to_string());
                } else {
                    build_failed_set.insert("<unknown>".to_string());
                }
            }
            "start" => {
                if !pkg_name.is_empty() {
                    pkgs.entry(pkg_name.to_string()).or_default().started = true;
                }
            }
            "run" => {
                if !pkg_name.is_empty() {
                    pkgs.entry(pkg_name.to_string()).or_default();
                }
                if !ev.test.is_empty() {
                    let key = TestKey {
                        pkg: pkg_name.to_string(),
                        test: ev.test.clone(),
                    };
                    let ts = tests.entry(key).or_default();
                    ts.started = true;
                    let active = active_by_pkg.entry(pkg_name.to_string()).or_default();
                    // Mark ancestor A as parent of B ONLY if B's "run" occurs strictly while
                    // A is active (after A's "run" and before A's terminal event) (P1-05).
                    for (idx, b) in ev.test.bytes().enumerate() {
                        if b == b'/' {
                            let ancestor = &ev.test[..idx];
                            if active.contains(ancestor) {
                                is_parent.insert(TestKey {
                                    pkg: pkg_name.to_string(),
                                    test: ancestor.to_string(),
                                });
                            }
                        }
                    }
                    if ts.terminal_count == 0 {
                        active.insert(ev.test.clone());
                    }
                }
            }
            "output" => {
                if !ev.test.is_empty() {
                    let key = TestKey {
                        pkg: pkg_name.to_string(),
                        test: ev.test.clone(),
                    };
                    let ts = tests.entry(key).or_default();
                    append_bounded(&mut ts.output_buf, &ev.output, MAX_DIAGNOSTIC_BYTES);
                } else if !pkg_name.is_empty() {
                    let ps = pkgs.entry(pkg_name.to_string()).or_default();
                    let exact_no_files = format!("?   \t{pkg_name}\t[no test files]\n");
                    if ev.output == exact_no_files {
                        ps.saw_no_test_files = true;
                        ps.saw_no_tests = true;
                    } else if ev.output.contains("[no test files]")
                        || ev.output.contains("testing: warning: no tests to run")
                    {
                        ps.saw_no_tests = true;
                    }
                }
            }
            "pass" | "fail" | "skip" => {
                if ev.test.is_empty() {
                    if !pkg_name.is_empty() {
                        let ps = pkgs.entry(pkg_name.to_string()).or_default();
                        ps.terminal_seen = true;
                        ps.terminal_act = ev.action.clone();
                    }
                } else {
                    if !pkg_name.is_empty() {
                        pkgs.entry(pkg_name.to_string()).or_default();
                    }
                    if let Some(active) = active_by_pkg.get_mut(pkg_name) {
                        active.remove(&ev.test);
                    }
                    let event_id = compute_event_id(pkg_name, &ev.test, &ev.action, trimmed);
                    let status = action_to_case_status(&ev.action);
                    let key = TestKey {
                        pkg: pkg_name.to_string(),
                        test: ev.test.clone(),
                    };
                    let ts = tests.entry(key).or_default();
                    ts.terminal_count += 1;
                    if ts.terminal_count == 1 {
                        ts.status = Some(status);
                        ts.first_event_id = event_id.clone();
                        ts.event_id = event_id;
                        if let Some(elapsed) = ev.elapsed
                            && elapsed.is_finite()
                            && elapsed >= 0.0
                        {
                            ts.elapsed_sec = elapsed;
                        }
                    } else {
                        ts.status = Some(CaseOutcomeStatus::Duplicate);
                        ts.event_id = event_id;
                    }
                }
            }
            "pause" | "cont" | "bench" => {
                if !pkg_name.is_empty() {
                    pkgs.entry(pkg_name.to_string()).or_default();
                }
            }
            other => {
                res.stream_valid = false;
                res.stream_error = format!("line {line_num}: unknown action {other:?}");
                finalize_result(
                    &mut res,
                    &mut tests,
                    &pkgs,
                    &build_failed_set,
                    &is_parent,
                    opts,
                );
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    res.stream_error.clone(),
                    false,
                ));
            }
        }
    }

    if non_empty_lines == 0 {
        res.stream_valid = false;
        res.stream_error = "empty go test -json stream".to_string();
        res.zero_case_suite = true;
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            res.stream_error.clone(),
            false,
        ));
    }

    finalize_result(
        &mut res,
        &mut tests,
        &pkgs,
        &build_failed_set,
        &is_parent,
        opts,
    );
    Ok(res)
}

fn finalize_result(
    res: &mut GoTestParseResult,
    tests: &mut BTreeMap<TestKey, TestState>,
    pkgs: &BTreeMap<String, PkgState>,
    build_failed_set: &BTreeSet<String>,
    is_parent: &BTreeSet<TestKey>,
    opts: &GoTestParseOptions,
) {
    let build_failed_pkgs: Vec<String> = build_failed_set.iter().cloned().collect();
    res.build_failed_pkgs = build_failed_pkgs.clone();

    let mut pkg_terminal_tests: HashMap<String, usize> = HashMap::new();
    let mut pkg_incomplete_tests: BTreeSet<String> = BTreeSet::new();
    let mut dup_set: BTreeSet<String> = BTreeSet::new();
    let mut observed_by_id: HashMap<String, ObservedCase> = HashMap::new();
    let mut total_terminal_tests: usize = 0;

    for (k, ts) in tests.iter_mut() {
        let status = if ts.terminal_count == 0 {
            pkg_incomplete_tests.insert(k.pkg.clone());
            CaseOutcomeStatus::Incomplete
        } else {
            *pkg_terminal_tests.entry(k.pkg.clone()).or_insert(0) += 1;
            total_terminal_tests += 1;
            ts.status.unwrap_or(CaseOutcomeStatus::Incomplete)
        };
        ts.status = Some(status);

        let case_id = format_case_id(&k.pkg, &k.test);
        if status == CaseOutcomeStatus::Duplicate {
            dup_set.insert(case_id.clone());
        }

        // Parent container tests that merely passed are omitted so leaf cases stand individually.
        // Parent tests with non-pass status are ALWAYS emitted.
        if is_parent.contains(k) && status == CaseOutcomeStatus::Pass {
            continue;
        }

        let event_id = if !ts.first_event_id.is_empty() {
            ts.first_event_id.clone()
        } else {
            ts.event_id.clone()
        };

        let obs = ObservedCase {
            id: case_id.clone(),
            package: k.pkg.clone(),
            test: k.test.clone(),
            leaf: k.test.clone(),
            purpose: opts.purpose.clone(),
            status,
            duration_ms: Counter((ts.elapsed_sec * 1000.0).round() as u64),
            terminal_count: Counter(ts.terminal_count),
            platform: opts.platform.clone(),
            independent: opts.independent_observer,
            event_id,
            diagnostic: sanitize_diagnostic(&ts.output_buf),
        };
        observed_by_id.insert(case_id, obs.clone());
        res.observed_cases.push(obs);
    }

    for pkg in &build_failed_pkgs {
        res.observed_cases.push(ObservedCase {
            id: pkg.clone(),
            package: pkg.clone(),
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

    let expected_pkg_set: BTreeSet<&str> = opts
        .expected_packages
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let mut early_exit_set: BTreeSet<String> = BTreeSet::new();
    for (pkg, ps) in pkgs {
        if build_failed_set.contains(pkg) {
            continue;
        }
        if pkg_incomplete_tests.contains(pkg) {
            early_exit_set.insert(pkg.clone());
            continue;
        }
        if ps.started && !ps.terminal_seen {
            early_exit_set.insert(pkg.clone());
            continue;
        }
        let term_count = pkg_terminal_tests.get(pkg).copied().unwrap_or(0);
        if ps.terminal_seen && ps.terminal_act == "fail" && term_count == 0 {
            early_exit_set.insert(pkg.clone());
            continue;
        }
        if ps.terminal_seen && ps.terminal_act == "skip" && term_count == 0 {
            if ps.saw_no_test_files && !expected_pkg_set.contains(pkg.as_str()) {
                continue;
            }
            if !is_case_platform_exempt(pkg, &opts.platform, &opts.pre_declared_platforms) {
                early_exit_set.insert(pkg.clone());
                let obs = ObservedCase {
                    id: pkg.clone(),
                    package: pkg.clone(),
                    test: String::new(),
                    leaf: String::new(),
                    purpose: opts.purpose.clone(),
                    status: CaseOutcomeStatus::Skip,
                    duration_ms: Counter(0),
                    terminal_count: Counter(0),
                    platform: opts.platform.clone(),
                    independent: opts.independent_observer,
                    event_id: String::new(),
                    diagnostic: "package skipped with zero tests executed".to_string(),
                };
                observed_by_id.insert(pkg.clone(), obs.clone());
                res.observed_cases.push(obs);
            }
            continue;
        }
        if ps.terminal_seen && ps.terminal_act == "pass" && term_count == 0 && !ps.saw_no_tests {
            early_exit_set.insert(pkg.clone());
        }
    }

    for exp_pkg in &opts.expected_packages {
        match pkgs.get(exp_pkg) {
            None => {
                if !build_failed_set.contains(exp_pkg) {
                    early_exit_set.insert(exp_pkg.clone());
                }
            }
            Some(ps) => {
                if !build_failed_set.contains(exp_pkg) && !ps.terminal_seen {
                    early_exit_set.insert(exp_pkg.clone());
                }
            }
        }
    }

    res.early_exit_pkgs = early_exit_set.into_iter().collect();
    res.duplicate_cases = dup_set.into_iter().collect();
    res.zero_case_suite = total_terminal_tests == 0;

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
        for (case_id, claims) in &opts.claim_mappings {
            for claim_id in claims {
                if !claim_id.is_empty() {
                    claim_cases
                        .entry(claim_id.clone())
                        .or_default()
                        .push(case_id.clone());
                }
            }
        }

        let mut claim_satisfied: HashMap<String, bool> = HashMap::with_capacity(claim_cases.len());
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
            let mut sorted_claims = claims.clone();
            sorted_claims.sort();
            for claim_id in sorted_claims {
                if claim_id.is_empty() {
                    continue;
                }
                res.case_claim_links.push(CaseClaimLink {
                    case_id: cid.clone(),
                    claim_id: claim_id.clone(),
                    event_id: obs.event_id.clone(),
                    satisfied: claim_satisfied.get(&claim_id).copied().unwrap_or(false),
                });
            }
        }
        res.unmapped_claims = unmapped_set.into_iter().collect();
    }

    res.observed_cases.sort_by(|a, b| {
        a.id.cmp(&b.id)
            .then_with(|| status_sort_key(a.status).cmp(status_sort_key(b.status)))
    });
}

fn decode_strict_event(line: &[u8]) -> Result<RawTestEvent, String> {
    // Reject exact duplicate keys, case-colliding keys, invalid UTF-8, trailing tokens,
    // and unpaired UTF-16 surrogates via strict RFC 8259 parser.
    validate_strict_json_no_case_collisions(line).map_err(|e| e.to_string())?;
    let val: serde_json::Value =
        serde_json::from_slice(line).map_err(|e| format!("invalid JSON event: {e}"))?;
    if !val.is_object() {
        return Err("expected JSON object".to_string());
    }
    let ev: RawTestEvent =
        serde_json::from_value(val).map_err(|e| format!("invalid event fields: {e}"))?;
    if let Some(ref ts) = ev.time
        && chrono::DateTime::parse_from_rfc3339(ts).is_err()
    {
        return Err(format!("invalid Time timestamp: {ts:?}"));
    }
    if ev.action.is_empty() {
        return Err("missing or empty Action field".to_string());
    }
    Ok(ev)
}

fn action_to_case_status(action: &str) -> CaseOutcomeStatus {
    match action {
        "pass" => CaseOutcomeStatus::Pass,
        "fail" => CaseOutcomeStatus::Fail,
        "skip" => CaseOutcomeStatus::Skip,
        _ => CaseOutcomeStatus::Incomplete,
    }
}

fn status_sort_key(status: CaseOutcomeStatus) -> &'static str {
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

fn format_case_id(pkg: &str, test: &str) -> String {
    if pkg.is_empty() {
        test.to_string()
    } else if test.is_empty() {
        pkg.to_string()
    } else {
        format!("{pkg}/{test}")
    }
}

fn compute_event_id(pkg: &str, test: &str, action: &str, raw_line: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(pkg.as_bytes());
    h.update([0u8]);
    h.update(test.as_bytes());
    h.update([0u8]);
    h.update(action.as_bytes());
    h.update([0u8]);
    h.update(raw_line);
    format!("evt-{}", &hex::encode(h.finalize())[..24])
}

fn append_bounded(dst: &mut String, s: &str, limit: usize) {
    if dst.len() >= limit {
        return;
    }
    let rem = limit - dst.len();
    if s.len() <= rem {
        dst.push_str(s);
    } else {
        let mut end = rem;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&s[..end]);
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

fn trim_ascii_ws(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first.is_ascii_whitespace() {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last.is_ascii_whitespace() {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn find_case<'a>(cases: &'a [ObservedCase], id: &str) -> Option<&'a ObservedCase> {
        cases.iter().find(|c| c.id == id)
    }

    #[test]
    fn test_pre_declared_platform_rule_vs_unauthorized_skip() {
        let stream = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestWinOnly"}"#,
            r#"{"Action":"output","Package":"example.com/p","Test":"TestWinOnly","Output":"--- SKIP: TestWinOnly (0.00s)\n"}"#,
            r#"{"Action":"skip","Package":"example.com/p","Test":"TestWinOnly","Elapsed":0.0}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestUnauth"}"#,
            r#"{"Action":"output","Package":"example.com/p","Test":"TestUnauth","Output":"    foo_test.go:10: linux only\n"}"#,
            r#"{"Action":"skip","Package":"example.com/p","Test":"TestUnauth","Elapsed":0.0}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.01}"#,
        ]
        .join("\n")
            + "\n";

        let rules = BTreeMap::from([(
            "example.com/p/TestWinOnly".to_string(),
            PlatformRule {
                required_platforms: Some(vec!["windows/amd64".to_string()]),
                excluded_platforms: None,
            },
        )]);

        let res = Adapter::new()
            .parse_stream(
                &mut Cursor::new(stream.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    pre_declared_platforms: rules.clone(),
                    expected_cases: vec![
                        "example.com/p/TestWinOnly".into(),
                        "example.com/p/TestUnauth".into(),
                        "example.com/p/TestWinAbsent".into(),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();

        assert_eq!(
            find_case(&res.observed_cases, "example.com/p/TestWinOnly")
                .unwrap()
                .status,
            CaseOutcomeStatus::Skip
        );
        assert_eq!(
            find_case(&res.observed_cases, "example.com/p/TestUnauth")
                .unwrap()
                .status,
            CaseOutcomeStatus::Skip
        );
        assert!(is_case_platform_exempt(
            "example.com/p/TestWinOnly",
            "linux/amd64",
            &rules
        ));
        assert!(!is_case_platform_exempt(
            "example.com/p/TestWinOnly",
            "windows/amd64",
            &rules
        ));
        assert!(!is_case_platform_exempt(
            "example.com/p/TestUnauth",
            "linux/amd64",
            &rules
        ));
        assert!(res
            .missing_cases
            .contains(&"example.com/p/TestWinAbsent".to_string()));
    }

    #[test]
    fn test_incomplete_test_on_early_exit() {
        let stream = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestAborted"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.01}"#,
        ]
        .join("\n")
            + "\n";
        let res = Adapter::new()
            .parse_stream(
                &mut Cursor::new(stream.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            find_case(&res.observed_cases, "example.com/p/TestAborted")
                .unwrap()
                .status,
            CaseOutcomeStatus::Incomplete
        );
        assert!(res.early_exit_pkgs.contains(&"example.com/p".to_string()));
        assert!(res.zero_case_suite);
    }

    #[test]
    fn test_duplicate_terminal_events() {
        let stream = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestDup"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestDup","Elapsed":0.01}"#,
            r#"{"Action":"fail","Package":"example.com/p","Test":"TestDup","Elapsed":0.02}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.03}"#,
        ]
        .join("\n")
            + "\n";
        let res = Adapter::new()
            .parse_stream(
                &mut Cursor::new(stream.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    claim_mappings: BTreeMap::from([(
                        "example.com/p/TestDup".into(),
                        vec!["CLAIM-DUP".into()],
                    )]),
                    ..Default::default()
                },
            )
            .unwrap();
        let c = find_case(&res.observed_cases, "example.com/p/TestDup").unwrap();
        assert_eq!(c.status, CaseOutcomeStatus::Duplicate);
        assert_eq!(c.terminal_count, Counter(2));
        assert!(res
            .duplicate_cases
            .contains(&"example.com/p/TestDup".to_string()));
        assert!(res.unmapped_claims.contains(&"CLAIM-DUP".to_string()));
    }

    #[test]
    fn test_malformed_and_truncated_streams() {
        let cases = [
            ("empty", ""),
            ("garbage_line", "not json at all\n"),
            ("truncated_json", r#"{"Action":"start","Package":"p""#),
            ("missing_action", "{\"Package\":\"p\"}\n"),
            (
                "duplicate_key",
                "{\"Action\":\"start\",\"Action\":\"pass\",\"Package\":\"p\"}\n",
            ),
            (
                "trailing_tokens",
                "{\"Action\":\"start\",\"Package\":\"p\"} {}\n",
            ),
            ("unknown_action", "{\"Action\":\"bogus\",\"Package\":\"p\"}\n"),
        ];
        for (name, stream) in cases {
            let err = Adapter::new().parse_stream(
                &mut Cursor::new(stream.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    ..Default::default()
                },
            );
            assert!(err.is_err(), "expected error for {name}");
        }
    }

    #[test]
    fn test_five_of_six_claim_mapping_and_multi_case_claim() {
        let stream = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBatch"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBatch/L1"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L1","Elapsed":0.01}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBatch/L2"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L2","Elapsed":0.01}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBatch/L3"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L3","Elapsed":0.01}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBatch/L4"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L4","Elapsed":0.01}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBatch/L5"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L5","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBatch","Elapsed":0.05}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.06}"#,
        ]
        .join("\n")
            + "\n";
        let mappings = BTreeMap::from([
            ("example.com/p/TestBatch/L1".into(), vec!["C1".into()]),
            ("example.com/p/TestBatch/L2".into(), vec!["C2".into()]),
            ("example.com/p/TestBatch/L3".into(), vec!["C3".into()]),
            ("example.com/p/TestBatch/L4".into(), vec!["C4".into()]),
            ("example.com/p/TestBatch/L5".into(), vec!["C5".into()]),
            ("example.com/p/TestBatch/L6".into(), vec!["C6".into()]),
        ]);
        let res = Adapter::new()
            .parse_stream(
                &mut Cursor::new(stream.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    expected_cases: mappings.keys().cloned().collect(),
                    claim_mappings: mappings,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(res.case_claim_links.len(), 5);
        assert!(res.case_claim_links.iter().all(|l| l.satisfied && !l.event_id.is_empty()));
        assert_eq!(res.unmapped_claims, vec!["C6".to_string()]);
        assert_eq!(
            res.missing_cases,
            vec!["example.com/p/TestBatch/L6".to_string()]
        );

        // Multi-case claim fails when any mapped case fails.
        let s2 = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestA"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestA","Elapsed":0.01}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestB"}"#,
            r#"{"Action":"fail","Package":"example.com/p","Test":"TestB","Elapsed":0.01}"#,
            r#"{"Action":"fail","Package":"example.com/p","Elapsed":0.02}"#,
        ]
        .join("\n")
            + "\n";
        let r2 = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s2.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    claim_mappings: BTreeMap::from([
                        ("example.com/p/TestA".into(), vec!["SHARED".into()]),
                        ("example.com/p/TestB".into(), vec!["SHARED".into()]),
                    ]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(r2.case_claim_links.len(), 2);
        assert!(r2.case_claim_links.iter().all(|l| !l.satisfied));
    }

    #[test]
    fn test_candidate_only_parent_fail_sibling_slash_and_build_output() {
        let s1 = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestA"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestA","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.01}"#,
        ]
        .join("\n")
            + "\n";
        let r1 = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s1.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: false,
                    claim_mappings: BTreeMap::from([("example.com/p/TestA".into(), vec!["C1".into()])]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!r1.case_claim_links[0].satisfied);
        assert!(!r1.observed_cases[0].independent);

        // Failing parent not masked by passing child.
        let s2 = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestParent"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestParent/child"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestParent/child","Elapsed":0.01}"#,
            r#"{"Action":"fail","Package":"example.com/p","Test":"TestParent","Elapsed":0.02}"#,
            r#"{"Action":"fail","Package":"example.com/p","Elapsed":0.03}"#,
        ]
        .join("\n")
            + "\n";
        let r2 = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s2.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            find_case(&r2.observed_cases, "example.com/p/TestParent")
                .unwrap()
                .status,
            CaseOutcomeStatus::Fail
        );
        assert_eq!(
            find_case(&r2.observed_cases, "example.com/p/TestParent/child")
                .unwrap()
                .status,
            CaseOutcomeStatus::Pass
        );

        // Sibling subtest with slash preserved.
        let s3 = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestFoo"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestFoo/a"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestFoo/a","Elapsed":0.01}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestFoo/a/b"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestFoo/a/b","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestFoo","Elapsed":0.02}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBar"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBar/a"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestBar/a/b"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBar/a/b","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBar/a","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestBar","Elapsed":0.02}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.04}"#,
        ]
        .join("\n")
            + "\n";
        let r3 = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s3.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(find_case(&r3.observed_cases, "example.com/p/TestFoo/a").is_some());
        assert!(find_case(&r3.observed_cases, "example.com/p/TestFoo/a/b").is_some());
        assert!(find_case(&r3.observed_cases, "example.com/p/TestFoo").is_none());
        assert!(find_case(&r3.observed_cases, "example.com/p/TestBar/a").is_none());
        assert!(find_case(&r3.observed_cases, "example.com/p/TestBar/a/b").is_some());

        // Non-fatal build-output warning must not mark build fail.
        let s4 = [
            r#"{"Action":"build-output","ImportPath":"example.com/warn","Output":"warning: unused\n"}"#,
            r#"{"Action":"start","Package":"example.com/warn"}"#,
            r#"{"Action":"run","Package":"example.com/warn","Test":"TestOK"}"#,
            r#"{"Action":"pass","Package":"example.com/warn","Test":"TestOK","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/warn","Elapsed":0.01}"#,
        ]
        .join("\n")
            + "\n";
        let r4 = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s4.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(r4.build_failed_pkgs.is_empty());
        assert_eq!(
            find_case(&r4.observed_cases, "example.com/warn/TestOK")
                .unwrap()
                .status,
            CaseOutcomeStatus::Pass
        );

        // Genuine build-fail / FailedBuild flagged.
        let s5 = [
            r#"{"Action":"build-fail","ImportPath":"example.com/bad"}"#,
            r#"{"Action":"fail","Package":"example.com/dep","FailedBuild":"example.com/bad","Elapsed":0.0}"#,
        ]
        .join("\n")
            + "\n";
        let r5 = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s5.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(r5.build_failed_pkgs.contains(&"example.com/bad".to_string()));
        assert!(r5.build_failed_pkgs.contains(&"example.com/dep".to_string()));
    }

    #[test]
    fn test_expected_pkg_missing_pkg_skip_fake_pass_and_testless_r2_p1_1() {
        let s1 = [
            r#"{"Action":"start","Package":"example.com/fake"}"#,
            r#"{"Action":"output","Package":"example.com/fake","Output":"PASS\n"}"#,
            r#"{"Action":"pass","Package":"example.com/fake","Elapsed":0.0}"#,
        ]
        .join("\n")
            + "\n";
        let r1 = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s1.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    expected_packages: vec!["example.com/fake".into(), "example.com/missing".into()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(r1.early_exit_pkgs.contains(&"example.com/fake".to_string()));
        assert!(r1.early_exit_pkgs.contains(&"example.com/missing".to_string()));
        assert!(r1.zero_case_suite);

        // Testless package outside expected_packages passes without spurious skip.
        let s2 = [
            r#"{"Action":"start","Package":"example.com/tested"}"#,
            r#"{"Action":"run","Package":"example.com/tested","Test":"TestOK"}"#,
            r#"{"Action":"pass","Package":"example.com/tested","Test":"TestOK","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/tested","Elapsed":0.02}"#,
            r#"{"Action":"start","Package":"example.com/notests"}"#,
            "{\"Action\":\"output\",\"Package\":\"example.com/notests\",\"Output\":\"?   \\texample.com/notests\\t[no test files]\\n\"}",
            r#"{"Action":"skip","Package":"example.com/notests","Elapsed":0}"#,
        ]
        .join("\n")
            + "\n";
        let r_ok = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s2.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    expected_packages: vec!["example.com/tested".into()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(r_ok.early_exit_pkgs.is_empty());
        assert_eq!(r_ok.observed_cases.len(), 1);

        let r_del = Adapter::new()
            .parse_stream(
                &mut Cursor::new(s2.as_bytes()),
                &GoTestParseOptions {
                    platform: "linux/amd64".into(),
                    independent_observer: true,
                    expected_packages: vec!["example.com/tested".into(), "example.com/notests".into()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!r_del.early_exit_pkgs.is_empty());
    }
}
