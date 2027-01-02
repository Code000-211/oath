//! Pinned JUnit XML fallback adapter (`docs/SPEC.md` §4, R22).
//!
//! Only explicitly pinned dialects (`ctest`, `gtest`, `standard-v1`) are accepted;
//! unknown or empty dialects fail closed. DTD/XXE declarations are rejected, reads are bounded,
//! and CTest `disabled`/`notrun` as well as GoogleTest `status="notrun" result="suppressed"`
//! (even without a `<skipped>` child element) never count as pass.

use crate::adapter::is_case_platform_exempt;
use oath_core::types::{
    CaseClaimLink, CaseOutcomeStatus, Counter, GateStatus, OathError, ObservedCase, PlatformRule,
    REASON_INCOMPLETE_EXECUTION, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_STREAM_TRUNCATED,
    REASON_ZERO_TEST_SUITE,
};
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;

/// Bounds JUnit XML input reads when `ParseOptions::max_bytes == 0`.
pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// CTest-generated JUnit XML dialect (`status="disabled"` / `status="notrun"`).
pub const DIALECT_CTEST: &str = "ctest";
/// GoogleTest-generated JUnit XML dialect (`status="notrun" result="suppressed"`).
pub const DIALECT_GTEST: &str = "gtest";
/// Strict standard JUnit v1 XML dialect.
pub const DIALECT_STANDARD_V1: &str = "standard-v1";

const MAX_XML_DEPTH: usize = 64;
const MAX_DIAGNOSTIC_BYTES: usize = 512;

/// Strictly pinned JUnit XML dialects permitted by R22.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    CTest,
    GTest,
    StandardV1,
}

impl Dialect {
    /// Parses an exact dialect identifier string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            DIALECT_CTEST => Some(Self::CTest),
            DIALECT_GTEST => Some(Self::GTest),
            DIALECT_STANDARD_V1 => Some(Self::StandardV1),
            _ => None,
        }
    }

    /// Returns the pinned string identifier for this dialect.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CTest => DIALECT_CTEST,
            Self::GTest => DIALECT_GTEST,
            Self::StandardV1 => DIALECT_STANDARD_V1,
        }
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reports whether `raw` is one of the explicitly pinned JUnit dialects.
pub fn is_valid_dialect(raw: &str) -> bool {
    Dialect::parse(raw).is_some()
}

pub use crate::adapter::is_case_platform_exempt as is_case_platform_exempt_reexport;

/// Configures pinned JUnit XML parsing and reconciliation.
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    pub dialect: String,
    pub platform: String,
    pub purpose: String,
    pub independent_observer: bool,
    pub max_bytes: usize,
    pub expected_suites: Vec<String>,
    pub expected_cases: Vec<String>,
    pub pre_declared_platforms: BTreeMap<String, PlatformRule>,
    pub claim_mappings: BTreeMap<String, Vec<String>>,
}

/// Exact per-case outcomes and integrity signals from a pinned JUnit XML report.
#[derive(Debug, Clone, Default)]
pub struct ParseResult {
    pub dialect: String,
    pub observed_cases: Vec<ObservedCase>,
    pub case_claim_links: Vec<CaseClaimLink>,
    pub missing_cases: Vec<String>,
    pub missing_suites: Vec<String>,
    pub unmapped_claims: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub suppressed_cases: Vec<String>,
    pub disabled_cases: Vec<String>,
    pub not_run_cases: Vec<String>,
    pub zero_case_suite: bool,
    pub stream_valid: bool,
    pub stream_error: String,
    pub truncated: bool,
}

/// Pinned JUnit XML parser with fail-closed dialect and XXE checks.
#[derive(Debug, Default, Clone, Copy)]
pub struct Adapter;

impl Adapter {
    /// Returns a new JUnit XML `Adapter`.
    pub fn new() -> Self {
        Self
    }

    /// Reads, validates, and parses a pinned JUnit XML report from `r`.
    pub fn parse_xml<R: Read>(
        &self,
        r: R,
        opts: &ParseOptions,
    ) -> (ParseResult, Result<(), OathError>) {
        self.parse_xml_opt(Some(r), opts)
    }

    /// Reads, validates, and parses a pinned JUnit XML report from an optional reader.
    pub fn parse_xml_opt<R: Read>(
        &self,
        r: Option<R>,
        opts: &ParseOptions,
    ) -> (ParseResult, Result<(), OathError>) {
        let mut res = ParseResult {
            dialect: opts.dialect.clone(),
            stream_valid: false,
            ..Default::default()
        };

        let Some(dialect) = Dialect::parse(&opts.dialect) else {
            let err = OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "unsupported or empty JUnit dialect {:?}; allowed: {:?}, {:?}, {:?}",
                    opts.dialect, DIALECT_CTEST, DIALECT_GTEST, DIALECT_STANDARD_V1
                ),
                false,
            );
            res.stream_error = err.to_string();
            return (res, Err(err));
        };

        let Some(reader) = r else {
            res.stream_error = "nil XML reader".to_string();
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
            res.stream_error = format!("read XML stream: {e}");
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
            res.stream_error = format!("JUnit XML exceeds max allowed size of {max_bytes} bytes");
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_STREAM_TRUNCATED,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }
        if raw.iter().all(|b| b.is_ascii_whitespace()) {
            res.stream_error = "empty JUnit XML stream".to_string();
            res.zero_case_suite = true;
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_ZERO_TEST_SUITE,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }

        if let Err(err) = reject_dtd_and_xxe(&raw) {
            res.stream_error = err.to_string();
            return (res, Err(err));
        }

        let (suites, root_meta) = match decode_suites(&raw) {
            Ok(parsed) => parsed,
            Err(msg) => {
                res.stream_error = msg.clone();
                let err = OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    msg,
                    false,
                );
                return (res, Err(err));
            }
        };

        res.stream_valid = true;
        finalize_result(&mut res, dialect, &suites, &root_meta, opts);

        if !res.stream_valid {
            let err = OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }
        (res, Ok(()))
    }
}

/// Parses a pinned JUnit XML report from `r` with strict fail-closed semantics.
pub fn parse_xml<R: Read>(r: R, opts: &ParseOptions) -> (ParseResult, Result<(), OathError>) {
    Adapter::new().parse_xml(r, opts)
}

/// Parses a pinned JUnit XML report from an optional reader (handling `None` cleanly).
pub fn parse_xml_opt<R: Read>(
    r: Option<R>,
    opts: &ParseOptions,
) -> (ParseResult, Result<(), OathError>) {
    Adapter::new().parse_xml_opt(r, opts)
}

#[derive(Debug, Default)]
struct ParsedRoot {
    has_tests: bool,
    tests: usize,
    has_fails: bool,
    fails: usize,
    has_errs: bool,
    errs: usize,
    has_disabled: bool,
    disabled: usize,
    has_skipped: bool,
    skipped: usize,
    present: bool,
}

#[derive(Debug, Default)]
struct ParsedSuite {
    name: String,
    has_tests: bool,
    tests: usize,
    has_fails: bool,
    fails: usize,
    has_errs: bool,
    errs: usize,
    has_disabled: bool,
    disabled: usize,
    has_skipped: bool,
    skipped: usize,
    cases: Vec<ParsedCase>,
}

#[derive(Debug, Default)]
struct ParsedCase {
    suite: String,
    class_name: String,
    name: String,
    status_attr: String,
    result_attr: String,
    time_sec: f64,
    has_failure: bool,
    has_error: bool,
    has_skipped: bool,
    diag: String,
    seq: usize,
}

/// Rejects `<!DOCTYPE`, `<!ENTITY`, `<!ATTLIST`, `<!ELEMENT`, `<!NOTATION` and any other
/// XML directives, as well as invalid UTF-8 or non-predefined entity references.
fn reject_dtd_and_xxe(raw: &[u8]) -> Result<(), OathError> {
    if std::str::from_utf8(raw).is_err() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid UTF-8 in JUnit XML",
            false,
        ));
    }

    // Raw scan for DTD/XXE directives that quick-xml might otherwise surface generically.
    let mut reader = Reader::from_reader(raw);
    let cfg = reader.config_mut();
    cfg.trim_text(false);
    cfg.check_end_names = true;
    cfg.check_comments = true;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::DocType(e)) => {
                let text = String::from_utf8_lossy(e.as_ref());
                let upper = text.trim_start().to_ascii_uppercase();
                let dir = if upper.starts_with("ENTITY")
                    || upper.starts_with("ATTLIST")
                    || upper.starts_with("ELEMENT")
                    || upper.starts_with("NOTATION")
                {
                    first_word(&upper)
                } else {
                    "DOCTYPE"
                };
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("disallowed XML DTD/XXE directive {dir:?}"),
                    false,
                ));
            }
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for attr in e.attributes() {
                    let attr = attr.map_err(|err| {
                        OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!("invalid or disallowed XML token: {err}"),
                            false,
                        )
                    })?;
                    attr.unescape_value().map_err(|err| {
                        OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!("invalid or disallowed XML entity in attribute: {err}"),
                            false,
                        )
                    })?;
                }
            }
            Ok(Event::Text(e)) => {
                e.unescape().map_err(|err| {
                    OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("invalid or disallowed XML entity in text: {err}"),
                        false,
                    )
                })?;
            }
            Ok(Event::Decl(_))
            | Ok(Event::End(_))
            | Ok(Event::CData(_))
            | Ok(Event::Comment(_))
            | Ok(Event::PI(_)) => {}
            Err(err) => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("invalid or disallowed XML token: {err}"),
                    false,
                ));
            }
        }
        buf.clear();
    }

    // Secondary check: ensure no stray <!ENTITY / <!ATTLIST / <!ELEMENT / <!NOTATION directive
    // slipped past outside comments/CDATA.
    if let Some(dir) = find_disallowed_directive_outside_text(raw) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("disallowed XML DTD/XXE directive {dir:?}"),
            false,
        ));
    }

    Ok(())
}

fn find_disallowed_directive_outside_text(raw: &[u8]) -> Option<String> {
    let mut i = 0;
    while i + 2 < raw.len() {
        if raw[i] == b'<' && raw[i + 1] == b'!' {
            if raw[i + 2..].starts_with(b"--") {
                if let Some(end) = find_subslice(&raw[i + 4..], b"-->") {
                    i += 4 + end + 3;
                    continue;
                }
                return None;
            }
            if raw[i + 2..].starts_with(b"[CDATA[") {
                if let Some(end) = find_subslice(&raw[i + 9..], b"]]>") {
                    i += 9 + end + 3;
                    continue;
                }
                return None;
            }
            let rest = &raw[i + 2..];
            let word_end = rest
                .iter()
                .position(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'[' | b'>'))
                .unwrap_or(rest.len());
            let word = String::from_utf8_lossy(&rest[..word_end]).to_ascii_uppercase();
            return Some(word);
        }
        i += 1;
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn first_word(s: &str) -> &str {
    s.find([' ', '\t', '\r', '\n', '['])
        .map_or(s, |idx| &s[..idx])
}

fn validate_and_collect_attrs(
    elem: &str,
    start: &BytesStart<'_>,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut seen_full = BTreeSet::new();
    let mut seen_local = BTreeSet::new();

    for attr_res in start.attributes() {
        let attr = attr_res.map_err(|e| format!("invalid XML attribute on <{elem}>: {e}"))?;
        let key_bytes = attr.key.as_ref();
        let full_key = std::str::from_utf8(key_bytes)
            .map_err(|_| format!("invalid UTF-8 attribute name on <{elem}>"))?;
        let (space, local) = match full_key.split_once(':') {
            Some((prefix, local)) => (prefix, local),
            None => ("", full_key),
        };
        if (!space.is_empty() && space != "xml") || full_key == "xmlns" {
            return Err(format!(
                "unexpected XML attribute namespace {space:?} on <{elem}> attribute {local:?}"
            ));
        }
        if !seen_full.insert(full_key.to_string()) || !seen_local.insert(local.to_string()) {
            return Err(format!("duplicate XML attribute {local:?} on <{elem}>"));
        }
        let val = attr
            .unescape_value()
            .map_err(|e| format!("invalid XML attribute value on <{elem}> attribute {local:?}: {e}"))?
            .into_owned();
        out.push((local.to_string(), val));
    }
    Ok(out)
}

struct DecodeState {
    suites: Vec<ParsedSuite>,
    root_meta: ParsedRoot,
    root_seen: bool,
    root_closed: bool,
    root_name: String,
    depth: usize,
    suite_stack: Vec<ParsedSuite>,
    cur_case: Option<ParsedCase>,
    in_diag_elem: &'static str,
    case_seq: usize,
    in_test_suites: bool,
}

impl DecodeState {
    fn new() -> Self {
        Self {
            suites: Vec::new(),
            root_meta: ParsedRoot::default(),
            root_seen: false,
            root_closed: false,
            root_name: String::new(),
            depth: 0,
            suite_stack: Vec::new(),
            cur_case: None,
            in_diag_elem: "",
            case_seq: 0,
            in_test_suites: false,
        }
    }

    fn handle_start(&mut self, start: &BytesStart<'_>) -> Result<(), String> {
        let name_bytes = start.name();
        let full_name = std::str::from_utf8(name_bytes.as_ref())
            .map_err(|_| "invalid UTF-8 XML element name".to_string())?;
        if self.root_closed {
            return Err(format!(
                "unexpected trailing element <{full_name}> after closing </{}>",
                self.root_name
            ));
        }
        if let Some((ns, local)) = full_name.split_once(':') {
            return Err(format!(
                "unexpected XML element namespace {ns:?} on <{local}>"
            ));
        }
        let attrs = validate_and_collect_attrs(full_name, start)?;
        self.depth += 1;
        if self.depth > MAX_XML_DEPTH {
            return Err(format!("XML nesting depth exceeds limit {MAX_XML_DEPTH}"));
        }

        if !self.root_seen {
            self.root_seen = true;
            self.root_name = full_name.to_string();
            if full_name != "testsuites" && full_name != "testsuite" {
                return Err(format!("unexpected JUnit root element {full_name:?}"));
            }
            if full_name == "testsuites" {
                self.in_test_suites = true;
                self.root_meta.present = true;
                for (k, v) in attrs {
                    match k.as_str() {
                        "tests" => {
                            self.root_meta.tests = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuites tests attribute {v:?}: {e}"))?;
                            self.root_meta.has_tests = true;
                        }
                        "failures" => {
                            self.root_meta.fails = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuites failures attribute {v:?}: {e}"))?;
                            self.root_meta.has_fails = true;
                        }
                        "errors" => {
                            self.root_meta.errs = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuites errors attribute {v:?}: {e}"))?;
                            self.root_meta.has_errs = true;
                        }
                        "disabled" => {
                            self.root_meta.disabled = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuites disabled attribute {v:?}: {e}"))?;
                            self.root_meta.has_disabled = true;
                        }
                        "skipped" => {
                            self.root_meta.skipped = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuites skipped attribute {v:?}: {e}"))?;
                            self.root_meta.has_skipped = true;
                        }
                        _ => {}
                    }
                }
                return Ok(());
            }
        }

        match full_name {
            "testsuite" => {
                if self.cur_case.is_some() {
                    return Err("unexpected <testsuite> inside <testcase>".to_string());
                }
                let mut s = ParsedSuite::default();
                for (k, v) in attrs {
                    match k.as_str() {
                        "name" => s.name = v,
                        "tests" => {
                            s.tests = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuite tests attribute {v:?}: {e}"))?;
                            s.has_tests = true;
                        }
                        "failures" => {
                            s.fails = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuite failures attribute {v:?}: {e}"))?;
                            s.has_fails = true;
                        }
                        "errors" => {
                            s.errs = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuite errors attribute {v:?}: {e}"))?;
                            s.has_errs = true;
                        }
                        "disabled" => {
                            s.disabled = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuite disabled attribute {v:?}: {e}"))?;
                            s.has_disabled = true;
                        }
                        "skipped" => {
                            s.skipped = parse_non_neg_int(&v)
                                .map_err(|e| format!("invalid testsuite skipped attribute {v:?}: {e}"))?;
                            s.has_skipped = true;
                        }
                        _ => {}
                    }
                }
                self.suite_stack.push(s);
            }
            "testcase" => {
                let Some(cur_suite) = self.suite_stack.last() else {
                    return Err("<testcase> encountered outside <testsuite>".to_string());
                };
                if self.cur_case.is_some() {
                    return Err("nested <testcase> element is invalid".to_string());
                }
                self.case_seq += 1;
                let mut tc = ParsedCase {
                    suite: cur_suite.name.clone(),
                    seq: self.case_seq,
                    ..Default::default()
                };
                for (k, v) in attrs {
                    match k.as_str() {
                        "name" => tc.name = v,
                        "classname" => tc.class_name = v,
                        "status" => tc.status_attr = v,
                        "result" => tc.result_attr = v,
                        "time" if !v.trim().is_empty() => {
                            let f: f64 = v
                                .trim()
                                .parse()
                                .map_err(|_| format!("invalid testcase time attribute {v:?}"))?;
                            if !f.is_finite() || f < 0.0 {
                                return Err(format!("invalid testcase time attribute {v:?}"));
                            }
                            tc.time_sec = f;
                        }
                        _ => {}
                    }
                }
                if tc.name.trim().is_empty() {
                    return Err("<testcase> missing required non-empty name attribute".to_string());
                }
                self.cur_case = Some(tc);
            }
            "failure" => {
                if let Some(ref mut tc) = self.cur_case {
                    tc.has_failure = true;
                    self.in_diag_elem = "failure";
                    append_attr_diag(&mut tc.diag, &attrs);
                }
            }
            "error" => {
                if let Some(ref mut tc) = self.cur_case {
                    tc.has_error = true;
                    self.in_diag_elem = "error";
                    append_attr_diag(&mut tc.diag, &attrs);
                }
            }
            "skipped" => {
                if let Some(ref mut tc) = self.cur_case {
                    tc.has_skipped = true;
                    self.in_diag_elem = "skipped";
                    append_attr_diag(&mut tc.diag, &attrs);
                }
            }
            _ => {
                if self.suite_stack.is_empty() && !self.in_test_suites {
                    return Err(format!("unexpected element {full_name:?} outside root"));
                }
            }
        }
        Ok(())
    }

    fn handle_end(&mut self, name: &str) -> Result<(), String> {
        if self.depth == 0 {
            return Err(format!("unbalanced closing tag </{name}>"));
        }
        self.depth -= 1;
        match name {
            "failure" | "error" | "skipped" => {
                if self.in_diag_elem == name {
                    self.in_diag_elem = "";
                }
            }
            "testcase" => {
                let Some(tc) = self.cur_case.take() else {
                    return Err("unbalanced </testcase>".to_string());
                };
                let Some(cur_suite) = self.suite_stack.last_mut() else {
                    return Err("unbalanced </testcase>".to_string());
                };
                cur_suite.cases.push(tc);
            }
            "testsuite" => {
                let Some(s) = self.suite_stack.pop() else {
                    return Err("unbalanced </testsuite>".to_string());
                };
                self.suites.push(s);
            }
            _ => {}
        }
        if self.depth == 0 && self.root_seen {
            self.root_closed = true;
        }
        Ok(())
    }

    fn handle_text(&mut self, text: &str) -> Result<(), String> {
        if (self.root_closed || !self.root_seen) && !text.trim().is_empty() {
            return Err("unexpected character data outside root element".to_string());
        }
        if !self.in_diag_elem.is_empty()
            && let Some(ref mut tc) = self.cur_case
        {
            append_bounded(&mut tc.diag, text, MAX_DIAGNOSTIC_BYTES);
        }
        Ok(())
    }
}

fn decode_suites(raw: &[u8]) -> Result<(Vec<ParsedSuite>, ParsedRoot), String> {
    let mut reader = Reader::from_reader(raw);
    let cfg = reader.config_mut();
    cfg.trim_text(false);
    cfg.check_end_names = true;
    cfg.check_comments = true;

    let mut state = DecodeState::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) => state.handle_start(&e)?,
            Ok(Event::Empty(e)) => {
                let name = std::str::from_utf8(e.name().as_ref())
                    .map_err(|_| "invalid UTF-8 XML element name".to_string())?
                    .to_string();
                state.handle_start(&e)?;
                state.handle_end(&name)?;
            }
            Ok(Event::End(e)) => {
                let qname = e.name();
                let name = std::str::from_utf8(qname.as_ref())
                    .map_err(|_| "invalid UTF-8 XML element name".to_string())?;
                state.handle_end(name)?;
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| format!("malformed or truncated XML: {err}"))?;
                state.handle_text(&text)?;
            }
            Ok(Event::CData(e)) => {
                let text = std::str::from_utf8(e.as_ref())
                    .map_err(|_| "invalid UTF-8 in CDATA section".to_string())?;
                state.handle_text(text)?;
            }
            Ok(Event::DocType(_)) => {
                return Err("disallowed XML directive in JUnit report".to_string());
            }
            Ok(Event::Decl(_)) | Ok(Event::Comment(_)) | Ok(Event::PI(_)) => {}
            Err(err) => return Err(format!("malformed or truncated XML: {err}")),
        }
        buf.clear();
    }

    if !state.root_seen
        || !state.root_closed
        || state.depth != 0
        || state.cur_case.is_some()
        || !state.suite_stack.is_empty()
    {
        return Err(format!(
            "incomplete or unclosed JUnit XML document (root={:?}, depth={})",
            state.root_name, state.depth
        ));
    }
    Ok((state.suites, state.root_meta))
}

fn append_attr_diag(diag: &mut String, attrs: &[(String, String)]) {
    for (k, v) in attrs {
        if k == "message" && !v.trim().is_empty() {
            if !diag.is_empty() {
                append_bounded(diag, "; ", MAX_DIAGNOSTIC_BYTES);
            }
            append_bounded(diag, v, MAX_DIAGNOSTIC_BYTES);
        }
    }
}

fn parse_non_neg_int(s: &str) -> Result<usize, &'static str> {
    let s = s.trim();
    if s.is_empty() || s.starts_with('+') || s.starts_with('-') {
        return Err("must be non-negative integer");
    }
    s.parse::<usize>()
        .map_err(|_| "must be non-negative integer")
}

fn classify_case(dialect: Dialect, tc: &ParsedCase) -> (CaseOutcomeStatus, bool, bool, bool) {
    let st = tc.status_attr.trim().to_ascii_lowercase();
    let rs = tc.result_attr.trim().to_ascii_lowercase();

    // Child failure/error always marks failure regardless of attribute status.
    if tc.has_failure || tc.has_error {
        return (
            CaseOutcomeStatus::Fail,
            rs == "suppressed",
            st == "disabled",
            st == "notrun",
        );
    }

    // Suppressed tests NEVER count as pass across ANY dialect (P1-06).
    if rs == "suppressed" {
        return (
            CaseOutcomeStatus::Skip,
            true,
            st == "disabled",
            st == "notrun",
        );
    }

    match dialect {
        Dialect::CTest => match st.as_str() {
            "disabled" => return (CaseOutcomeStatus::Skip, false, true, false),
            "notrun" => return (CaseOutcomeStatus::Incomplete, false, false, true),
            "fail" | "failed" => return (CaseOutcomeStatus::Fail, false, false, false),
            "" | "run" => {}
            _ => return (CaseOutcomeStatus::Incomplete, false, false, false),
        },
        Dialect::GTest => {
            if st == "disabled" {
                return (CaseOutcomeStatus::Skip, false, true, false);
            }
            if st == "notrun" {
                return (CaseOutcomeStatus::Incomplete, false, false, true);
            }
            if matches!(rs.as_str(), "fail" | "failed") || matches!(st.as_str(), "fail" | "failed") {
                return (CaseOutcomeStatus::Fail, false, false, false);
            }
            if !st.is_empty() && st != "run" {
                return (CaseOutcomeStatus::Incomplete, false, false, false);
            }
            if !rs.is_empty() && rs != "completed" {
                return (CaseOutcomeStatus::Incomplete, false, false, false);
            }
        }
        Dialect::StandardV1 => match st.as_str() {
            "disabled" => return (CaseOutcomeStatus::Skip, false, true, false),
            "notrun" => return (CaseOutcomeStatus::Incomplete, false, false, true),
            "fail" | "failed" => return (CaseOutcomeStatus::Fail, false, false, false),
            "" | "run" => {}
            _ => return (CaseOutcomeStatus::Incomplete, false, false, false),
        },
    }

    if tc.has_skipped {
        (CaseOutcomeStatus::Skip, false, false, false)
    } else {
        (CaseOutcomeStatus::Pass, false, false, false)
    }
}

fn finalize_result(
    res: &mut ParseResult,
    dialect: Dialect,
    suites: &[ParsedSuite],
    root_meta: &ParsedRoot,
    opts: &ParseOptions,
) {
    #[derive(PartialEq, Eq)]
    struct CaseTuple<'a> {
        suite: &'a str,
        class_name: &'a str,
        name: &'a str,
    }

    let mut seen_suites: BTreeMap<&str, usize> = BTreeMap::new();
    let mut seen_count: BTreeMap<String, u64> = BTreeMap::new();
    let mut seen_tuple_by_id: BTreeMap<String, CaseTuple<'_>> = BTreeMap::new();
    let mut observed_by_id: BTreeMap<String, ObservedCase> = BTreeMap::new();

    let mut dup_set = BTreeSet::new();
    let mut suppressed_set = BTreeSet::new();
    let mut disabled_set = BTreeSet::new();
    let mut not_run_set = BTreeSet::new();
    let mut total_cases = 0usize;
    let mut total_fail_or_err = 0usize;
    let mut total_disabled = 0usize;
    let mut total_skipped_elem = 0usize;
    let mut total_skip_status = 0usize;

    let set_stream_invalid = |r: &mut ParseResult, msg: String| {
        if r.stream_valid {
            r.stream_valid = false;
            r.stream_error = msg;
        }
    };

    for s in suites {
        if !s.name.is_empty() {
            *seen_suites.entry(s.name.as_str()).or_insert(0) += s.cases.len();
        }
        if s.has_tests && s.tests != s.cases.len() {
            set_stream_invalid(
                res,
                format!(
                    "suite {:?} declares tests={} but contains {} <testcase> elements",
                    s.name,
                    s.tests,
                    s.cases.len()
                ),
            );
        }
        let mut suite_fail_or_err = 0usize;
        let mut suite_disabled = 0usize;
        let mut suite_skipped_elem = 0usize;
        let mut suite_skip_status = 0usize;

        for tc in &s.cases {
            total_cases += 1;
            let case_id = format_case_id(&tc.suite, &tc.class_name, &tc.name);
            let tuple = CaseTuple {
                suite: tc.suite.trim(),
                class_name: tc.class_name.trim(),
                name: tc.name.trim(),
            };
            if let Some(prev_tuple) = seen_tuple_by_id.get(&case_id) {
                if prev_tuple != &tuple {
                    set_stream_invalid(
                        res,
                        format!(
                            "case ID collision on {:?} between ({:?},{:?},{:?}) and ({:?},{:?},{:?})",
                            case_id,
                            prev_tuple.suite,
                            prev_tuple.class_name,
                            prev_tuple.name,
                            tuple.suite,
                            tuple.class_name,
                            tuple.name
                        ),
                    );
                }
            } else {
                seen_tuple_by_id.insert(case_id.clone(), tuple);
            }

            let (status, suppressed, disabled, not_run) = classify_case(dialect, tc);
            if status == CaseOutcomeStatus::Fail {
                suite_fail_or_err += 1;
                total_fail_or_err += 1;
            }
            if suppressed {
                suppressed_set.insert(case_id.clone());
            }
            if disabled {
                disabled_set.insert(case_id.clone());
                suite_disabled += 1;
                total_disabled += 1;
            } else if suppressed && dialect == Dialect::GTest {
                suite_disabled += 1;
                total_disabled += 1;
            }
            if tc.has_skipped {
                suite_skipped_elem += 1;
                total_skipped_elem += 1;
            }
            if status == CaseOutcomeStatus::Skip {
                suite_skip_status += 1;
                total_skip_status += 1;
            }
            if not_run {
                not_run_set.insert(case_id.clone());
            }

            let count = {
                let entry = seen_count.entry(case_id.clone()).or_insert(0);
                *entry += 1;
                *entry
            };
            let event_id = compute_event_id(&case_id, status, tc.seq);
            let mut diag = sanitize_diagnostic(&tc.diag);
            if suppressed && !diag.to_ascii_lowercase().contains("suppressed") {
                if diag.is_empty() {
                    diag = "suppressed".to_string();
                } else {
                    diag = format!("suppressed: {diag}");
                }
            }

            if count > 1 {
                dup_set.insert(case_id.clone());
                if let Some(prev) = observed_by_id.get_mut(&case_id) {
                    prev.status = CaseOutcomeStatus::Duplicate;
                    prev.terminal_count = Counter(count);
                    prev.event_id = event_id;
                    if !diag.is_empty() {
                        prev.diagnostic = diag;
                    }
                }
                continue;
            }

            observed_by_id.insert(
                case_id.clone(),
                ObservedCase {
                    id: case_id,
                    package: tc.suite.clone(),
                    test: tc.class_name.clone(),
                    leaf: tc.name.clone(),
                    purpose: opts.purpose.clone(),
                    status,
                    duration_ms: Counter((tc.time_sec * 1000.0).round() as u64),
                    terminal_count: Counter(1),
                    platform: opts.platform.clone(),
                    independent: opts.independent_observer,
                    event_id,
                    diagnostic: diag,
                },
            );
        }

        if (s.has_fails || s.has_errs) && suite_fail_or_err != s.fails + s.errs {
            set_stream_invalid(
                res,
                format!(
                    "suite {:?} declares failures={} errors={} (sum={}) but observed {} failing <testcase> elements",
                    s.name,
                    s.fails,
                    s.errs,
                    s.fails + s.errs,
                    suite_fail_or_err
                ),
            );
        }
        if s.has_disabled && suite_disabled != s.disabled {
            set_stream_invalid(
                res,
                format!(
                    "suite {:?} declares disabled={} but observed {} disabled <testcase> elements",
                    s.name, s.disabled, suite_disabled
                ),
            );
        }
        if s.has_skipped && suite_skipped_elem != s.skipped && suite_skip_status != s.skipped {
            set_stream_invalid(
                res,
                format!(
                    "suite {:?} declares skipped={} but observed {} <skipped> elements ({} skip-status cases)",
                    s.name, s.skipped, suite_skipped_elem, suite_skip_status
                ),
            );
        }
    }

    if root_meta.present {
        if root_meta.has_tests && total_cases != root_meta.tests {
            set_stream_invalid(
                res,
                format!(
                    "<testsuites> declares tests={} but contains {} <testcase> elements",
                    root_meta.tests, total_cases
                ),
            );
        }
        if (root_meta.has_fails || root_meta.has_errs)
            && total_fail_or_err != root_meta.fails + root_meta.errs
        {
            set_stream_invalid(
                res,
                format!(
                    "<testsuites> declares failures={} errors={} (sum={}) but observed {} failing <testcase> elements",
                    root_meta.fails,
                    root_meta.errs,
                    root_meta.fails + root_meta.errs,
                    total_fail_or_err
                ),
            );
        }
        if root_meta.has_disabled && total_disabled != root_meta.disabled {
            set_stream_invalid(
                res,
                format!(
                    "<testsuites> declares disabled={} but observed {} disabled <testcase> elements",
                    root_meta.disabled, total_disabled
                ),
            );
        }
        if root_meta.has_skipped
            && total_skipped_elem != root_meta.skipped
            && total_skip_status != root_meta.skipped
        {
            set_stream_invalid(
                res,
                format!(
                    "<testsuites> declares skipped={} but observed {} <skipped> elements ({} skip-status cases)",
                    root_meta.skipped, total_skipped_elem, total_skip_status
                ),
            );
        }
    }

    res.zero_case_suite = total_cases == 0;

    let mut missing_suite_set = BTreeSet::new();
    for exp_suite in &opts.expected_suites {
        match seen_suites.get(exp_suite.as_str()).copied() {
            Some(0) => {
                missing_suite_set.insert(exp_suite.clone());
                res.zero_case_suite = true;
            }
            None => {
                missing_suite_set.insert(exp_suite.clone());
            }
            Some(_) => {}
        }
    }
    res.missing_suites = missing_suite_set.into_iter().collect();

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

    res.duplicate_cases = dup_set.into_iter().collect();
    res.suppressed_cases = suppressed_set.into_iter().collect();
    res.disabled_cases = disabled_set.into_iter().collect();
    res.not_run_cases = not_run_set.into_iter().collect();

    // BTreeMap iteration is already sorted by case ID.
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
}

fn escape_case_id_segment(s: &str) -> String {
    s.replace('%', "%25").replace('/', "%2F")
}

fn format_case_id(suite: &str, class_name: &str, name: &str) -> String {
    let mut parts = Vec::with_capacity(3);
    let s = suite.trim();
    if !s.is_empty() {
        parts.push(escape_case_id_segment(s));
    }
    let c = class_name.trim();
    if !c.is_empty() {
        parts.push(escape_case_id_segment(c));
    }
    parts.push(escape_case_id_segment(name.trim()));
    parts.join("/")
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

fn compute_event_id(case_id: &str, status: CaseOutcomeStatus, seq: usize) -> String {
    let mut h = Sha256::new();
    h.update(b"junit");
    h.update([0u8]);
    h.update(case_id.as_bytes());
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

    fn case_by_id<'a>(res: &'a ParseResult, id: &str) -> &'a ObservedCase {
        res.observed_cases
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("expected case {id:?} not found in {:?}", res.observed_cases))
    }

    #[test]
    fn unknown_and_empty_dialect_fail_closed() {
        let xml = r#"<testsuite name="s" tests="1"><testcase classname="c" name="t1"/></testsuite>"#;
        for dialect in ["", "junit4", "maven", "surefire", "CTEST"] {
            let (res, err) = parse_xml(
                Cursor::new(xml),
                &ParseOptions {
                    dialect: dialect.to_string(),
                    ..Default::default()
                },
            );
            let err = err.expect_err("expected error for invalid dialect");
            let (status, reason, _) =
                err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
            assert_eq!(status, GateStatus::PolicyViolation, "dialect {dialect:?}");
            assert_eq!(
                reason, REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "dialect {dialect:?}"
            );
            assert!(!res.stream_valid, "dialect {dialect:?}");
        }
    }

    #[test]
    fn ctest_disabled_and_notrun_never_pass() {
        let doc = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="ctest_suite" tests="4" failures="1" errors="0">
  <testcase classname="math" name="add_ok" status="run" time="0.012"/>
  <testcase classname="math" name="disabled_test" status="disabled" time="0"/>
  <testcase classname="math" name="notrun_test" status="notrun" time="0"/>
  <testcase classname="math" name="fail_test" status="run" time="0.005">
    <failure message="assertion failed">1 != 2</failure>
  </testcase>
</testsuite>"#;

        let (res, err) = parse_xml(
            Cursor::new(doc),
            &ParseOptions {
                dialect: DIALECT_CTEST.to_string(),
                platform: "linux/amd64".to_string(),
                purpose: "unit".to_string(),
                independent_observer: true,
                expected_cases: vec![
                    "ctest_suite/math/add_ok".to_string(),
                    "ctest_suite/math/disabled_test".to_string(),
                    "ctest_suite/math/notrun_test".to_string(),
                    "ctest_suite/math/fail_test".to_string(),
                ],
                ..Default::default()
            },
        );
        err.expect("unexpected error");
        assert!(res.stream_valid && !res.zero_case_suite);
        assert_eq!(
            case_by_id(&res, "ctest_suite/math/add_ok").status,
            CaseOutcomeStatus::Pass
        );
        assert_eq!(
            case_by_id(&res, "ctest_suite/math/disabled_test").status,
            CaseOutcomeStatus::Skip
        );
        assert_eq!(
            case_by_id(&res, "ctest_suite/math/notrun_test").status,
            CaseOutcomeStatus::Incomplete
        );
        assert_eq!(
            case_by_id(&res, "ctest_suite/math/fail_test").status,
            CaseOutcomeStatus::Fail
        );
        assert_eq!(res.disabled_cases, vec!["ctest_suite/math/disabled_test"]);
        assert_eq!(res.not_run_cases, vec!["ctest_suite/math/notrun_test"]);
    }

    #[test]
    fn gtest_suppressed_without_skipped_child_never_passes() {
        let doc = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="4" failures="0" name="AllTests">
  <testsuite name="FooTest" tests="4" failures="0" errors="0">
    <testcase name="RunsClean" status="run" result="completed" time="0.001" classname="FooTest"/>
    <testcase name="SuppressedCase" status="notrun" result="suppressed" time="0" classname="FooTest"/>
    <testcase name="NotRunOther" status="notrun" result="completed" time="0" classname="FooTest"/>
    <testcase name="UnknownStatus" status="deferred" result="completed" time="0" classname="FooTest"/>
  </testsuite>
</testsuites>"#;

        let (res, err) = parse_xml(
            Cursor::new(doc),
            &ParseOptions {
                dialect: DIALECT_GTEST.to_string(),
                platform: "linux/amd64".to_string(),
                independent_observer: true,
                ..Default::default()
            },
        );
        err.expect("unexpected error");
        assert_eq!(
            case_by_id(&res, "FooTest/FooTest/RunsClean").status,
            CaseOutcomeStatus::Pass
        );
        let sup = case_by_id(&res, "FooTest/FooTest/SuppressedCase");
        assert_eq!(sup.status, CaseOutcomeStatus::Skip);
        assert!(sup.diagnostic.to_ascii_lowercase().contains("suppressed"));
        assert_eq!(res.suppressed_cases, vec!["FooTest/FooTest/SuppressedCase"]);
        assert_eq!(
            case_by_id(&res, "FooTest/FooTest/NotRunOther").status,
            CaseOutcomeStatus::Incomplete
        );
        assert_eq!(
            case_by_id(&res, "FooTest/FooTest/UnknownStatus").status,
            CaseOutcomeStatus::Incomplete
        );
    }

    #[test]
    fn standard_v1_elements_and_duplicates() {
        let doc = r#"<testsuite name="std" tests="5" failures="1" errors="1">
  <testcase classname="p" name="ok"/>
  <testcase classname="p" name="skip"><skipped message="windows only"/></testcase>
  <testcase classname="p" name="fail"><failure>boom</failure></testcase>
  <testcase classname="p" name="err"><error>panic</error></testcase>
  <testcase classname="p" name="ok"/>
</testsuite>"#;

        let mut pre_declared_platforms = BTreeMap::new();
        pre_declared_platforms.insert(
            "std/p/win_only".to_string(),
            PlatformRule {
                required_platforms: Some(vec!["windows/amd64".to_string()]),
                excluded_platforms: None,
            },
        );
        let mut claim_mappings = BTreeMap::new();
        claim_mappings.insert("std/p/ok".to_string(), vec!["C1".to_string()]);
        claim_mappings.insert("std/p/skip".to_string(), vec!["C2".to_string()]);

        let (res, err) = parse_xml(
            Cursor::new(doc),
            &ParseOptions {
                dialect: DIALECT_STANDARD_V1.to_string(),
                platform: "linux/amd64".to_string(),
                independent_observer: true,
                expected_cases: vec![
                    "std/p/ok".to_string(),
                    "std/p/win_only".to_string(),
                    "std/p/missing_linux".to_string(),
                ],
                pre_declared_platforms,
                claim_mappings,
                ..Default::default()
            },
        );
        err.expect("unexpected error");
        let dup = case_by_id(&res, "std/p/ok");
        assert_eq!(dup.status, CaseOutcomeStatus::Duplicate);
        assert_eq!(dup.terminal_count, Counter(2));
        assert_eq!(res.duplicate_cases, vec!["std/p/ok"]);
        assert_eq!(
            case_by_id(&res, "std/p/skip").status,
            CaseOutcomeStatus::Skip
        );
        assert_eq!(
            case_by_id(&res, "std/p/fail").status,
            CaseOutcomeStatus::Fail
        );
        assert_eq!(
            case_by_id(&res, "std/p/err").status,
            CaseOutcomeStatus::Fail
        );
        assert_eq!(res.missing_cases, vec!["std/p/missing_linux"]);
        assert_eq!(res.unmapped_claims, vec!["C1"]);
        for link in &res.case_claim_links {
            if link.claim_id == "C2" {
                assert!(!link.satisfied, "skip must never satisfy claim C2");
            }
        }
    }

    #[test]
    fn xxe_and_dtd_rejected() {
        let cases = [
            (
                "doctype_xxe",
                "<?xml version=\"1.0\"?>\n<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n<testsuite name=\"s\" tests=\"1\"><testcase classname=\"c\" name=\"&xxe;\"/></testsuite>",
            ),
            (
                "doctype_billion_laughs",
                "<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]>\n<testsuite name=\"s\" tests=\"1\"><testcase classname=\"c\" name=\"&lol2;\"/></testsuite>",
            ),
            (
                "unknown_entity",
                "<testsuite name=\"s\" tests=\"1\"><testcase classname=\"c\" name=\"&secret;\"/></testsuite>",
            ),
        ];

        for (name, xml) in cases {
            let (res, err) = parse_xml(
                Cursor::new(xml),
                &ParseOptions {
                    dialect: DIALECT_STANDARD_V1.to_string(),
                    ..Default::default()
                },
            );
            let err = match err {
                Err(e) => e,
                Ok(()) => panic!("expected error for {name}"),
            };
            assert!(!res.stream_valid, "{name}");
            let (status, _, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
            assert_eq!(status, GateStatus::PolicyViolation, "{name}");
        }
    }

    #[test]
    fn truncated_malformed_and_zero_case_suite() {
        let opts = ParseOptions {
            dialect: DIALECT_STANDARD_V1.to_string(),
            ..Default::default()
        };

        let (res, err) = parse_xml(
            Cursor::new(r#"<testsuite name="s" tests="1"><testcase classname="c" name="t1""#),
            &opts,
        );
        assert!(err.is_err() && !res.stream_valid);

        let big = format!(
            r#"<testsuite name="s" tests="1"><testcase classname="c" name="{}"/></testsuite>"#,
            "a".repeat(200)
        );
        let (res, err) = parse_xml(
            Cursor::new(big),
            &ParseOptions {
                dialect: DIALECT_STANDARD_V1.to_string(),
                max_bytes: 64,
                ..Default::default()
            },
        );
        assert!(err.is_err() && res.truncated && !res.stream_valid);

        let (res, err) = parse_xml(
            Cursor::new(r#"<testsuite name="empty" tests="0"/>"#),
            &ParseOptions {
                dialect: DIALECT_STANDARD_V1.to_string(),
                expected_suites: vec!["empty".to_string()],
                ..Default::default()
            },
        );
        err.expect("well-formed empty suite should parse");
        assert!(res.zero_case_suite);
        assert_eq!(res.missing_suites, vec!["empty"]);

        let (res, err) = parse_xml(Cursor::new(r#"<testsuite name="lied" tests="2"/>"#), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let (res, err) = parse_xml_opt::<Cursor<&[u8]>>(None, &opts);
        assert!(err.is_err() && !res.stream_valid && res.zero_case_suite);
    }

    #[test]
    fn nested_testsuites_preserve_all_cases() {
        let doc = r#"<testsuites>
  <testsuite name="outer" tests="1">
    <testcase classname="o" name="before"/>
    <testsuite name="inner" tests="1">
      <testcase classname="i" name="nested"/>
    </testsuite>
    <testcase classname="o" name="after"/>
  </testsuite>
</testsuites>"#;
        let opts = ParseOptions {
            dialect: DIALECT_STANDARD_V1.to_string(),
            ..Default::default()
        };
        let (res, err) = parse_xml(Cursor::new(doc), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let doc_valid = doc.replacen(r#"name="outer" tests="1""#, r#"name="outer" tests="2""#, 1);
        let (res, err) = parse_xml(Cursor::new(doc_valid), &opts);
        err.expect("unexpected error");
        assert_eq!(res.observed_cases.len(), 3);
        let _ = case_by_id(&res, "outer/o/before");
        let _ = case_by_id(&res, "inner/i/nested");
        let _ = case_by_id(&res, "outer/o/after");
    }

    #[test]
    fn reject_duplicate_xml_attributes() {
        let cases = [
            (
                "ctest_status_overwrite",
                r#"<testsuite name="s" tests="1"><testcase name="t1" status="disabled" status="run"/></testsuite>"#,
            ),
            (
                "gtest_status_result_overwrite",
                r#"<testsuite name="s" tests="1"><testcase name="t1" status="notrun" result="suppressed" status="run" result="completed"/></testsuite>"#,
            ),
            (
                "duplicate_testcase_name",
                r#"<testsuite name="s" tests="1"><testcase name="a" name="b"/></testsuite>"#,
            ),
            (
                "duplicate_testsuite_tests",
                r#"<testsuite name="s" tests="1" tests="0"><testcase name="t1"/></testsuite>"#,
            ),
            (
                "duplicate_testsuite_failures",
                r#"<testsuite name="s" tests="1" failures="1" failures="0"><testcase name="t1"/></testsuite>"#,
            ),
            (
                "duplicate_testsuites_tests",
                r#"<testsuites tests="1" tests="0"><testsuite name="s" tests="1"><testcase name="t1"/></testsuite></testsuites>"#,
            ),
            (
                "duplicate_child_failure_attr",
                r#"<testsuite name="s" tests="1"><testcase name="t1"><failure message="m1" message="m2"/></testcase></testsuite>"#,
            ),
        ];
        for (name, xml) in cases {
            let (res, err) = parse_xml(
                Cursor::new(xml),
                &ParseOptions {
                    dialect: DIALECT_CTEST.to_string(),
                    ..Default::default()
                },
            );
            let err = match err {
                Err(e) => e,
                Ok(()) => panic!("{name}: expected duplicate attr rejection"),
            };
            assert!(!res.stream_valid, "{name}");
            let (status, _, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
            assert_eq!(status, GateStatus::PolicyViolation, "{name}");
        }
    }

    #[test]
    fn suppressed_across_all_dialects_and_counter_reconciliation() {
        let sup_xml = r#"<testsuite name="s" tests="1"><testcase classname="c" name="t1" status="notrun" result="suppressed"/></testsuite>"#;
        for dialect in [DIALECT_STANDARD_V1, DIALECT_CTEST, DIALECT_GTEST] {
            let (res, err) = parse_xml(
                Cursor::new(sup_xml),
                &ParseOptions {
                    dialect: dialect.to_string(),
                    ..Default::default()
                },
            );
            err.unwrap_or_else(|e| panic!("dialect {dialect}: unexpected error: {e}"));
            assert_ne!(case_by_id(&res, "s/c/t1").status, CaseOutcomeStatus::Pass);
            assert_eq!(res.suppressed_cases.len(), 1);
        }

        let opts = ParseOptions {
            dialect: DIALECT_STANDARD_V1.to_string(),
            ..Default::default()
        };
        let partial_fail = r#"<testsuite name="s" tests="2" failures="2" errors="0">
		<testcase classname="c" name="ok"/>
		<testcase classname="c" name="f1"><failure>boom</failure></testcase>
	</testsuite>"#;
        let (res, err) = parse_xml(Cursor::new(partial_fail), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let bad_disabled =
            r#"<testsuite name="s" tests="1" disabled="1"><testcase classname="c" name="ok"/></testsuite>"#;
        let (res, err) = parse_xml(
            Cursor::new(bad_disabled),
            &ParseOptions {
                dialect: DIALECT_CTEST.to_string(),
                ..Default::default()
            },
        );
        assert!(err.is_err() && !res.stream_valid);

        let bad_skipped =
            r#"<testsuite name="s" tests="1" skipped="1"><testcase classname="c" name="ok"/></testsuite>"#;
        let (res, err) = parse_xml(Cursor::new(bad_skipped), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let bad_root = r#"<testsuites tests="2" failures="1"><testsuite name="s" tests="1" failures="0"><testcase classname="c" name="ok"/></testsuite></testsuites>"#;
        let (res, err) = parse_xml(Cursor::new(bad_root), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let multi_root = r#"<testsuites><testsuite name="s" tests="1"><testcase name="t1"/></testsuite></testsuites><testsuite name="evil" tests="0"/>"#;
        let (res, err) = parse_xml(Cursor::new(multi_root), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let multi_suite_root = r#"<testsuite name="s1" tests="1"><testcase name="t1"/></testsuite><testsuite name="s2" tests="1"><testcase name="t2"/></testsuite>"#;
        let (res, err) = parse_xml(Cursor::new(multi_suite_root), &opts);
        assert!(err.is_err() && !res.stream_valid);
    }

    #[test]
    fn namespaces_and_case_id_collisions_rejected() {
        let opts = ParseOptions {
            dialect: DIALECT_STANDARD_V1.to_string(),
            ..Default::default()
        };

        let ns_elem = r#"<ns:testsuite xmlns:ns="http://evil.example" name="s" tests="1"><ns:testcase name="t1"/></ns:testsuite>"#;
        let (res, err) = parse_xml(Cursor::new(ns_elem), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let ns_attr = r#"<testsuite xmlns:evil="http://evil.example" name="s" tests="1"><testcase name="t1" evil:status="run"/></testsuite>"#;
        let (res, err) = parse_xml(Cursor::new(ns_attr), &opts);
        assert!(err.is_err() && !res.stream_valid);

        let slash_doc = r#"<testsuites>
		<testsuite name="a/b" tests="1"><testcase classname="c" name="d"/></testsuite>
		<testsuite name="a" tests="1"><testcase classname="b/c" name="d"/></testsuite>
	</testsuites>"#;
        let (res, err) = parse_xml(Cursor::new(slash_doc), &opts);
        err.expect("unexpected error on distinct slash-containing names");
        assert!(res.stream_valid);
        assert_eq!(res.observed_cases.len(), 2);

        let slot_collision = r#"<testsuites>
		<testsuite name="a" tests="1"><testcase classname="" name="b"/></testsuite>
		<testsuite name="" tests="1"><testcase classname="a" name="b"/></testsuite>
	</testsuites>"#;
        let (res, err) = parse_xml(Cursor::new(slot_collision), &opts);
        assert!(err.is_err() && !res.stream_valid);
    }
}
