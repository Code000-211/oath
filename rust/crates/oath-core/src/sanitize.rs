//! Peer-safe diagnostic sanitization matching `internal/receipt/audit.go` (`SanitizePeerFinding`).

use crate::types::{
    safe_reason_code, DiagnosticFinding, MAX_PEER_WITNESS_BYTES, REASON_CACHE_ISOLATION_VIOLATION,
    REASON_CROSS_JOB_IMPORT_UNSUPPORTED, REASON_DUPLICATE_JSON_KEY,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_HARD_FLOOR_VIOLATION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_MISSING_EXECUTION_ERROR_FIELD,
    REASON_POLICY_VIOLATION, REASON_PROHIBITED_CONTROL_MUTATION,
    REASON_SPEC_TRACKED_DETACHED_CLASH, REASON_SUBJECT_KIND_MISMATCH, REASON_ZONE_AMBIGUOUS,
};
use regex::Regex;
use std::sync::OnceLock;

pub fn is_policy_violation_reason_code(code: &str) -> bool {
    matches!(
        code,
        REASON_POLICY_VIOLATION
            | REASON_PROHIBITED_CONTROL_MUTATION
            | REASON_ESCAPING_SYMLINK_OR_COLLISION
            | REASON_ZONE_AMBIGUOUS
            | REASON_DUPLICATE_JSON_KEY
            | REASON_CACHE_ISOLATION_VIOLATION
            | REASON_INVALID_SIGNATURE_OR_SCHEMA
            | REASON_MISSING_EXECUTION_ERROR_FIELD
            | REASON_SUBJECT_KIND_MISMATCH
            | REASON_SPEC_TRACKED_DETACHED_CLASH
            | REASON_HARD_FLOOR_VIOLATION
            | REASON_CROSS_JOB_IMPORT_UNSUPPORTED
    )
}

struct SanitizeRegexes {
    ansi_osc: Regex,
    ansi_csi: Regex,
    ansi_other: Regex,
    script_tag: Regex,
    html_tag: Regex,
    md_image: Regex,
    md_link: Regex,
    md_fence: Regex,
    exec_scheme: Regex,
    shell_sub: Regex,
}

fn regexes() -> &'static SanitizeRegexes {
    static RE: OnceLock<SanitizeRegexes> = OnceLock::new();
    RE.get_or_init(|| SanitizeRegexes {
        ansi_osc: Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").unwrap(),
        ansi_csi: Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").unwrap(),
        ansi_other: Regex::new(r"\x1b[@-Z\\-_]").unwrap(),
        script_tag: Regex::new(r"(?is)<\s*(script|style)\b[^>]*>.*?<\s*/\s*(script|style)\s*>").unwrap(),
        html_tag: Regex::new(r"(?s)<[^>]+>").unwrap(),
        md_image: Regex::new(r"!\[([^\]]*)\]\([^)]*\)").unwrap(),
        md_link: Regex::new(r"\[([^\]]+)\]\([^)]*\)").unwrap(),
        md_fence: Regex::new(r"```+").unwrap(),
        exec_scheme: Regex::new(r"(?i)\b(?:javascript|vbscript|data)\s*:").unwrap(),
        shell_sub: Regex::new(r"\$\([^)]*\)").unwrap(),
    })
}

/// Enforces allowlisted public reason codes (R52) and strips all identifying details
/// whenever `hidden == true` or `reason_code` is a policy-violation code.
pub fn sanitize_peer_finding(f: &DiagnosticFinding, hidden: bool) -> DiagnosticFinding {
    let code = safe_reason_code(&f.reason_code);
    if hidden || is_policy_violation_reason_code(code) {
        return DiagnosticFinding {
            reason_code: code.to_string(),
            case_id: String::new(),
            path: String::new(),
            retryable: f.retryable,
            counterexample: String::new(),
        };
    }

    DiagnosticFinding {
        reason_code: code.to_string(),
        case_id: truncate_utf8(&sanitize_text(&f.case_id, false), 512),
        path: truncate_utf8(&sanitize_text(&f.path, false), 512),
        retryable: f.retryable,
        counterexample: truncate_utf8(
            &sanitize_text(&f.counterexample, true),
            MAX_PEER_WITNESS_BYTES,
        ),
    }
}

fn sanitize_text(input: &str, keep_newline_tab: bool) -> String {
    if input.is_empty() {
        return String::new();
    }
    let re = regexes();
    let mut s = strip_controls_and_ansi(input, keep_newline_tab);
    for _ in 0..8 {
        let prev = s.clone();
        s = re.script_tag.replace_all(&s, "").into_owned();
        s = re.md_image.replace_all(&s, "$1").into_owned();
        s = re.md_link.replace_all(&s, "$1").into_owned();
        s = re.md_fence.replace_all(&s, "").into_owned();
        s = re.html_tag.replace_all(&s, "").into_owned();
        s = re.exec_scheme.replace_all(&s, "").into_owned();
        s = re.shell_sub.replace_all(&s, "").into_owned();
        s = s.replace('`', "");
        if s == prev {
            break;
        }
    }
    s.trim().to_string()
}

fn strip_controls_and_ansi(input: &str, keep_newline_tab: bool) -> String {
    if input.is_empty() {
        return String::new();
    }
    let re = regexes();
    let s = re.ansi_osc.replace_all(input, "");
    let s = re.ansi_csi.replace_all(&s, "");
    let s = re.ansi_other.replace_all(&s, "");
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\u{FFFD}' {
            continue;
        }
        if keep_newline_tab && (ch == '\n' || ch == '\t') {
            out.push(ch);
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut n = max_bytes;
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_string()
}
