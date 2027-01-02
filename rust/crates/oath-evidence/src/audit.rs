//! Audit record construction, ID derivation, and `GateEvaluation` R52 sanitization
//! matching `internal/receipt/audit.go`.

use chrono::{Datelike, Timelike, Utc};
use oath_core::jcs::sha256_hex;
use oath_core::sanitize::{is_policy_violation_reason_code, sanitize_peer_finding};
use oath_core::{
    safe_reason_code, AuditRecord, Counter, DiagnosticFinding, GateEvaluation, GateStatus,
    OpenDecision, OpenObligation, SCHEMA_VERSION_GATE_EVALUATION,
};

pub const SCHEMA_VERSION_AUDIT: &str = "oath.audit/v1";

/// Computes the SHA-256 integrity digest and exact byte size over the full `raw` input,
/// then returns an immutable `AuditRecord` (carrying `stored_digest` and `stored_byte_size`
/// over the exact persisted bytes) and a bounded defensive copy of stored bytes.
///
/// If `max_bytes` is `Some(n)` and `raw.len() > n`, the stored bytes are truncated to `n`.
pub fn build_audit_record(
    raw: &[u8],
    max_bytes: Option<usize>,
    reason_code: &str,
    retention_policy: &str,
) -> (AuditRecord, Vec<u8>) {
    let digest = sha256_hex(raw);
    let (stored_len, truncated) = match max_bytes {
        Some(limit) if raw.len() > limit => (limit, true),
        _ => (raw.len(), false),
    };
    let stored = raw[..stored_len].to_vec();
    let stored_digest = if truncated {
        sha256_hex(&stored)
    } else {
        digest.clone()
    };

    let rec = AuditRecord {
        schema_version: SCHEMA_VERSION_AUDIT.to_string(),
        audit_id: format!("audit-{}", &digest[..16]),
        integrity_digest: digest,
        byte_size: Counter(raw.len() as u64),
        stored_digest,
        stored_byte_size: Counter(stored.len() as u64),
        truncated,
        retention_policy: retention_policy.to_string(),
        reason_code: safe_reason_code(reason_code).to_string(),
        stored_path: String::new(),
        created_at: Utc::now(),
    };
    (rec, stored)
}

/// Derives the canonical audit ID (`"audit-<16-hex>"`) from a 64-char lowercase hex
/// SHA-256 `AuditRecordDigest` (R52).
pub fn audit_id_from_digest(digest: &str) -> Option<String> {
    if !is_lower_hex_sha256(digest) {
        return None;
    }
    Some(format!("audit-{}", &digest[..16]))
}

pub(crate) fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Enforces R52 separation on a `GateEvaluation` before persisting to durable protected
/// history or emitting public output: allowlisted reason codes only, peer-sanitized
/// findings/obligations/decisions, valid hex-only `audit_record_digest`, and complete
/// stripping of identifying details on policy violations.
pub fn sanitize_gate_evaluation(ev: &GateEvaluation) -> GateEvaluation {
    let mut cp = ev.clone();
    if cp.schema_version.trim().is_empty() {
        cp.schema_version = SCHEMA_VERSION_GATE_EVALUATION.to_string();
    }
    if cp.evaluated_at.year() == 1
        && cp.evaluated_at.month() == 1
        && cp.evaluated_at.day() == 1
        && cp.evaluated_at.hour() == 0
        && cp.evaluated_at.minute() == 0
        && cp.evaluated_at.second() == 0
        && cp.evaluated_at.nanosecond() == 0
    {
        cp.evaluated_at = Utc::now();
    }
    cp.reason_code = safe_reason_code(&cp.reason_code).to_string();
    if !is_lower_hex_sha256(&cp.audit_record_digest) {
        cp.audit_record_digest.clear();
    }

    let is_violation = cp.status == GateStatus::PolicyViolation
        || is_policy_violation_reason_code(&cp.reason_code);

    cp.findings = ev.findings.as_ref().and_then(|list| {
        if list.is_empty() {
            None
        } else {
            Some(
                list.iter()
                    .map(|f| sanitize_peer_finding(f, is_violation))
                    .collect(),
            )
        }
    });

    cp.open_obligations = ev.open_obligations.as_ref().and_then(|list| {
        if list.is_empty() {
            None
        } else {
            Some(
                list.iter()
                    .map(|ob| {
                        let safe_rc = safe_reason_code(&ob.reason_code);
                        if is_violation || is_policy_violation_reason_code(safe_rc) {
                            return OpenObligation {
                                id: String::new(),
                                kind: truncate_utf8(&strip_controls_and_ansi(&ob.kind), 64),
                                reason_code: safe_rc.to_string(),
                                detail: String::new(),
                            };
                        }
                        let san = sanitize_peer_finding(
                            &DiagnosticFinding {
                                reason_code: safe_rc.to_string(),
                                case_id: ob.id.clone(),
                                path: String::new(),
                                retryable: false,
                                counterexample: ob.detail.clone(),
                            },
                            false,
                        );
                        OpenObligation {
                            id: san.case_id,
                            kind: truncate_utf8(&strip_controls_and_ansi(&ob.kind), 64),
                            reason_code: san.reason_code,
                            detail: truncate_utf8(&san.counterexample, 512),
                        }
                    })
                    .collect(),
            )
        }
    });

    cp.open_decisions = ev.open_decisions.as_ref().and_then(|list| {
        if list.is_empty() {
            None
        } else {
            Some(
                list.iter()
                    .map(|dec| {
                        let safe_rc = safe_reason_code(&dec.reason_code);
                        if is_violation || is_policy_violation_reason_code(safe_rc) {
                            return OpenDecision {
                                id: String::new(),
                                kind: truncate_utf8(&strip_controls_and_ansi(&dec.kind), 64),
                                summary: String::new(),
                                scope: String::new(),
                                reason_code: safe_rc.to_string(),
                            };
                        }
                        let san = sanitize_peer_finding(
                            &DiagnosticFinding {
                                reason_code: safe_rc.to_string(),
                                case_id: dec.id.clone(),
                                path: dec.scope.clone(),
                                retryable: false,
                                counterexample: dec.summary.clone(),
                            },
                            false,
                        );
                        OpenDecision {
                            id: san.case_id,
                            kind: truncate_utf8(&strip_controls_and_ansi(&dec.kind), 64),
                            summary: truncate_utf8(&san.counterexample, 512),
                            scope: truncate_utf8(&san.path, 512),
                            reason_code: san.reason_code,
                        }
                    })
                    .collect(),
            )
        }
    });

    cp
}

fn strip_controls_and_ansi(input: &str) -> String {
    use regex::Regex;
    use std::sync::OnceLock;
    struct Ansi {
        osc: Regex,
        csi: Regex,
        other: Regex,
    }
    static RE: OnceLock<Ansi> = OnceLock::new();
    let re = RE.get_or_init(|| Ansi {
        osc: Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").unwrap(),
        csi: Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").unwrap(),
        other: Regex::new(r"\x1b[@-Z\\-_]").unwrap(),
    });
    let s = re.osc.replace_all(input, "");
    let s = re.csi.replace_all(&s, "");
    let s = re.other.replace_all(&s, "");
    s.chars()
        .filter(|&ch| ch != '\u{FFFD}' && !ch.is_control())
        .collect()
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
