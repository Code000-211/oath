//! Shared forge types, validation helpers, strict external JSON decoding,
//! and bounded `ureq` HTTP transport with cross-host auth stripping.
//!
//! Parity with `internal/forge/types.go`.

use git_core::is_valid_git_ref_name;
use oath_core::jcs::validate_strict_json_no_case_collisions;
use oath_core::{
    DeploymentMode, GateStatus, OathError, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_POLICY_VIOLATION,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::Duration;

pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_API_RESPONSE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB hard cap
pub const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com";
pub const DEFAULT_LEDGER_REF_NAME: &str = "refs/heads/_oath/ledger";
const MAX_REDIRECTS: usize = 5;

/// Captures real forge enforcement capability probe output (§6, R49).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoCapabilityReport {
    pub forge: String, // "github" | "forgejo"
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_type: String, // "User" | "Organization"
    pub target_ref: String,
    pub has_merge_queue: bool,
    pub fast_forward_only_merge: bool,
    pub branch_protected: bool,
    pub block_on_outdated_branch: bool,
    pub merge_whitelist: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub competing_write_paths: Vec<String>,
    pub recommended_mode: DeploymentMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
}

/// Configures an atomic GitHub GraphQL `updateRefs` transition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateRefsRequest {
    pub repository_node_id: String,
    pub target_ref: String,
    pub base_oid: String,
    pub cand_oid: String,
    pub ledger_ref: String, // optional; must be under refs/heads/ per §2
    pub ledger_prev_oid: String,
    pub ledger_next_oid: String,
    pub client_mutation_id: String,
}

/// Verified ref OIDs returned by GitHub GraphQL `updateRefs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRefsResult {
    pub target_ref: String,
    pub landed_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ledger_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ledger_landed_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mutation_id: String,
    pub verified_exact: bool,
}

/// Verified fast-forward-only PR merge output from Forgejo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeResult {
    pub pr_index: u64,
    pub merged: bool,
    pub expected_head_oid: String,
    pub merge_commit_sha: String,
    pub verified_exact: bool,
}

pub(crate) fn is_valid_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_zero_oid(s: &str) -> bool {
    is_valid_hex_oid(s) && s.bytes().all(|b| b == b'0')
}

pub(crate) fn validate_owner_repo(owner: &str, repo: &str) -> Result<(), OathError> {
    for (label, val) in [("owner", owner), ("repo", repo)] {
        let valid_chars = val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if val.is_empty() || val == "." || val == ".." || !valid_chars {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("forge: invalid {label} path segment {val:?}"),
                false,
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_protected_ref_name(r: &str) -> Result<(), OathError> {
    if r.is_empty() || r.starts_with('-') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("forge: invalid ref name {r:?}"),
            false,
        ));
    }
    if !r.starts_with("refs/heads/") && !r.starts_with("refs/tags/") {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("hosted forge ref {r:?} must be under refs/heads/* or refs/tags/* (§2)"),
            false,
        ));
    }
    if !is_valid_git_ref_name(r) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("forge: ref name {r:?} violates git check-ref-format rules"),
            false,
        ));
    }
    Ok(())
}

pub(crate) fn branch_name_from_ref(r: &str) -> &str {
    r.strip_prefix("refs/heads/").unwrap_or(r)
}

/// Percent-encodes a single URL path segment (RFC 3986 unreserved characters kept literal).
pub(crate) fn path_escape(seg: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Extracts `(scheme_lowercase, host_port_lowercase)` from an HTTP(S) URL.
pub(crate) fn parse_scheme_and_host(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if scheme.is_empty() || host_port.is_empty() {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), host_port.to_ascii_lowercase()))
}

fn resolve_redirect_url(current_url: &str, location: &str) -> Result<String, OathError> {
    if location.contains("://") {
        return Ok(location.to_string());
    }
    let (scheme, rest) = current_url.split_once("://").ok_or_else(|| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("forge: invalid URL {current_url:?}"),
            false,
        )
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if location.starts_with("//") {
        return Ok(format!("{scheme}:{location}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{location}"));
    }
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let before_query = &rest[..path_end];
    let dir = match before_query.rfind('/') {
        Some(pos) if pos >= authority.len() => &before_query[..=pos],
        _ => {
            return Ok(format!("{scheme}://{authority}/{location}"));
        }
    };
    Ok(format!("{scheme}://{dir}{location}"))
}

pub(crate) fn read_bounded_body(reader: impl Read) -> Result<Vec<u8>, OathError> {
    let mut data = Vec::new();
    reader
        .take(MAX_API_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge: read API response body: {e}"),
                true,
            )
        })?;
    if data.len() > MAX_API_RESPONSE_BYTES {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("forge: API response exceeded {MAX_API_RESPONSE_BYTES} byte safety cap"),
            false,
        ));
    }
    Ok(data)
}

/// Validates strict RFC 8259 JSON with exact & case-folded duplicate key rejection
/// (P0-04) and decodes into `T`.
pub(crate) fn reject_duplicate_json_and_decode<T: DeserializeOwned>(
    data: &[u8],
) -> Result<T, OathError> {
    validate_strict_json_no_case_collisions(data)?;
    serde_json::from_slice(data).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("forge: decode external JSON: {e}"),
            false,
        )
    })
}

pub(crate) fn build_agent(timeout: Option<Duration>) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(timeout.unwrap_or(DEFAULT_HTTP_TIMEOUT))
        .redirects(0)
        .build()
}

pub(crate) struct HttpResponse {
    pub status: u16,
    pub link: Option<String>,
    pub body: Vec<u8>,
}

/// Executes an HTTP request with bounded body reading, max 5 redirects, and
/// automatic stripping of `Authorization` on cross-host redirects.
pub(crate) fn do_json_request(
    agent: &ureq::Agent,
    method: &str,
    initial_url: &str,
    headers: &[(&str, &str)],
    auth_header: Option<&str>,
    body: Option<&[u8]>,
) -> Result<HttpResponse, OathError> {
    let initial_host = parse_scheme_and_host(initial_url).map(|(_, h)| h);
    let mut cur_url = initial_url.to_string();
    let mut cur_method = method.to_string();
    let mut cur_body: Option<&[u8]> = body;
    let mut send_auth = auth_header.is_some();

    for hop in 0..=MAX_REDIRECTS {
        let mut req = agent.request(&cur_method, &cur_url);
        for &(k, v) in headers {
            req = req.set(k, v);
        }
        if cur_body.is_some() {
            req = req.set("Content-Type", "application/json");
        }
        if send_auth
            && let Some(auth) = auth_header
        {
            req = req.set("Authorization", auth);
        }

        let resp = match cur_body {
            Some(bytes) => req.send_bytes(bytes),
            None => req.call(),
        };

        let response = match resp {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("forge: HTTP transport error: {t}"),
                    true,
                ));
            }
        };

        let status = response.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = response.header("Location")
        {
            if hop >= MAX_REDIRECTS {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    "forge: too many redirects",
                    false,
                ));
            }
            let next_url = resolve_redirect_url(&cur_url, loc)?;
            if let (Some(init_h), Some((_, next_h))) =
                (initial_host.as_deref(), parse_scheme_and_host(&next_url))
                && init_h != next_h
            {
                send_auth = false;
            }
            if matches!(status, 301..=303) && cur_method != "GET" && cur_method != "HEAD" {
                cur_method = "GET".to_string();
                cur_body = None;
            }
            cur_url = next_url;
            continue;
        }

        let link = response.header("Link").map(|s| s.to_string());
        let data = read_bounded_body(response.into_reader())?;
        return Ok(HttpResponse {
            status,
            link,
            body: data,
        });
    }

    Err(OathError::gate(
        GateStatus::Inconclusive,
        REASON_INFRA_FAULT,
        "forge: too many redirects",
        false,
    ))
}
