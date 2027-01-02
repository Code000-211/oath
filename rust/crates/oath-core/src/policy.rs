//! Policy parsing, zone classification, diff classification, and embedded `classify_change` API
//! matching `internal/policy/policy.go` and `cmd/oath/check.go` (M3 / PR 5).

use crate::diff::{normalize_diff, NormalizedDiff};
use crate::jcs::{canonical_json_and_sha256, validate_strict_json_no_case_collisions};
use crate::manifest::{build_source_manifest, BuiltManifest};
use crate::normalize::{
    canonical_fold_key, is_ambiguous_or_escaping_path, posix_path_base,
    resolve_policy_symlink_target,
};
use crate::sanitize::sanitize_peer_finding;
use crate::types::{
    safe_reason_code, CLISummary, ChangeClass, DeploymentMode, DiagnosticFinding,
    DiffClassificationResult, GateStatus, OathError, OpenDecision, Policy, SourceManifest, Zone,
    REASON_BASELINE_UNAVAILABLE, REASON_CONTROL_CHANGE_UNAPPROVED,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK,
    REASON_POLICY_VIOLATION, REASON_PROHIBITED_CONTROL_MUTATION, REASON_SPEC_UNAPPROVED_EDIT,
    REASON_ZONE_AMBIGUOUS, SCHEMA_VERSION_POLICY,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use git_core::{CommitSnapshot, DiffBackendPolicy, DiffProvenance, GitSession, PathBlobLookup};
use std::collections::{BTreeSet, HashMap, HashSet};

pub const POLICY_REL_PATH: &str = ".oath/policy.json";

const DEFAULT_SPEC_PREFIXES: &[&str] = &[
    ".oath/spec-chain",
    ".oath/policy.json",
    ".oath/allowed_signers",
    ".oath/revocations",
];

const DEFAULT_EVIDENCE_PREFIXES: &[&str] = &[
    ".oath/evidence",
    ".oath/receipts",
    ".oath/audit",
];

fn is_prohibited_basename(base: &str) -> bool {
    matches!(
        base,
        "conftest.py" | "sitecustomize.py" | "usercustomize.py" | "build.rs"
    )
}

fn is_control_basename(base: &str) -> bool {
    matches!(
        base,
        "go.mod"
            | "go.sum"
            | "go.work"
            | "go.work.sum"
            | ".go-version"
            | "cargo.toml"
            | "cargo.lock"
            | "pyproject.toml"
            | "package.json"
            | "makefile"
            | "makefile.am"
            | "makefile.in"
            | "gnumakefile"
            | "cmakelists.txt"
            | "cmakepresets.json"
            | "cmakeuserpresets.json"
            | "lean-toolchain"
            | ".gitattributes"
            | ".gitignore"
            | ".gitmodules"
            | "vitest.e2e.config.ts"
    )
}

fn is_valid_oracle_independence(s: &str) -> bool {
    matches!(
        s,
        "candidate_self" | "protected_pinned" | "protected_blackbox" | "held_out" | "proof_replay"
    )
}

fn normalize_prefix(p: &str) -> &str {
    p.strip_suffix('/').unwrap_or(p)
}

fn matches_zone_prefix(folded_path: &str, prefix: &str) -> bool {
    let fp = canonical_fold_key(normalize_prefix(prefix));
    if fp.is_empty() {
        return false;
    }
    folded_path == fp
        || (folded_path.len() > fp.len()
            && folded_path.starts_with(&fp)
            && folded_path.as_bytes()[fp.len()] == b'/')
}

/// Strictly parses `.oath/policy.json`, rejecting duplicate keys, case-variant
/// key collisions, unknown fields, and invalid/missing required fields, then computes
/// its RFC 8785 canonical SHA-256 digest.
pub fn parse_policy(raw: &[u8]) -> Result<Policy, OathError> {
    validate_strict_json_no_case_collisions(raw)?;
    let mut pol: Policy = serde_json::from_slice(raw).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("strict JSON decode failed: {e}"),
            false,
        )
    })?;
    validate_policy(&pol)?;
    pol.digest.clear();
    let (_, digest) = canonical_json_and_sha256(&pol)?;
    pol.digest = digest;
    Ok(pol)
}

fn validate_policy(pol: &Policy) -> Result<(), OathError> {
    if pol.schema_version != SCHEMA_VERSION_POLICY {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "schema_version must be {SCHEMA_VERSION_POLICY:?}, got {:?}",
                pol.schema_version
            ),
            false,
        ));
    }
    if pol.project_id.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "project_id is required",
            false,
        ));
    }
    if pol.target_ref.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "target_ref is required",
            false,
        ));
    }
    if !matches!(pol.mode.as_str(), "A" | "B1" | "B2" | "C") {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid mode {:?}", pol.mode),
            false,
        ));
    }
    if pol.salt.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "salt is required",
            false,
        ));
    }
    if pol.default_profile.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "default_profile is required",
            false,
        ));
    }
    if pol.mode != "A" {
        if pol.required_profiles.as_ref().is_none_or(|v| v.is_empty()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "required_profiles must be non-empty for non-local mode",
                false,
            ));
        }
        if pol.required_verifiers.as_ref().is_none_or(|v| v.is_empty()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "required_verifiers must be non-empty for non-local mode",
                false,
            ));
        }
    }
    if !pol.hard_floors.oracle_independence.is_empty()
        && !is_valid_oracle_independence(&pol.hard_floors.oracle_independence)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "unknown hard_floors.oracle_independence {:?}",
                pol.hard_floors.oracle_independence
            ),
            false,
        ));
    }
    if !pol.default_new_case_floor.oracle_independence.is_empty()
        && !is_valid_oracle_independence(&pol.default_new_case_floor.oracle_independence)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "unknown default_new_case_floor.oracle_independence {:?}",
                pol.default_new_case_floor.oracle_independence
            ),
            false,
        ));
    }
    for p in pol
        .spec_root_prefixes
        .iter()
        .flatten()
        .chain(pol.evidence_prefixes.iter().flatten())
    {
        let norm = normalize_prefix(p);
        if norm.is_empty() || is_ambiguous_or_escaping_path(norm) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ZONE_AMBIGUOUS,
                format!("invalid zone prefix {p:?}"),
                false,
            ));
        }
    }
    Ok(())
}

/// Maps `rel_path` to `spec_root`, `evidence`, `code_root`, or `ambiguous`.
pub fn classify_zone(pol: Option<&Policy>, rel_path: &str) -> Zone {
    if is_ambiguous_or_escaping_path(rel_path) {
        return Zone::Ambiguous;
    }
    let folded = canonical_fold_key(rel_path);

    let in_spec = match pol.and_then(|p| p.spec_root_prefixes.as_deref()).filter(|s| !s.is_empty()) {
        Some(prefixes) => prefixes.iter().any(|p| matches_zone_prefix(&folded, p)),
        None => DEFAULT_SPEC_PREFIXES.iter().any(|p| matches_zone_prefix(&folded, p)),
    };
    let in_evidence = match pol.and_then(|p| p.evidence_prefixes.as_deref()).filter(|s| !s.is_empty()) {
        Some(prefixes) => prefixes.iter().any(|p| matches_zone_prefix(&folded, p)),
        None => DEFAULT_EVIDENCE_PREFIXES.iter().any(|p| matches_zone_prefix(&folded, p)),
    };

    if in_spec && in_evidence {
        Zone::Ambiguous
    } else if in_spec {
        Zone::SpecRoot
    } else if in_evidence {
        Zone::Evidence
    } else {
        Zone::CodeRoot
    }
}

pub fn is_prohibited_control(rel_path: &str) -> bool {
    let folded = canonical_fold_key(rel_path);
    let base = posix_path_base(&folded);
    if is_prohibited_basename(base) {
        return true;
    }
    if base.ends_with(".pth") {
        return true;
    }
    if folded == ".git"
        || folded.starts_with(".git/")
        || folded.contains("/.git/")
        || folded.ends_with("/.git")
    {
        return true;
    }
    false
}

pub fn is_spec_chain_path(pol: Option<&Policy>, folded: &str) -> bool {
    if folded == ".oath/policy.json"
        || folded == ".oath/allowed_signers"
        || folded == ".oath/revocations"
    {
        return false;
    }
    if matches_zone_prefix(folded, ".oath/spec-chain") {
        return true;
    }
    if let Some(p) = pol {
        if let Some(prefixes) = &p.spec_root_prefixes {
            for pref in prefixes {
                let fp = canonical_fold_key(normalize_prefix(pref));
                if fp == ".oath/policy.json"
                    || fp == ".oath/allowed_signers"
                    || fp == ".oath/revocations"
                    || fp == ".oath"
                {
                    continue;
                }
                if matches_zone_prefix(folded, pref) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn is_control_path(pol: Option<&Policy>, rel_path: &str) -> bool {
    let folded = canonical_fold_key(rel_path);
    let base = posix_path_base(&folded);
    if is_control_basename(base) {
        return true;
    }
    if base.ends_with(".cmake") || base.ends_with(".mk") {
        return true;
    }
    if base.starts_with("ctest") {
        return true;
    }
    if base.starts_with("lakefile.") {
        return true;
    }
    if folded == ".cargo/config"
        || folded == ".cargo/config.toml"
        || folded.ends_with("/.cargo/config")
        || folded.ends_with("/.cargo/config.toml")
    {
        return true;
    }
    if !is_spec_chain_path(pol, &folded) {
        for seg in folded.split('/') {
            if seg.starts_with(".oath") {
                return true;
            }
        }
    }
    if folded.starts_with(".github/workflows/")
        || folded.starts_with(".github/actions/")
        || folded.starts_with(".forgejo/workflows/")
        || folded.starts_with(".gitea/workflows/")
    {
        return true;
    }
    if let Some(p) = pol {
        if let Some(patterns) = &p.control_patterns {
            for pat in patterns {
                let fp = canonical_fold_key(pat);
                if match_control_pattern(&fp, &folded, base) {
                    return true;
                }
            }
        }
    }
    false
}

fn match_control_pattern(pattern: &str, folded_path: &str, folded_base: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        if folded_path == prefix
            || (folded_path.len() > prefix.len()
                && folded_path.starts_with(prefix)
                && folded_path.as_bytes()[prefix.len()] == b'/')
        {
            return true;
        }
    }
    if let Some(sub) = pattern.strip_prefix("**/") {
        if go_path_match(sub, folded_base) || go_path_match(sub, folded_path) {
            return true;
        }
    }
    if pattern.contains('/') {
        return go_path_match(pattern, folded_path);
    }
    go_path_match(pattern, folded_base) || go_path_match(pattern, folded_path)
}

/// Exact port of Go's `path.Match` (wildcard `*` / `?` / `[...]` never matching `/`).
pub fn go_path_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go_path_match_slice(&p, &n)
}

fn go_path_match_slice(mut p: &[char], mut s: &[char]) -> bool {
    while !p.is_empty() {
        if p[0] == '*' {
            // Skip consecutive '*'
            while !p.is_empty() && p[0] == '*' {
                p = &p[1..];
            }
            if p.is_empty() {
                return !s.contains(&'/');
            }
            // Try matching remainder at every position up to next '/'
            let mut i = 0;
            loop {
                if go_path_match_slice(p, &s[i..]) {
                    return true;
                }
                if i >= s.len() || s[i] == '/' {
                    return false;
                }
                i += 1;
            }
        }
        if s.is_empty() {
            return false;
        }
        match p[0] {
            '?' => {
                if s[0] == '/' {
                    return false;
                }
                p = &p[1..];
                s = &s[1..];
            }
            '[' => {
                let c = s[0];
                if c == '/' {
                    return false;
                }
                p = &p[1..];
                let negated = if p.first() == Some(&'^') {
                    p = &p[1..];
                    true
                } else {
                    false
                };
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if p.is_empty() {
                        return false; // malformed pattern
                    }
                    if p[0] == ']' && nrange > 0 {
                        p = &p[1..];
                        break;
                    }
                    let lo = if p[0] == '\\' {
                        p = &p[1..];
                        if p.is_empty() {
                            return false;
                        }
                        let ch = p[0];
                        p = &p[1..];
                        ch
                    } else {
                        let ch = p[0];
                        p = &p[1..];
                        ch
                    };
                    let hi = if p.first() == Some(&'-') && p.get(1).is_some_and(|ch| *ch != ']') {
                        p = &p[1..];
                        if p[0] == '\\' {
                            p = &p[1..];
                            if p.is_empty() {
                                return false;
                            }
                            let ch = p[0];
                            p = &p[1..];
                            ch
                        } else {
                            let ch = p[0];
                            p = &p[1..];
                            ch
                        }
                    } else {
                        lo
                    };
                    if lo <= c && c <= hi {
                        matched = true;
                    }
                    nrange += 1;
                }
                if matched == negated {
                    return false;
                }
                s = &s[1..];
            }
            '\\' => {
                p = &p[1..];
                if p.is_empty() || p[0] != s[0] {
                    return false;
                }
                p = &p[1..];
                s = &s[1..];
            }
            ch => {
                if ch != s[0] {
                    return false;
                }
                p = &p[1..];
                s = &s[1..];
            }
        }
    }
    s.is_empty()
}

struct ClassifyState {
    zone_set: BTreeSet<Zone>,
    spec_set: BTreeSet<String>,
    control_set: BTreeSet<String>,
    collision_set: BTreeSet<String>,
    escape_set: BTreeSet<String>,
    prohibited_findings: Vec<DiagnosticFinding>,
    review_reasons: Vec<OpenDecision>,
    folded_paths: HashMap<String, String>,
    dir_set: BTreeSet<String>,
    leaf_set: HashSet<String>,
    manifest_symlinks: HashSet<String>,
    diff_symlinks: HashMap<String, String>,
}

impl ClassifyState {
    fn new() -> Self {
        Self {
            zone_set: BTreeSet::new(),
            spec_set: BTreeSet::new(),
            control_set: BTreeSet::new(),
            collision_set: BTreeSet::new(),
            escape_set: BTreeSet::new(),
            prohibited_findings: Vec::new(),
            review_reasons: Vec::new(),
            folded_paths: HashMap::new(),
            dir_set: BTreeSet::new(),
            leaf_set: HashSet::new(),
            manifest_symlinks: HashSet::new(),
            diff_symlinks: HashMap::new(),
        }
    }

    fn record_path_collision(&mut self, p: &str) {
        let key = canonical_fold_key(p);
        if let Some(prev) = self.folded_paths.get(&key) {
            if prev != p {
                let pair = if prev.as_str() > p {
                    format!("{p} <-> {prev}")
                } else {
                    format!("{prev} <-> {p}")
                };
                if self.collision_set.insert(pair) {
                    self.prohibited_findings.push(DiagnosticFinding {
                        reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION.to_string(),
                        case_id: String::new(),
                        path: p.to_string(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
            }
        } else {
            self.folded_paths.insert(key, p.to_string());
        }
        self.leaf_set.insert(p.to_string());
        let parts: Vec<&str> = p.split('/').collect();
        for i in 1..parts.len() {
            let parent = parts[..i].join("/");
            self.dir_set.insert(parent.clone());
            let pkey = canonical_fold_key(&parent);
            if let Some(prev) = self.folded_paths.get(&pkey) {
                if prev != &parent {
                    let pair = if prev.as_str() > parent.as_str() {
                        format!("{parent} <-> {prev}")
                    } else {
                        format!("{prev} <-> {parent}")
                    };
                    if self.collision_set.insert(pair) {
                        self.prohibited_findings.push(DiagnosticFinding {
                            reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION.to_string(),
                            case_id: String::new(),
                            path: parent.clone(),
                            retryable: false,
                            counterexample: String::new(),
                        });
                    }
                }
            } else {
                self.folded_paths.insert(pkey, parent);
            }
        }
    }

    fn inspect_path(&mut self, pol: Option<&Policy>, raw_path: &[u8], status: &str) {
        if raw_path.is_empty() {
            return;
        }
        let Ok(p) = std::str::from_utf8(raw_path) else {
            let lossy = String::from_utf8_lossy(raw_path).into_owned();
            self.zone_set.insert(Zone::Ambiguous);
            if self.escape_set.insert(lossy.clone()) {
                self.prohibited_findings.push(DiagnosticFinding {
                    reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION.to_string(),
                    case_id: String::new(),
                    path: lossy,
                    retryable: false,
                    counterexample: String::new(),
                });
            }
            return;
        };
        if is_ambiguous_or_escaping_path(p) {
            self.zone_set.insert(Zone::Ambiguous);
            if self.escape_set.insert(p.to_string()) {
                self.prohibited_findings.push(DiagnosticFinding {
                    reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION.to_string(),
                    case_id: String::new(),
                    path: p.to_string(),
                    retryable: false,
                    counterexample: String::new(),
                });
            }
            return;
        }
        let z = classify_zone(pol, p);
        self.zone_set.insert(z);
        if z == Zone::Ambiguous {
            self.prohibited_findings.push(DiagnosticFinding {
                reason_code: REASON_ZONE_AMBIGUOUS.to_string(),
                case_id: String::new(),
                path: p.to_string(),
                retryable: false,
                counterexample: String::new(),
            });
            return;
        }
        if is_prohibited_control(p) {
            self.prohibited_findings.push(DiagnosticFinding {
                reason_code: REASON_PROHIBITED_CONTROL_MUTATION.to_string(),
                case_id: String::new(),
                path: p.to_string(),
                retryable: false,
                counterexample: String::new(),
            });
        }
        if z == Zone::SpecRoot {
            if self.spec_set.insert(p.to_string()) {
                self.review_reasons.push(OpenDecision {
                    id: format!("spec:{p}"),
                    kind: "meaning".to_string(),
                    summary: format!("spec_root path modified ({status})"),
                    scope: p.to_string(),
                    reason_code: REASON_SPEC_UNAPPROVED_EDIT.to_string(),
                });
            }
        } else if z == Zone::Evidence && self.control_set.insert(p.to_string()) {
            self.review_reasons.push(OpenDecision {
                id: format!("evidence:{p}"),
                kind: "prerequisite".to_string(),
                summary: format!("evidence path modified ({status})"),
                scope: p.to_string(),
                reason_code: REASON_CONTROL_CHANGE_UNAPPROVED.to_string(),
            });
        }
        if is_control_path(pol, p) && self.control_set.insert(p.to_string()) {
            self.review_reasons.push(OpenDecision {
                id: format!("control:{p}"),
                kind: "prerequisite".to_string(),
                summary: format!("control file modified ({status})"),
                scope: p.to_string(),
                reason_code: REASON_CONTROL_CHANGE_UNAPPROVED.to_string(),
            });
        }
    }
}

/// Non-cancellable pre-flight classification over `B -> T` matching `internal/policy/policy.go`
/// (`Engine.ClassifyDiff`) field for field.
pub fn classify_diff(
    pol: Option<&Policy>,
    normalized_diff: &NormalizedDiff,
    manifest: Option<&SourceManifest>,
) -> Result<DiffClassificationResult, OathError> {
    let mut st = ClassifyState::new();
    let allow_submodules = pol.is_some_and(|p| p.allow_submodules);
    let allow_lfs = pol.is_some_and(|p| p.allow_lfs);

    for d in &normalized_diff.entries {
        if d.raw.status != "D" && d.raw.new_mode == "120000" && !d.raw.new_path.is_empty() {
            if let Ok(np) = std::str::from_utf8(&d.raw.new_path) {
                if !is_ambiguous_or_escaping_path(np) {
                    st.diff_symlinks
                        .insert(canonical_fold_key(np), d.entry.symlink_target.clone());
                }
            }
        }
    }

    if let Some(m) = manifest {
        for ent in &m.entries {
            let Ok(raw_bytes) = BASE64_STANDARD.decode(&ent.path_base64) else {
                st.prohibited_findings.push(DiagnosticFinding {
                    reason_code: REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string(),
                    case_id: String::new(),
                    path: ent.path_base64.clone(),
                    retryable: false,
                    counterexample: String::new(),
                });
                continue;
            };
            let Ok(p) = std::str::from_utf8(&raw_bytes) else {
                let lossy = String::from_utf8_lossy(&raw_bytes).into_owned();
                if st.escape_set.insert(lossy.clone()) {
                    st.prohibited_findings.push(DiagnosticFinding {
                        reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION.to_string(),
                        case_id: String::new(),
                        path: lossy,
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
                continue;
            };
            if is_ambiguous_or_escaping_path(p) {
                if st.escape_set.insert(p.to_string()) {
                    st.prohibited_findings.push(DiagnosticFinding {
                        reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION.to_string(),
                        case_id: String::new(),
                        path: p.to_string(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
                continue;
            }
            if ent.git_mode == "160000" && !allow_submodules {
                st.prohibited_findings.push(DiagnosticFinding {
                    reason_code: REASON_PROHIBITED_CONTROL_MUTATION.to_string(),
                    case_id: String::new(),
                    path: p.to_string(),
                    retryable: false,
                    counterexample: String::new(),
                });
            }
            if ent.lfs_pointer && !allow_lfs {
                st.prohibited_findings.push(DiagnosticFinding {
                    reason_code: REASON_POLICY_VIOLATION.to_string(),
                    case_id: String::new(),
                    path: p.to_string(),
                    retryable: false,
                    counterexample: String::new(),
                });
            }
            if ent.git_mode == "120000" {
                st.manifest_symlinks.insert(canonical_fold_key(p));
            }
            st.record_path_collision(p);
        }
    }

    for d in &normalized_diff.entries {
        if !d.raw.old_path.is_empty() {
            st.inspect_path(pol, &d.raw.old_path, &d.raw.status);
        }
        if !d.raw.new_path.is_empty() && d.raw.new_path != d.raw.old_path {
            st.inspect_path(pol, &d.raw.new_path, &d.raw.status);
        }
        if d.raw.status != "D" && !d.raw.new_path.is_empty() {
            if let Ok(np) = std::str::from_utf8(&d.raw.new_path) {
                if !is_ambiguous_or_escaping_path(np) {
                    st.record_path_collision(np);
                    if d.raw.new_mode == "160000" && !allow_submodules {
                        st.prohibited_findings.push(DiagnosticFinding {
                            reason_code: REASON_PROHIBITED_CONTROL_MUTATION.to_string(),
                            case_id: String::new(),
                            path: np.to_string(),
                            retryable: false,
                            counterexample: String::new(),
                        });
                    }
                    if d.raw.new_mode == "120000" {
                        let resolved = resolve_policy_symlink_target(
                            np,
                            &d.entry.symlink_target,
                            &st.diff_symlinks,
                            &st.manifest_symlinks,
                        );
                        match resolved {
                            Err(_) => {
                                if st.escape_set.insert(np.to_string()) {
                                    st.prohibited_findings.push(DiagnosticFinding {
                                        reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION
                                            .to_string(),
                                        case_id: String::new(),
                                        path: np.to_string(),
                                        retryable: false,
                                        counterexample: String::new(),
                                    });
                                }
                            }
                            Ok(resolved_path) => {
                                let src_zone = classify_zone(pol, np);
                                if is_control_path(pol, np)
                                    || src_zone == Zone::SpecRoot
                                    || src_zone == Zone::Evidence
                                {
                                    st.zone_set.insert(Zone::Ambiguous);
                                    if st.escape_set.insert(np.to_string()) {
                                        st.prohibited_findings.push(DiagnosticFinding {
                                            reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION
                                                .to_string(),
                                            case_id: String::new(),
                                            path: np.to_string(),
                                            retryable: false,
                                            counterexample: String::new(),
                                        });
                                    }
                                } else if resolved_path.is_empty() {
                                    if src_zone != Zone::CodeRoot {
                                        st.zone_set.insert(Zone::Ambiguous);
                                        if st.escape_set.insert(np.to_string()) {
                                            st.prohibited_findings.push(DiagnosticFinding {
                                                reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION
                                                    .to_string(),
                                                case_id: String::new(),
                                                path: np.to_string(),
                                                retryable: false,
                                                counterexample: String::new(),
                                            });
                                        }
                                    }
                                } else {
                                    let dst_zone = classify_zone(pol, &resolved_path);
                                    if dst_zone == Zone::Ambiguous || src_zone != dst_zone {
                                        st.zone_set.insert(Zone::Ambiguous);
                                        if st.escape_set.insert(np.to_string()) {
                                            st.prohibited_findings.push(DiagnosticFinding {
                                                reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION
                                                    .to_string(),
                                                case_id: String::new(),
                                                path: np.to_string(),
                                                retryable: false,
                                                counterexample: String::new(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for d in &st.dir_set {
        if st.leaf_set.contains(d) {
            let pair = format!("{d} (file vs dir)");
            if st.collision_set.insert(pair) {
                st.prohibited_findings.push(DiagnosticFinding {
                    reason_code: REASON_ESCAPING_SYMLINK_OR_COLLISION.to_string(),
                    case_id: String::new(),
                    path: d.clone(),
                    retryable: false,
                    counterexample: String::new(),
                });
            }
        }
    }

    let touched_zones = if st.zone_set.is_empty() {
        None
    } else {
        Some(st.zone_set.into_iter().collect())
    };
    let spec_paths_touched = non_empty_vec(st.spec_set.into_iter().collect());
    let control_paths_touched = non_empty_vec(st.control_set.into_iter().collect());
    let platform_collisions = non_empty_vec(st.collision_set.into_iter().collect());
    let escaping_symlinks = non_empty_vec(st.escape_set.into_iter().collect());

    let class = if !st.prohibited_findings.is_empty() {
        ChangeClass::PolicyViolation
    } else if spec_paths_touched.is_some()
        || control_paths_touched.is_some()
        || !st.review_reasons.is_empty()
    {
        ChangeClass::ReviewRequired
    } else {
        ChangeClass::Ordinary
    };

    Ok(DiffClassificationResult {
        class,
        diff_digest: normalized_diff.diff_digest.clone(),
        touched_zones,
        spec_paths_touched,
        control_paths_touched,
        prohibited_findings: non_empty_vec(st.prohibited_findings),
        review_reasons: non_empty_vec(st.review_reasons),
        platform_collisions,
        escaping_symlinks,
    })
}

fn non_empty_vec<T>(v: Vec<T>) -> Option<Vec<T>> {
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// Explicitly distinguishes why base `.oath/policy.json` was or was not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyLoadStatus {
    Loaded(Box<Policy>),
    Absent,
    Unreadable(String),
    Malformed(String),
}

impl PolicyLoadStatus {
    pub fn as_label(&self) -> &'static str {
        match self {
            PolicyLoadStatus::Loaded(_) => "loaded",
            PolicyLoadStatus::Absent => "absent",
            PolicyLoadStatus::Unreadable(_) => "unreadable",
            PolicyLoadStatus::Malformed(_) => "malformed",
        }
    }

    pub fn policy(&self) -> Option<&Policy> {
        match self {
            PolicyLoadStatus::Loaded(p) => Some(p.as_ref()),
            _ => None,
        }
    }
}

/// Controls how `classify_change` handles missing, unreadable, or malformed base policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyResolutionMode {
    /// Matches pinned Go Mode A (`cmd/oath/check.go`): continues with `pol = None`
    /// while preserving the exact `PolicyLoadStatus` internally.
    #[default]
    ModeACompat,
    /// Protected mode: absent, unreadable, or malformed base policy fails closed as unresolved.
    RequireValidPolicy,
}

/// Options for the high-level embedded `classify_change` entrypoint.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClassifyChangeOptions {
    pub diff_backend: DiffBackendPolicy,
    pub policy_mode: PolicyResolutionMode,
}

/// Full typed result returned by `classify_change` for both `oath-cli` and embedded Oathbound consumers.
#[derive(Debug, Clone)]
pub struct ChangeClassificationReport {
    pub base_commit: String,
    pub base_tree: String,
    pub candidate_commit: String,
    pub candidate_tree: String,
    pub policy_status: PolicyLoadStatus,
    pub manifest: BuiltManifest,
    pub diff: NormalizedDiff,
    pub diff_provenance: DiffProvenance,
    pub classification: DiffClassificationResult,
    pub status: GateStatus,
    pub reason: String,
    pub sanitized_findings: Vec<DiagnosticFinding>,
}

impl ChangeClassificationReport {
    /// Projects the rich internal report into the bounded public `CLISummary` JSON contract.
    pub fn to_cli_summary(&self) -> CLISummary {
        let case_id = if self.status == GateStatus::PolicyViolation {
            self.sanitized_findings
                .first()
                .map(|f| f.case_id.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        CLISummary {
            scope: "check".to_string(),
            mode: DeploymentMode::Local,
            status: self.status,
            reason: self.reason.clone(),
            case_id,
            retryable: false,
            base_commit: self.base_commit.clone(),
            candidate_commit: self.candidate_commit.clone(),
            selected_packages: None,
            full_scope: None,
            open_count: 0,
            findings: if self.sanitized_findings.is_empty() {
                None
            } else {
                Some(self.sanitized_findings.clone())
            },
            receipt_hash: String::new(),
        }
    }
}

/// Reads and parses `.oath/policy.json` strictly from `base.tree_oid` (never from candidate `C`).
pub fn load_base_policy(session: &GitSession, base: &CommitSnapshot) -> PolicyLoadStatus {
    match session.read_blob_at_tree(base.tree_oid, POLICY_REL_PATH) {
        Ok(PathBlobLookup::NotFound) => PolicyLoadStatus::Absent,
        Ok(PathBlobLookup::Symlink { mode_octal, .. }) => PolicyLoadStatus::Unreadable(format!(
            "path {POLICY_REL_PATH:?} is a symlink (mode {mode_octal}), refusing to read as blob"
        )),
        Ok(PathBlobLookup::NotABlob {
            mode_octal,
            object_type,
        }) => PolicyLoadStatus::Unreadable(format!(
            "path {POLICY_REL_PATH:?} is {object_type} (mode {mode_octal}), not a blob"
        )),
        Ok(PathBlobLookup::Blob { bytes, .. }) => match parse_policy(&bytes) {
            Ok(pol) => PolicyLoadStatus::Loaded(Box::new(pol)),
            Err(err) => PolicyLoadStatus::Malformed(err.to_string()),
        },
        Err(err) => PolicyLoadStatus::Unreadable(err.to_string()),
    }
}

/// High-level embedded API shared by `oath-cli` and Oathbound:
/// reads base policy from `B`, builds the full canonical manifest for `C`, diffs `B -> C`,
/// and classifies the change without ever materializing or executing candidate code.
pub fn classify_change(
    session: &GitSession,
    base: &CommitSnapshot,
    candidate: &CommitSnapshot,
    opts: ClassifyChangeOptions,
) -> Result<ChangeClassificationReport, OathError> {
    let policy_status = load_base_policy(session, base);
    if opts.policy_mode == PolicyResolutionMode::RequireValidPolicy {
        match &policy_status {
            PolicyLoadStatus::Loaded(_) => {}
            PolicyLoadStatus::Absent => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_BASELINE_UNAVAILABLE,
                    ".oath/policy.json not found on protected base B",
                    false,
                ));
            }
            PolicyLoadStatus::Unreadable(msg) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_BASELINE_UNAVAILABLE,
                    format!("base .oath/policy.json unreadable: {msg}"),
                    false,
                ));
            }
            PolicyLoadStatus::Malformed(msg) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("base .oath/policy.json malformed: {msg}"),
                    false,
                ));
            }
        }
    }

    let pol = policy_status.policy();
    let allow_submodules = pol.is_some_and(|p| p.allow_submodules);
    let allow_lfs = pol.is_some_and(|p| p.allow_lfs);

    let built_manifest = build_source_manifest(session, candidate, allow_submodules, allow_lfs)?;

    let diff_report = if base.commit_oid == candidate.commit_oid {
        git_core::DiffReport {
            entries: Vec::new(),
            provenance: DiffProvenance {
                backend: git_core::DiffBackendUsed::EqualTrees,
                fallback_reason: None,
                git_subprocesses: 0,
            },
        }
    } else {
        session.diff_trees(base.tree_oid, candidate.tree_oid, opts.diff_backend)?
    };

    let normalized_diff = normalize_diff(&diff_report.entries)?;
    let classification = classify_diff(pol, &normalized_diff, Some(&built_manifest.manifest))?;

    let (status, reason, sanitized_findings) = match classification.class {
        ChangeClass::PolicyViolation => {
            let mut findings: Vec<DiagnosticFinding> = classification
                .prohibited_findings
                .iter()
                .flatten()
                .map(|f| sanitize_peer_finding(f, true))
                .collect();
            if findings.is_empty() {
                findings.push(DiagnosticFinding {
                    reason_code: REASON_POLICY_VIOLATION.to_string(),
                    case_id: String::new(),
                    path: String::new(),
                    retryable: false,
                    counterexample: String::new(),
                });
            }
            let reason = safe_reason_code(&findings[0].reason_code).to_string();
            (GateStatus::PolicyViolation, reason, findings)
        }
        ChangeClass::Inconclusive => {
            let reason = classification
                .review_reasons
                .as_ref()
                .and_then(|v| v.first())
                .filter(|d| !d.reason_code.is_empty())
                .map(|d| safe_reason_code(&d.reason_code))
                .unwrap_or(REASON_ZONE_AMBIGUOUS)
                .to_string();
            let mut findings: Vec<DiagnosticFinding> = classification
                .review_reasons
                .iter()
                .flatten()
                .map(|d| DiagnosticFinding {
                    reason_code: safe_reason_code(&d.reason_code).to_string(),
                    case_id: String::new(),
                    path: d.scope.clone(),
                    retryable: false,
                    counterexample: String::new(),
                })
                .collect();
            if findings.is_empty() {
                findings.push(DiagnosticFinding {
                    reason_code: reason.clone(),
                    case_id: String::new(),
                    path: String::new(),
                    retryable: false,
                    counterexample: String::new(),
                });
            }
            (GateStatus::Inconclusive, reason, findings)
        }
        ChangeClass::ReviewRequired => {
            let reason = if classification
                .spec_paths_touched
                .as_ref()
                .is_some_and(|v| !v.is_empty())
            {
                REASON_SPEC_UNAPPROVED_EDIT.to_string()
            } else {
                REASON_CONTROL_CHANGE_UNAPPROVED.to_string()
            };
            let findings: Vec<DiagnosticFinding> = classification
                .review_reasons
                .iter()
                .flatten()
                .map(|d| DiagnosticFinding {
                    reason_code: safe_reason_code(&d.reason_code).to_string(),
                    case_id: String::new(),
                    path: d.scope.clone(),
                    retryable: false,
                    counterexample: String::new(),
                })
                .collect();
            (GateStatus::ReviewRequired, reason, findings)
        }
        ChangeClass::Ordinary | ChangeClass::PreAuthorized => {
            (GateStatus::Eligible, REASON_OK.to_string(), Vec::new())
        }
    };

    Ok(ChangeClassificationReport {
        base_commit: base.commit_oid.to_hex_string(),
        base_tree: base.tree_oid.to_hex_string(),
        candidate_commit: candidate.commit_oid.to_hex_string(),
        candidate_tree: candidate.tree_oid.to_hex_string(),
        policy_status,
        manifest: built_manifest,
        diff: normalized_diff,
        diff_provenance: diff_report.provenance,
        classification,
        status,
        reason,
        sanitized_findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::normalize_diff;
    use git_core::diff::RawDiffEntry;
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Oath Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@oath.dev")
            .env("GIT_AUTHOR_DATE", "2027-01-01T00:00:00Z")
            .env("GIT_COMMITTER_NAME", "Oath Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@oath.dev")
            .env("GIT_COMMITTER_DATE", "2027-01-01T00:00:00Z")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn parses_repo_policy_and_rejects_duplicate_case_variant_and_unknown_keys() {
        let pol_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join(".oath/policy.json");
        let raw = fs::read(&pol_path).expect("read repo .oath/policy.json");
        let pol = parse_policy(&raw).expect("parse repo policy");
        assert_eq!(pol.schema_version, SCHEMA_VERSION_POLICY);
        assert_eq!(pol.digest.len(), 64);

        // Duplicate / case-colliding / unknown keys must be rejected.
        let mut s = String::from_utf8(raw).unwrap();
        let dup = s.replacen("\"mode\": \"B1\",", "\"mode\": \"B1\", \"MODE\": \"A\",", 1);
        assert!(parse_policy(dup.as_bytes()).is_err());

        let unknown = s.replacen("\"mode\": \"B1\",", "\"mode\": \"B1\", \"extra_field\": 1,", 1);
        assert!(parse_policy(unknown.as_bytes()).is_err());

        s = s.replacen("\"mode\": \"B1\",", "\"Mode\": \"B1\",", 1);
        assert!(parse_policy(s.as_bytes()).is_err());
    }

    #[test]
    fn checks_both_ends_of_moves_and_prohibited_precedence() {
        // Rename go.mod -> src/notes.txt must STILL be flagged as review_required!
        let diff_move = normalize_diff(&[RawDiffEntry {
            status: "R".into(),
            old_path: b"go.mod".to_vec(),
            new_path: b"src/notes.txt".to_vec(),
            old_mode: "100644".into(),
            new_mode: "100644".into(),
            old_oid: "1".repeat(40),
            new_oid: "1".repeat(40),
            symlink_target: Vec::new(),
        }])
        .unwrap();
        let res = classify_diff(None, &diff_move, None).unwrap();
        assert_eq!(res.class, ChangeClass::ReviewRequired);
        assert_eq!(res.control_paths_touched, Some(vec!["go.mod".to_string()]));

        // Combined control + prohibited -> policy_violation takes precedence!
        let diff_comb = normalize_diff(&[
            RawDiffEntry {
                status: "M".into(),
                old_path: b"Cargo.toml".to_vec(),
                new_path: b"Cargo.toml".to_vec(),
                old_mode: "100644".into(),
                new_mode: "100644".into(),
                old_oid: "1".repeat(40),
                new_oid: "2".repeat(40),
                symlink_target: Vec::new(),
            },
            RawDiffEntry {
                status: "A".into(),
                old_path: Vec::new(),
                new_path: b"sub/build.rs".to_vec(),
                old_mode: "000000".into(),
                new_mode: "100644".into(),
                old_oid: "0".repeat(40),
                new_oid: "3".repeat(40),
                symlink_target: Vec::new(),
            },
        ])
        .unwrap();
        let res_comb = classify_diff(None, &diff_comb, None).unwrap();
        assert_eq!(res_comb.class, ChangeClass::PolicyViolation);
        assert!(res_comb.control_paths_touched.is_some());
        assert!(res_comb.prohibited_findings.is_some());
    }

    #[test]
    fn unicode_normalization_and_trailing_dots_spaces_fold_equivalently() {
        assert_eq!(canonical_fold_key("straße.txt"), canonical_fold_key("STRASSE.txt"));
        assert_eq!(canonical_fold_key("λόγος.txt"), canonical_fold_key("λόγοσ.txt"));
        assert_eq!(canonical_fold_key("caf\u{00e9}.txt"), canonical_fold_key("cafe\u{0301}.txt"));
        assert_eq!(canonical_fold_key("\u{d55c}.txt"), canonical_fold_key("\u{1112}\u{1161}\u{11ab}.txt"));
        assert_eq!(canonical_fold_key("Cargo.toml. "), canonical_fold_key("cargo.toml"));
        assert!(is_control_path(None, "CARGO.TOML. "));
    }

    #[test]
    fn distinguishes_absent_malformed_and_valid_base_policy_and_blocks_self_authorization() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        run_git(repo, &["init", "-b", "main"]);
        fs::create_dir_all(repo.join(".oath")).unwrap();
        fs::write(repo.join(".oath/policy.json"), "{broken json").unwrap();
        fs::write(repo.join("a.txt"), "v1\n").unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "malformed base"]);
        let b = run_git(repo, &["rev-parse", "HEAD"]);

        fs::write(repo.join("a.txt"), "v2\n").unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "edit"]);
        let c = run_git(repo, &["rev-parse", "HEAD"]);

        let sess = GitSession::open(repo).unwrap();
        let snap = sess.open_snapshot(&b, &c).unwrap();

        // Mode A compat succeeds while recording Malformed status internally.
        let r_compat = classify_change(
            &sess,
            &snap.base,
            &snap.candidate,
            ClassifyChangeOptions {
                diff_backend: DiffBackendPolicy::Auto,
                policy_mode: PolicyResolutionMode::ModeACompat,
            },
        )
        .unwrap();
        assert_eq!(r_compat.policy_status.as_label(), "malformed");
        assert_eq!(r_compat.status, GateStatus::Eligible);

        // Protected mode fails closed on malformed base policy.
        let err = classify_change(
            &sess,
            &snap.base,
            &snap.candidate,
            ClassifyChangeOptions {
                diff_backend: DiffBackendPolicy::Auto,
                policy_mode: PolicyResolutionMode::RequireValidPolicy,
            },
        )
        .unwrap_err();
        let (st, rc, _) = err.gate_details(GateStatus::Inconclusive, REASON_POLICY_VIOLATION);
        assert_eq!(st, GateStatus::Inconclusive);
        assert_eq!(rc, REASON_INVALID_SIGNATURE_OR_SCHEMA);
    }

    #[test]
    fn corpus_policy_classification_matches_go_reference_field_for_field() {
        let corpus_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("conformance/fixtures/corpus.json");
        let raw = fs::read_to_string(&corpus_path).expect("read corpus.json");
        let entries: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        let mut checked = 0;
        for entry in &entries {
            let internal = &entry["internal"];
            let Some(exp_cls_val) = internal.get("classification").filter(|v| !v.is_null()) else {
                continue;
            };
            // Only test fixtures with no custom base policy here (loaded-policy ones are tested end-to-end in conformance runner).
            if internal["policy_load_status"].as_str() == Some("loaded") {
                continue;
            }
            let manifest: Option<SourceManifest> = internal
                .get("manifest")
                .filter(|v| !v.is_null())
                .map(|v| serde_json::from_value(v.clone()).unwrap());
            let raw_diffs: Vec<RawDiffEntry> = internal["diff_entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| RawDiffEntry {
                    status: d["status"].as_str().unwrap().to_string(),
                    old_path: BASE64_STANDARD.decode(d["old_path_base64"].as_str().unwrap()).unwrap(),
                    new_path: BASE64_STANDARD.decode(d["new_path_base64"].as_str().unwrap()).unwrap(),
                    old_mode: d["old_mode"].as_str().unwrap().to_string(),
                    new_mode: d["new_mode"].as_str().unwrap().to_string(),
                    old_oid: d["old_oid"].as_str().unwrap().to_string(),
                    new_oid: d["new_oid"].as_str().unwrap().to_string(),
                    symlink_target: BASE64_STANDARD.decode(d["symlink_target_base64"].as_str().unwrap()).unwrap(),
                })
                .collect();
            let norm_diff = normalize_diff(&raw_diffs).unwrap();
            let actual = classify_diff(None, &norm_diff, manifest.as_ref()).unwrap();
            let expected: DiffClassificationResult = serde_json::from_value(exp_cls_val.clone()).unwrap();
            assert_eq!(actual, expected, "classification mismatch on {}", entry["name"]);
            checked += 1;
        }
        assert!(checked >= 15, "expected >= 15 corpus classification matches, got {checked}");
    }
}
