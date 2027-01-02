//! Shared CLI helpers ported faithfully from `cmd/oath/helpers.go`.

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use git_core::{GitError, GitSession, Oid, PathBlobLookup};
use oath_core::{
    build_source_manifest, canonicalize_json, classify_zone, compute_authoritative_view_digest,
    is_policy_weaker as core_is_policy_weaker, parse_policy, safe_reason_code, AuthoritativeView,
    DSSEEnvelope, DeploymentMode, GateStatus, InTotoStatement, OathError, Policy, SignerIdentity,
    SourceManifest, Zone, REASON_BASELINE_UNAVAILABLE, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_ORACLE_NOT_QUALIFIED, REASON_POLICY_VIOLATION,
};
use oath_evidence::{
    decode_strict_json, load_ed25519_private_key as evidence_load_ed25519_private_key,
    parse_allowed_signers,
    sign_admission_receipt_envelope as evidence_sign_admission_receipt_envelope,
    verify_admission_receipt_envelope as evidence_verify_admission_receipt_envelope,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_TARGET_REF: &str = "refs/heads/main";
pub const POLICY_REL_PATH: &str = ".oath/policy.json";
pub const SIGNERS_REL_PATH: &str = ".oath/allowed_signers";
pub const REVOCATIONS_REL_PATH: &str = ".oath/revocations";
pub const ORACLES_REL_PATH: &str = ".oath/oracles.json";
pub const MAX_INPUT_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const MAX_SPEC_STDIN_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const MAX_JSON_OUTPUT_BYTES: usize = 1024 * 1024; // 1 MiB

/// Strict publisher/gate role allowlist for DSSE-signed AdmissionReceipt envelopes (P0-11).
#[allow(dead_code)]
pub const ALLOWED_ADMISSION_ROLES: &[&str] =
    &["publisher", "ci-gate", "gate", "admin", "maintainer"];

/// Returns the Go-style `<os>/<arch>` platform identifier.
pub fn default_platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    };
    format!("{os}/{arch}")
}

/// Writes a diagnostic line to stderr unless `--quiet` is active.
pub fn log_diag<W: Write>(stderr: &mut W, quiet: bool, msg: &str) {
    if !quiet {
        let _ = writeln!(stderr, "oath: {msg}");
    }
}

/// Encodes `value` as strict JCS canonical JSON with a trailing newline, capped at 1 MiB.
pub fn emit_json<W: Write, T: Serialize>(stdout: &mut W, value: &T) -> Result<(), String> {
    let raw = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    let canon = canonicalize_json(&raw).unwrap_or(raw);
    if canon.len() > MAX_JSON_OUTPUT_BYTES {
        return Err(format!("JSON output exceeds {MAX_JSON_OUTPUT_BYTES} bytes"));
    }
    stdout.write_all(&canon).map_err(|e| e.to_string())?;
    stdout.write_all(b"\n").map_err(|e| e.to_string())?;
    Ok(())
}

/// Reads at most `max_bytes` from `reader`, failing if input exceeds the limit.
pub fn read_bounded<R: Read>(reader: &mut R, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "input exceeds maximum allowed size of {max_bytes} bytes"
        ));
    }
    Ok(buf)
}

/// Reads a file up to `max_bytes`.
pub fn read_file_bounded(path: impl AsRef<Path>, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut f = File::open(path.as_ref()).map_err(|e| e.to_string())?;
    read_bounded(&mut f, max_bytes)
}

/// Writes `data` atomically to `path` via sibling temp file + fsync + chmod + rename + dir fsync.
pub fn write_file_atomic(path: impl AsRef<Path>, data: &[u8], perm: u32) -> Result<(), String> {
    let path = path.as_ref();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".oath-tmp-")
        .tempfile_in(dir)
        .map_err(|e| e.to_string())?;
    tmp.write_all(data).map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(perm))
            .map_err(|e| e.to_string())?;
    }
    let _ = perm;

    tmp.persist(path).map_err(|e| e.error.to_string())?;

    #[cfg(unix)]
    if let Ok(d) = OpenOptions::new().read(true).open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Computes the canonical digest of an `AuthoritativeView`, returning empty string on error.
pub fn compute_view_digest(view: &AuthoritativeView) -> String {
    compute_authoritative_view_digest(view).unwrap_or_default()
}

/// Enforces module-relative package arguments (P0-10):
/// allows `.`, `./...`, `./<clean-subpath>`, or `./<clean-subpath>/...`.
pub fn is_allowed_package_arg(pkg: &str) -> Result<(), OathError> {
    if pkg.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "package argument must not be empty",
            false,
        ));
    }
    if pkg.starts_with('-') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("package argument {pkg:?} must not start with '-'"),
            false,
        ));
    }
    if pkg
        .chars()
        .any(|c| matches!(c, '\\' | '\0' | '\t' | '\n' | '\r' | ' '))
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("package argument {pkg:?} contains disallowed characters"),
            false,
        ));
    }
    if pkg == "." || pkg == "./..." {
        return Ok(());
    }
    let Some(mut sub) = pkg.strip_prefix("./") else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("package argument {pkg:?} must be module-relative ('.', './...', or './<subpath>')"),
            false,
        ));
    };
    if let Some(stripped) = sub.strip_suffix("/...") {
        sub = stripped;
    }
    if sub.is_empty() || sub == "." || sub.starts_with('/') || sub.ends_with('/') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("package argument {pkg:?} is not a clean module-relative path"),
            false,
        ));
    }
    for seg in sub.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == "..." {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("package argument {pkg:?} contains disallowed path segment {seg:?}"),
                false,
            ));
        }
    }
    if clean_posix_path(sub) != sub {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("package argument {pkg:?} is not in canonical clean form"),
            false,
        ));
    }
    Ok(())
}

fn clean_posix_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// Signs an `AdmissionReceipt` inside an in-toto v1 DSSE envelope (P0-11).
pub fn sign_admission_receipt_envelope(
    rec: &oath_core::AdmissionReceipt,
    key_id: &str,
    priv_key: &SigningKey,
) -> Result<DSSEEnvelope, OathError> {
    evidence_sign_admission_receipt_envelope(rec, key_id, priv_key)
}

/// Verifies a DSSE-signed `AdmissionReceipt` envelope against trusted `allowed_signers` (P0-11).
pub fn verify_admission_receipt_envelope(
    env: &DSSEEnvelope,
    allowed_signers: &[SignerIdentity],
) -> Result<(oath_core::AdmissionReceipt, SignerIdentity), OathError> {
    evidence_verify_admission_receipt_envelope(env, allowed_signers)
}

/// Computes a deterministic SHA-256 over all `spec_root` entries in `manifest`.
pub fn compute_spec_digest(pol: Option<&Policy>, manifest: Option<&SourceManifest>) -> String {
    let mut entries: Vec<(&str, &str, &str, &str)> = Vec::new();
    if let Some(m) = manifest {
        for ent in &m.entries {
            if let Ok(raw_path) = base64::engine::general_purpose::STANDARD.decode(&ent.path_base64)
            {
                let path_str = String::from_utf8_lossy(&raw_path);
                if classify_zone(pol, &path_str) == Zone::SpecRoot {
                    entries.push((
                        &ent.path_base64,
                        &ent.git_mode,
                        &ent.object_type,
                        &ent.sha256,
                    ));
                }
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut hasher = Sha256::new();
    hasher.update(b"oath.spec-digest/v1\n");
    for (p, mode, ot, h) in entries {
        hasher.update(format!("{p}\t{mode}\t{ot}\t{h}\n").as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Reports whether `path` is lexically or via symlink resolution inside `dir`.
/// Fails closed (`true`) if path resolution errors.
pub fn is_path_inside_dir(path: impl AsRef<Path>, dir: impl AsRef<Path>) -> bool {
    let Ok(abs_path) = absolutize(path.as_ref()) else {
        return true;
    };
    let Ok(abs_dir) = absolutize(dir.as_ref()) else {
        return true;
    };
    if check_lexical_inside(&abs_path, &abs_dir) {
        return true;
    }
    let Ok(res_dir) = resolve_path_through_symlinks(&abs_dir) else {
        return true;
    };
    let Ok(res_path) = resolve_path_through_symlinks(&abs_path) else {
        return true;
    };
    check_lexical_inside(&res_path, &res_dir)
}

fn absolutize(p: &Path) -> Result<PathBuf, std::io::Error> {
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

fn check_lexical_inside(abs_path: &Path, abs_dir: &Path) -> bool {
    abs_path == abs_dir || abs_path.starts_with(abs_dir)
}

fn resolve_path_through_symlinks(abs_path: &Path) -> Result<PathBuf, std::io::Error> {
    match fs::canonicalize(abs_path) {
        Ok(p) => Ok(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut suffix: Vec<std::ffi::OsString> = Vec::new();
            let mut cur = abs_path.to_path_buf();
            loop {
                let Some(parent) = cur.parent() else {
                    return Ok(abs_path.to_path_buf());
                };
                if parent == cur {
                    return Ok(abs_path.to_path_buf());
                }
                if let Some(name) = cur.file_name() {
                    suffix.push(name.to_os_string());
                }
                cur = parent.to_path_buf();
                match fs::canonicalize(&cur) {
                    Ok(mut resolved) => {
                        for part in suffix.into_iter().rev() {
                            resolved.push(part);
                        }
                        return Ok(resolved);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err),
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// Reports whether `override_pol` weakens any mandatory control or floor relative to `base`.
pub fn is_policy_weaker(base: &Policy, override_pol: &Policy) -> bool {
    core_is_policy_weaker(Some(base), Some(override_pol))
}

/// Reads a regular blob at `rel_path` in commit `oid` via Gitoxide without subprocesses.
/// Returns `Ok(None)` if not found.
pub fn read_blob_at_commit(
    session: &GitSession,
    oid: Oid,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, OathError> {
    let snap = session.open_commit(oid).map_err(git_err_to_oath)?;
    match session.read_blob_at_tree(snap.tree_oid, rel_path) {
        Ok(PathBlobLookup::Blob { bytes, .. }) => Ok(Some(bytes)),
        Ok(PathBlobLookup::NotFound) => Ok(None),
        Ok(PathBlobLookup::Symlink { .. }) => Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("control path {rel_path:?} must not be a symlink"),
            false,
        )),
        Ok(PathBlobLookup::NotABlob { object_type, .. }) => Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("control path {rel_path:?} is not a regular blob (got {object_type})"),
            false,
        )),
        Err(e) => Err(git_err_to_oath(e)),
    }
}

/// Convenience wrapper for `read_blob_at_commit` taking a hex commit OID string.
pub fn read_blob_at_hex(
    session: &GitSession,
    commit_hex: &str,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, OathError> {
    let oid = Oid::from_hex(commit_hex).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
            format!("invalid commit OID {commit_hex:?}: {e}"),
            false,
        )
    })?;
    read_blob_at_commit(session, oid, rel_path)
}

/// Converts a `GitError` into an `OathError` preserving fail-closed reason codes.
pub fn git_err_to_oath(err: GitError) -> OathError {
    match err {
        GitError::SubmoduleRejected(msg) => OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            msg,
            false,
        ),
        GitError::PolicyViolation(msg) => OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            msg,
            false,
        ),
        GitError::InvalidRefName(msg) => OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            msg,
            false,
        ),
        GitError::RefStale { ref_name, detail } => OathError::gate(
            GateStatus::Stale,
            oath_core::REASON_HEAD_ADVANCED,
            format!("ref {ref_name} stale: {detail}"),
            true,
        ),
        other => OathError::gate(
            GateStatus::Inconclusive,
            oath_core::REASON_INFRA_FAULT,
            other.to_string(),
            true,
        ),
    }
}

/// Enforces R01: policy is loaded strictly from protected view `B`.
pub fn load_protected_policy(
    session: &GitSession,
    base_oid: &str,
    explicit_path: &str,
    mode: DeploymentMode,
) -> Result<(Policy, &'static str), OathError> {
    let base_raw = if !base_oid.is_empty() {
        read_blob_at_hex(session, base_oid, POLICY_REL_PATH)?
    } else {
        None
    };
    let base_pol = match base_raw {
        Some(raw) => Some(parse_policy(&raw)?),
        None => None,
    };

    if !explicit_path.is_empty() {
        let exp_raw = read_file_bounded(explicit_path, MAX_INPUT_FILE_BYTES).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("read --policy {explicit_path:?}: {e}"),
                false,
            )
        })?;
        let exp_pol = parse_policy(&exp_raw)?;
        if let Some(base) = base_pol {
            if is_policy_weaker(&base, &exp_pol) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    oath_core::REASON_ASSURANCE_DOWNGRADE,
                    "caller-supplied policy weakens protected baseline policy on B",
                    false,
                ));
            }
            if mode == DeploymentMode::Enforced && exp_pol.digest != base.digest {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "caller-supplied policy differs from protected baseline policy on B in B2 mode",
                    false,
                ));
            }
            return Ok((base, "base"));
        }
        // Policy absent on B: reject candidate-tree policy attempting to authorize itself (R01).
        if is_path_inside_dir(explicit_path, session.repo_root()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "candidate-tree policy cannot authorize itself when .oath/policy.json is absent on B",
                false,
            ));
        }
        if mode == DeploymentMode::Enforced {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_BASELINE_UNAVAILABLE,
                "B2 enforcement requires .oath/policy.json committed on protected base B",
                false,
            ));
        }
        return Ok((exp_pol, "bootstrap"));
    }

    match base_pol {
        Some(base) => Ok((base, "base")),
        None => Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
            ".oath/policy.json not found on protected base B",
            false,
        )),
    }
}

/// Enforces P0-01: loads `.oath/allowed_signers` AND `.oath/revocations` from protected base `B`.
pub fn load_allowed_signers(
    session: Option<&GitSession>,
    base_oid: &str,
    explicit_path: &str,
    mode: DeploymentMode,
) -> Result<Vec<SignerIdentity>, OathError> {
    if !explicit_path.is_empty() && mode == DeploymentMode::Enforced {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "--allowed-signers override is forbidden in mode B2; commit trust roots on protected base B",
            false,
        ));
    }

    let mut base_signers = Vec::new();
    let mut revocations = Vec::new();
    let mut base_exists = false;

    if let Some(sess) = session
        && !base_oid.is_empty()
    {
        if let Some(raw) = read_blob_at_hex(sess, base_oid, SIGNERS_REL_PATH)? {
            base_exists = true;
            base_signers = parse_allowed_signers(&raw)?;
        }
        if let Some(rev_raw) = read_blob_at_hex(sess, base_oid, REVOCATIONS_REL_PATH)? {
            let mut parsed_rev = parse_allowed_signers(&rev_raw)?;
            for s in &mut parsed_rev {
                s.revoked = true;
            }
            revocations.extend(parsed_rev);
        }
    }

    if !explicit_path.is_empty() {
        if base_exists {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "--allowed-signers cannot override existing .oath/allowed_signers on protected base B",
                false,
            ));
        }
        if let Some(sess) = session
            && is_path_inside_dir(explicit_path, sess.repo_root())
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "candidate-tree allowed_signers cannot supply trust root",
                false,
            ));
        }
        let raw = read_file_bounded(explicit_path, MAX_INPUT_FILE_BYTES).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("read --allowed-signers {explicit_path:?}: {e}"),
                false,
            )
        })?;
        let mut parsed = parse_allowed_signers(&raw)?;
        parsed.extend(revocations);
        return Ok(parsed);
    }

    if !base_exists && revocations.is_empty() {
        return Ok(Vec::new());
    }
    base_signers.extend(revocations);
    Ok(base_signers)
}

/// Loads qualified `OracleControl` entries from protected base `B` (`.oath/oracles.json`)
/// or an explicit `--oracles` path in B1 bootstrap only (P0-15, P0-R3).
pub fn load_oracles(
    session: Option<&GitSession>,
    base_oid: &str,
    explicit_path: &str,
    mode: DeploymentMode,
) -> Result<Vec<oath_core::OracleControl>, OathError> {
    let mut base_raw: Option<Vec<u8>> = None;
    if let Some(sess) = session
        && !base_oid.is_empty()
    {
        base_raw = read_blob_at_hex(sess, base_oid, ORACLES_REL_PATH)?;
    }

    if !explicit_path.is_empty() {
        if mode == DeploymentMode::Enforced {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "--oracles override is forbidden in mode B2; commit .oath/oracles.json on protected base B",
                false,
            ));
        }
        if base_raw.is_some() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "--oracles cannot override existing .oath/oracles.json on protected base B",
                false,
            ));
        }
        if let Some(sess) = session
            && is_path_inside_dir(explicit_path, sess.repo_root())
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "candidate-tree oracles file cannot authorize itself",
                false,
            ));
        }
        let raw = read_file_bounded(explicit_path, MAX_INPUT_FILE_BYTES).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_ORACLE_NOT_QUALIFIED,
                format!("read --oracles {explicit_path:?}: {e}"),
                false,
            )
        })?;
        return decode_strict_json(&raw);
    }

    match base_raw {
        Some(raw) => decode_strict_json(&raw),
        None => Ok(Vec::new()),
    }
}

/// Returns sorted distinct non-revoked signer principals.
pub fn configured_required_signers(allowed: &[SignerIdentity]) -> Vec<String> {
    let set: BTreeSet<String> = allowed
        .iter()
        .filter(|s| !s.revoked && !s.principal.trim().is_empty())
        .map(|s| s.principal.clone())
        .collect();
    set.into_iter().collect()
}

/// Checks whether an in-toto statement contains a subject matching `want_hex` SHA-256.
pub fn statement_has_subject_sha256(stmt: &InTotoStatement, want_hex: &str) -> bool {
    if want_hex.is_empty() {
        return false;
    }
    stmt.subject
        .iter()
        .any(|s| s.digest.get("sha256").map(String::as_str) == Some(want_hex))
}

/// Reads and strictly decodes a DSSE envelope JSON file.
pub fn load_dsse_envelope_file(path: impl AsRef<Path>) -> Result<DSSEEnvelope, OathError> {
    let raw = read_file_bounded(path.as_ref(), MAX_INPUT_FILE_BYTES).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("read DSSE envelope {:?}: {e}", path.as_ref()),
            false,
        )
    })?;
    decode_strict_json(&raw)
}

/// Loads an Ed25519 private key strictly from a regular, non-symlink, owner-only file (P2-01).
pub fn load_ed25519_private_key(spec: &str) -> Result<SigningKey, OathError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "private key file path is empty",
            false,
        ));
    }
    evidence_load_ed25519_private_key(trimmed)
}

/// Extracts `(status, safe_reason_code, retryable)` from an `OathError`.
pub fn gate_err_details(
    err: &OathError,
    fallback_status: GateStatus,
    fallback_reason: &'static str,
) -> (GateStatus, String, bool) {
    let (st, rc, retry) = err.gate_details(fallback_status, fallback_reason);
    (st, safe_reason_code(rc).to_string(), retry)
}

/// Lists `.json` files directly inside `dir`, sorted lexicographically.
pub fn list_json_files_sorted(dir: impl AsRef<Path>) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir.as_ref()).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.ends_with(".json"))
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Builds a `SourceManifest` for commit `oid` via Gitoxide without subprocesses.
pub fn build_manifest_at_hex(
    session: &GitSession,
    commit_hex: &str,
    allow_submodules: bool,
    allow_lfs: bool,
) -> Result<SourceManifest, OathError> {
    let oid = Oid::from_hex(commit_hex).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
            format!("invalid commit OID {commit_hex:?}: {e}"),
            false,
        )
    })?;
    let snap = session.open_commit(oid).map_err(git_err_to_oath)?;
    build_source_manifest(session, &snap, allow_submodules, allow_lfs).map(|b| b.manifest)
}

/// Truncates a hex string to at most `n` bytes for human-readable summaries.
pub fn short_hex(s: &str, n: usize) -> &str {
    if s.len() <= n {
        s
    } else {
        &s[..n]
    }
}

/// Encodes a `std::time::SystemTime` or `chrono::DateTime<Utc>` string helper.
#[allow(dead_code)]
pub fn now_utc_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Convenience helper checking whether `s` is a valid lowercase 40- or 64-char hex OID.
pub fn is_lower_hex_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks whether `oid` is an all-zero hex OID (40 or 64 zeros).
pub fn is_zero_hex_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64) && oid.bytes().all(|b| b == b'0')
}
