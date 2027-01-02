//! Quarantined auditor-only `0700`/`0600` storage with root-down ancestor safety checks,
//! atomic writes, `O_NOFOLLOW` reads, and full SHA-256 integrity verification (R52, P2-P0-1, P2-P1-2)
//! matching `internal/receipt/audit_store.go`.

use crate::audit::{build_audit_record, is_lower_hex_sha256, SCHEMA_VERSION_AUDIT};
use crate::dsse::decode_strict_json;
use crate::keys::O_NOFOLLOW;
use oath_core::jcs::sha256_hex;
use oath_core::{
    AuditRecord, Counter, GateStatus, OathError, REASON_ESCAPING_SYMLINK_OR_COLLISION,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_POLICY_VIOLATION,
};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Default cap on stored raw audit blob bytes per entry (1 MiB).
pub const DEFAULT_MAX_AUDIT_BYTES: usize = 1 << 20;
pub const DEFAULT_AUDIT_RETENTION: &str = "90d";
const MAX_AUDIT_META_FILE_BYTES: u64 = 64 * 1024;
const MAX_AUDIT_READ_BLOB_HARD_LIMIT: u64 = 16 << 20;

/// Quarantines raw sensitive diagnostics and logs strictly inside `audit_dir`
/// (owner-only `0700` directory, `0600` files, atomic rename, root-down symlink rejection).
pub fn write_audit_entry(
    audit_dir: impl AsRef<Path>,
    raw: &[u8],
    max_bytes: Option<usize>,
    reason_code: &str,
    retention_policy: &str,
) -> Result<AuditRecord, OathError> {
    let dir = ensure_private_audit_dir(audit_dir.as_ref())?;
    let cap = max_bytes.or(Some(DEFAULT_MAX_AUDIT_BYTES));
    let retention = if retention_policy.trim().is_empty() {
        DEFAULT_AUDIT_RETENTION
    } else {
        retention_policy
    };

    let (rec, stored) = build_audit_record(raw, cap, reason_code, retention);
    if !is_valid_audit_id(&rec.audit_id) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid generated audit ID {:?}", rec.audit_id),
            false,
        ));
    }

    let mut meta_bytes = serde_json::to_vec_pretty(&rec).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("marshal audit record: {e}"),
            false,
        )
    })?;
    meta_bytes.push(b'\n');

    let blob_path = dir.join(format!("{}.blob", rec.audit_id));
    let meta_path = dir.join(format!("{}.meta.json", rec.audit_id));
    write_audit_file_atomic(&blob_path, &stored)?;
    write_audit_file_atomic(&meta_path, &meta_bytes)?;
    Ok(rec)
}

/// Reads and integrity-checks a quarantined `AuditRecord` and its bounded raw blob
/// strictly from `audit_dir` (for authorized auditor inspection only).
pub fn read_audit_record(
    audit_dir: impl AsRef<Path>,
    audit_id: &str,
) -> Result<(AuditRecord, Vec<u8>), OathError> {
    if !is_valid_audit_id(audit_id) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid audit_id {audit_id:?}"),
            false,
        ));
    }
    let dir = verify_existing_private_audit_dir(audit_dir.as_ref())?;

    let meta_path = dir.join(format!("{audit_id}.meta.json"));
    let blob_path = dir.join(format!("{audit_id}.blob"));

    let meta_raw = read_audit_file_no_follow(&meta_path, MAX_AUDIT_META_FILE_BYTES)?;
    let rec: AuditRecord = decode_strict_json(&meta_raw).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("decode audit metadata {audit_id:?}: {e}"),
            false,
        )
    })?;
    if rec.audit_id != audit_id
        || rec.schema_version != SCHEMA_VERSION_AUDIT
        || !is_lower_hex_sha256(&rec.integrity_digest)
        || rec.audit_id != format!("audit-{}", &rec.integrity_digest[..16])
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("audit metadata mismatch for {audit_id:?}"),
            false,
        ));
    }

    let blob_raw = read_audit_file_no_follow(&blob_path, MAX_AUDIT_READ_BLOB_HARD_LIMIT)?;
    let got_digest = sha256_hex(&blob_raw);
    if !rec.truncated {
        if got_digest != rec.integrity_digest || Counter(blob_raw.len() as u64) != rec.byte_size {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("audit blob integrity mismatch for {audit_id:?}"),
                false,
            ));
        }
        if !rec.stored_digest.is_empty()
            && (rec.stored_digest != rec.integrity_digest || rec.stored_byte_size != rec.byte_size)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("audit stored digest metadata mismatch for {audit_id:?}"),
                false,
            ));
        }
    } else {
        // P2-P1-2: Truncated blobs MUST still pass full SHA-256 content + byte-length verification.
        if !is_lower_hex_sha256(&rec.stored_digest) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("truncated audit metadata {audit_id:?} missing valid stored_digest"),
                false,
            ));
        }
        if rec.stored_byte_size >= rec.byte_size
            || Counter(blob_raw.len() as u64) != rec.stored_byte_size
            || got_digest != rec.stored_digest
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("truncated audit blob integrity mismatch for {audit_id:?}"),
                false,
            ));
        }
    }
    Ok((rec, blob_raw))
}

/// Verifies that every existing component of `audit_dir` (from root down to `audit_dir`)
/// is a non-symlink directory, that ancestors are not world-writable without sticky bit,
/// and that an existing `audit_dir` has owner-only permissions (`mode & 0o077 == 0`),
/// without creating any directories on disk (R52, P2-P0-1).
pub fn validate_audit_dir_path(audit_dir: impl AsRef<Path>) -> Result<(), OathError> {
    let abs_dir = resolve_abs_audit_dir(audit_dir.as_ref())?;
    check_audit_path_ancestors(&abs_dir)?;
    match fs::symlink_metadata(&abs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("refusing symlink audit directory {abs_dir:?}"),
                    false,
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("audit path {abs_dir:?} is not a directory"),
                    false,
                ));
            }
            let perm = meta.permissions().mode() & 0o777;
            if perm & 0o077 != 0 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("audit directory {abs_dir:?} must be owner-only 0700 (mode {perm:04o})"),
                    false,
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("stat audit directory {abs_dir:?}: {e}"),
            false,
        )),
    }
}

/// Atomically writes a `0600` JSON file inside a verified owner-only `0700` directory
/// for R52/R62 private state such as verified outcome caches.
pub fn write_private_json_file(
    dir: impl AsRef<Path>,
    filename: &str,
    data: &[u8],
) -> Result<(), OathError> {
    if !is_safe_private_json_filename(filename) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid private filename {filename:?}"),
            false,
        ));
    }
    let safe_dir = ensure_private_audit_dir(dir.as_ref())?;
    write_audit_file_atomic(&safe_dir.join(filename), data)
}

/// Reads a regular non-symlink JSON file from an existing verified owner-only `0700`
/// directory using `O_NOFOLLOW` (R52/R62). Returns `Ok(None)` when absent.
pub fn read_private_json_file(
    dir: impl AsRef<Path>,
    filename: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, OathError> {
    if !is_safe_private_json_filename(filename) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid private filename {filename:?}"),
            false,
        ));
    }
    validate_audit_dir_path(dir.as_ref())?;
    let abs_dir = resolve_abs_audit_dir(dir.as_ref())?;
    match fs::symlink_metadata(&abs_dir) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat private dir {abs_dir:?}: {e}"),
                false,
            ));
        }
    }
    let safe_dir = verify_existing_private_audit_dir(&abs_dir)?;
    let target = safe_dir.join(filename);
    match fs::symlink_metadata(&target) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat private file {target:?}: {e}"),
                false,
            ));
        }
    }
    read_audit_file_no_follow(&target, max_bytes).map(Some)
}

fn is_valid_audit_id(id: &str) -> bool {
    match id.strip_prefix("audit-") {
        Some(hex_part) => {
            hex_part.len() == 16
                && hex_part
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

fn is_safe_private_json_filename(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name.ends_with(".json")
        || name.contains(['/', '\\'])
    {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn resolve_abs_audit_dir(audit_dir: &Path) -> Result<PathBuf, OathError> {
    let raw = audit_dir.to_str().unwrap_or("");
    if raw.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "audit directory must be non-empty",
            false,
        ));
    }
    let path = Path::new(raw.trim());
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("resolve audit dir {audit_dir:?}: {e}"),
                    false,
                )
            })?
            .join(path)
    };
    // Lexical clean (matching Go's filepath.Abs/Clean) WITHOUT resolving symlinks.
    let mut cleaned = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    if cleaned.as_os_str().is_empty() {
        cleaned.push(Component::RootDir.as_os_str());
    }
    Ok(cleaned)
}

fn check_audit_path_ancestors(abs_path: &Path) -> Result<(), OathError> {
    let components: Vec<_> = abs_path.components().collect();
    let mut cur = PathBuf::new();
    for (i, comp) in components.iter().enumerate() {
        cur.push(comp.as_os_str());
        let is_root = matches!(comp, Component::RootDir);
        let is_last = i + 1 == components.len();
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("stat audit path component {cur:?}: {e}"),
                    false,
                ));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlink component {cur:?} in audit path"),
                false,
            ));
        }
        if !is_last && !is_root {
            if !meta.file_type().is_dir() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("ancestor {cur:?} of audit directory is not a directory"),
                    false,
                ));
            }
            let mode = meta.permissions().mode();
            if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "ancestor {cur:?} of audit directory is world-writable without sticky bit (mode {:04o})",
                        mode & 0o777
                    ),
                    false,
                ));
            }
        }
    }
    Ok(())
}

fn ensure_private_audit_dir(audit_dir: &Path) -> Result<PathBuf, OathError> {
    let abs_dir = resolve_abs_audit_dir(audit_dir)?;
    check_audit_path_ancestors(&abs_dir)?;

    match fs::symlink_metadata(&abs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("refusing symlink audit directory {abs_dir:?}"),
                    false,
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("audit path {abs_dir:?} is not a directory"),
                    false,
                ));
            }
            let perm = meta.permissions().mode() & 0o777;
            if perm & 0o077 != 0 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("audit directory {abs_dir:?} must be owner-only 0700 (mode {perm:04o})"),
                    false,
                ));
            }
            return Ok(abs_dir);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat audit directory {abs_dir:?}: {e}"),
                false,
            ));
        }
    }

    let mut missing = Vec::new();
    let mut cur = abs_dir.clone();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ESCAPING_SYMLINK_OR_COLLISION,
                        format!("refusing symlink parent {cur:?} of audit directory"),
                        false,
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        format!("parent {cur:?} of audit directory is not a directory"),
                        false,
                    ));
                }
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Some(name) = cur.file_name() {
                    missing.push(name.to_os_string());
                }
                if !cur.pop() {
                    break;
                }
            }
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("stat parent {cur:?} of audit directory: {e}"),
                    false,
                ));
            }
        }
    }

    for name in missing.into_iter().rev() {
        cur.push(name);
        if let Err(e) = DirBuilder::new().mode(0o700).create(&cur)
            && e.kind() != ErrorKind::AlreadyExists
        {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create audit directory {cur:?}: {e}"),
                false,
            ));
        }
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("created audit directory {cur:?} failed safety verification: {e}"),
                false,
            )
        })?;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_dir()
            || (meta.permissions().mode() & 0o077) != 0
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("created audit directory {cur:?} failed safety verification"),
                false,
            ));
        }
    }
    Ok(abs_dir)
}

fn verify_existing_private_audit_dir(audit_dir: &Path) -> Result<PathBuf, OathError> {
    let abs_dir = resolve_abs_audit_dir(audit_dir)?;
    check_audit_path_ancestors(&abs_dir)?;
    let meta = fs::symlink_metadata(&abs_dir).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("stat audit dir {abs_dir:?}: {e}"),
            false,
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("audit directory {abs_dir:?} must be a real non-symlink directory"),
            false,
        ));
    }
    let perm = meta.permissions().mode() & 0o777;
    if perm & 0o077 != 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("audit directory {abs_dir:?} must be owner-only 0700 (mode {perm:04o})"),
            false,
        ));
    }
    Ok(abs_dir)
}

fn write_audit_file_atomic(path: &Path, data: &[u8]) -> Result<(), OathError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink audit file {path:?}"),
            false,
        ));
    }
    let dir = path.parent().ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("audit file {path:?} has no parent directory"),
            false,
        )
    })?;

    let mut tmp_path = PathBuf::new();
    let mut tmp_file = None;
    for _ in 0..32 {
        let nonce = next_temp_nonce();
        let candidate = dir.join(format!(".oath-audit-{}.tmp", hex::encode(nonce)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = candidate;
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create temp audit file: {e}"),
                    true,
                ));
            }
        }
    }
    let mut file = tmp_file.ok_or_else(|| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            "exhausted attempts creating temp audit file",
            true,
        )
    })?;

    let write_res = (|| -> Result<(), OathError> {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("chmod temp audit file: {e}"),
                    false,
                )
            })?;
        file.write_all(data).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("write temp audit file: {e}"),
                true,
            )
        })?;
        file.sync_all().map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sync temp audit file: {e}"),
                true,
            )
        })?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink audit target {path:?}"),
            false,
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("rename temp audit file: {e}"),
            true,
        ));
    }
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn next_temp_nonce() -> [u8; 8] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.write_u128(dur.as_nanos());
    }
    hasher.finish().to_le_bytes()
}

fn read_audit_file_no_follow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, OathError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("stat audit file {path:?}: {e}"),
            false,
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("audit file {path:?} must be a regular non-symlink file"),
            false,
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            // ELOOP = 40 on Linux, 62 on macOS/BSD.
            if matches!(e.raw_os_error(), Some(40) | Some(62)) {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("refusing symlink audit file {path:?}"),
                    false,
                )
            } else {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("open audit file {path:?}: {e}"),
                    false,
                )
            }
        })?;
    let mut data = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut data).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("read audit file {path:?}: {e}"),
            false,
        )
    })?;
    if data.len() as u64 > max_bytes {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("audit file {path:?} exceeds {max_bytes}-byte limit"),
            false,
        ));
    }
    Ok(data)
}
