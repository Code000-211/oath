//! Rebuildable derived local checkpoint index guarded by non-blocking file locking
//! with a strict bounded open timeout (R61, SPEC §8).
//!
//! Parity with `internal/attempt/index.go`.

use super::{CheckpointManager, CheckpointRecord, ERR_INDEX_CONTENTION};
use chrono::{DateTime, Utc};
use oath_core::jcs::canonicalize_json;
use oath_core::{GateStatus, OathError, REASON_INVALID_SIGNATURE_OR_SCHEMA};
use oath_evidence::dsse::decode_strict_json;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// Schema version identifying the optional derived local checkpoint index.
pub const SCHEMA_VERSION_DERIVED_INDEX: &str = "oath.attempt-index/v1";

/// Default bounded lock acquisition timeout so contention never stalls verification.
pub const DEFAULT_INDEX_OPEN_TIMEOUT: Duration = Duration::from_millis(50);

/// Maximum derived index file size (16 MiB).
pub const MAX_DERIVED_INDEX_BYTES: usize = 16 * 1024 * 1024;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const O_NOFOLLOW: i32 = 0x20000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub(crate) const O_NOFOLLOW: i32 = 0x0100;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
pub(crate) const O_NOFOLLOW: i32 = 0;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedDerivedIndex {
    schema_version: String,
    records: BTreeMap<String, CheckpointRecord>,
    updated_at: DateTime<Utc>,
}

impl Default for PersistedDerivedIndex {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION_DERIVED_INDEX.to_string(),
            records: BTreeMap::new(),
            updated_at: Utc::now(),
        }
    }
}

struct LockGuard {
    file: File,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Optional local atomic-JSON index guarded by OS file locking with a strict
/// bounded lock timeout. Holds NO persistent file descriptor between operations,
/// can be closed explicitly before running verifiers, and can be cleanly rebuilt
/// from Git `refs/oath/attempts/...` after loss or corruption.
pub struct DerivedIndex {
    path: PathBuf,
    lock_path: PathBuf,
    open_timeout: Duration,
    closed: Mutex<bool>,
}

impl DerivedIndex {
    /// Creates an optional `DerivedIndex` backed by `path`.
    pub fn new(path: impl AsRef<Path>, open_timeout: Duration) -> Result<Self, OathError> {
        let raw = path.as_ref();
        if raw.as_os_str().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "attempt: derived index path must not be empty",
                false,
            ));
        }
        let abs = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        "infra_fault",
                        format!("attempt: current_dir: {e}"),
                        false,
                    )
                })?
                .join(raw)
        };
        let lock_path = PathBuf::from(format!("{}.lock", abs.display()));
        let timeout = if open_timeout.is_zero() {
            DEFAULT_INDEX_OPEN_TIMEOUT
        } else {
            open_timeout
        };
        Ok(Self {
            path: abs,
            lock_path,
            open_timeout: timeout,
            closed: Mutex::new(false),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Marks the index closed. Because every operation opens, locks, completes,
    /// unlocks, and closes immediately, `close` guarantees no open fd/lock remains
    /// before verifiers execute.
    pub fn close(&self) -> Result<(), OathError> {
        let mut guard = self.closed.lock().unwrap_or_else(|e| e.into_inner());
        *guard = true;
        Ok(())
    }

    /// Re-enables operations after `close`.
    pub fn reopen(&self) {
        let mut guard = self.closed.lock().unwrap_or_else(|e| e.into_inner());
        *guard = false;
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stores a checkpoint record in the derived index with bounded lock wait.
    /// Returns [`ERR_INDEX_CONTENTION`] message error on lock timeout without blocking.
    pub fn put(&self, rec: &CheckpointRecord) -> Result<(), super::AttemptError> {
        if rec.commit_oid.is_empty() {
            return Err(super::AttemptError::Other(
                "attempt: cannot index checkpoint without commit_oid".into(),
            ));
        }
        let guard = self.closed.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return Err(super::AttemptError::IndexContention);
        }
        let _lock = self.lock_with_timeout()?;

        let mut idx = self.load_unlocked().unwrap_or_default();
        idx.records.insert(rec.commit_oid.clone(), rec.clone());
        idx.updated_at = Utc::now();
        self.save_atomic_unlocked(&idx)
    }

    /// Fetches a checkpoint record by commit OID. On contention, missing file,
    /// closed index, or corruption it falls back cleanly to `Ok(None)`.
    pub fn get(&self, commit_oid: &str) -> Result<Option<CheckpointRecord>, super::AttemptError> {
        let guard = self.closed.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return Ok(None);
        }
        let _lock = match self.lock_with_timeout() {
            Ok(l) => l,
            Err(super::AttemptError::IndexContention) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Ok(idx) = self.load_unlocked() else {
            return Ok(None);
        };
        Ok(idx.records.get(commit_oid).cloned())
    }

    /// Lists indexed checkpoint records (filtered by `workspace` if non-empty).
    /// Returns `Ok(None)` cleanly on contention, loss, or corruption.
    pub fn list(&self, workspace: &str) -> Result<Option<Vec<CheckpointRecord>>, super::AttemptError> {
        let guard = self.closed.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return Ok(None);
        }
        let _lock = match self.lock_with_timeout() {
            Ok(l) => l,
            Err(super::AttemptError::IndexContention) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Ok(idx) = self.load_unlocked() else {
            return Ok(None);
        };
        let mut out: Vec<CheckpointRecord> = idx
            .records
            .into_values()
            .filter(|rec| workspace.is_empty() || rec.workspace == workspace)
            .collect();
        out.sort_by(|a, b| {
            a.workspace
                .cmp(&b.workspace)
                .then_with(|| a.commit_oid.cmp(&b.commit_oid))
        });
        Ok(Some(out))
    }

    /// Cleanly reconstructs 100% of the derived index from Git `refs/oath/attempts/...`
    /// commits after index deletion or corruption.
    pub fn rebuild_from_refs(&self, mgr: &CheckpointManager) -> Result<usize, super::AttemptError> {
        let records = mgr.list_from_refs("")?;
        let mut guard = self.closed.lock().unwrap_or_else(|e| e.into_inner());
        *guard = false;
        let _lock = self.lock_with_timeout()?;

        let mut map = BTreeMap::new();
        for rec in records {
            map.insert(rec.commit_oid.clone(), rec);
        }
        let count = map.len();
        let idx = PersistedDerivedIndex {
            schema_version: SCHEMA_VERSION_DERIVED_INDEX.to_string(),
            records: map,
            updated_at: Utc::now(),
        };
        self.save_atomic_unlocked(&idx)?;
        Ok(count)
    }

    fn lock_with_timeout(&self) -> Result<LockGuard, super::AttemptError> {
        if let Some(parent) = self.lock_path.parent() {
            ensure_private_dir(parent)?;
        }
        reject_symlink(&self.lock_path, "lock path")?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&self.lock_path)
            .map_err(|e| super::AttemptError::Other(format!("attempt: open lock file: {e}")))?;

        let deadline = Instant::now() + self.open_timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(LockGuard { file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(super::AttemptError::IndexContention);
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(super::AttemptError::Other(format!(
                        "attempt: flock {}: {e}",
                        self.lock_path.display()
                    )));
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn load_unlocked_for_test(&self) -> Result<(), super::AttemptError> {
        self.load_unlocked().map(|_| ())
    }

    fn load_unlocked(&self) -> Result<PersistedDerivedIndex, super::AttemptError> {
        reject_symlink(&self.path, "index path")?;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&self.path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(PersistedDerivedIndex::default());
            }
            Err(e) => {
                return Err(super::AttemptError::Other(format!(
                    "attempt: open derived index: {e}"
                )));
            }
        };
        let mut data = Vec::new();
        file.take((MAX_DERIVED_INDEX_BYTES as u64) + 1)
            .read_to_end(&mut data)
            .map_err(|e| super::AttemptError::Other(format!("attempt: read derived index: {e}")))?;
        if data.len() > MAX_DERIVED_INDEX_BYTES {
            return Err(super::AttemptError::Other(format!(
                "attempt: derived index exceeds {MAX_DERIVED_INDEX_BYTES} byte cap"
            )));
        }
        if data.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(PersistedDerivedIndex::default());
        }
        let idx: PersistedDerivedIndex = decode_strict_json(&data)
            .map_err(|e| super::AttemptError::Other(format!("attempt: decode derived index: {e}")))?;
        if idx.schema_version != SCHEMA_VERSION_DERIVED_INDEX {
            return Err(super::AttemptError::Other(format!(
                "attempt: unsupported derived index schema {:?}",
                idx.schema_version
            )));
        }
        Ok(idx)
    }

    fn save_atomic_unlocked(&self, idx: &PersistedDerivedIndex) -> Result<(), super::AttemptError> {
        let raw = serde_json::to_vec(idx)
            .map_err(|e| super::AttemptError::Other(format!("attempt: marshal index: {e}")))?;
        let canon = canonicalize_json(&raw)
            .map_err(|e| super::AttemptError::Other(format!("attempt: canonicalize index: {e}")))?;
        let dir = self.path.parent().ok_or_else(|| {
            super::AttemptError::Other("attempt: derived index has no parent directory".into())
        })?;
        ensure_private_dir(dir)?;
        reject_symlink(&self.path, "index target path")?;

        let mut tmp = tempfile::Builder::new()
            .prefix(".oath-attempt-idx-")
            .suffix(".tmp")
            .tempfile_in(dir)
            .map_err(|e| super::AttemptError::Other(format!("attempt: create temp index: {e}")))?;
        tmp.write_all(&canon)
            .map_err(|e| super::AttemptError::Other(format!("attempt: write temp index: {e}")))?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))
            .map_err(|e| super::AttemptError::Other(format!("attempt: chmod temp index: {e}")))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| super::AttemptError::Other(format!("attempt: sync temp index: {e}")))?;
        tmp.persist(&self.path)
            .map_err(|e| super::AttemptError::Other(format!("attempt: rename index: {e}")))?;
        Ok(())
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), super::AttemptError> {
    if dir.exists() {
        return Ok(());
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| super::AttemptError::Other(format!("attempt: mkdir index dir: {e}")))
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), super::AttemptError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(super::AttemptError::Other(format!(
            "attempt: refusing symlink {label} {:?}",
            path.display()
        )));
    }
    Ok(())
}

#[allow(dead_code)]
fn _keep_const_used() -> &'static str {
    ERR_INDEX_CONTENTION
}
