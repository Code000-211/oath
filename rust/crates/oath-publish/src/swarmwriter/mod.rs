//! Mode C coordinated multi-slice publication with real Git commit pins,
//! 3-identity fencing (`repo_generation`, `swarm_epoch`, `collect_id`),
//! serialized abort/finalize through one trusted writer lock, crash recovery,
//! strict pin-release hygiene, and physically isolated witness writes (R63, SPEC §8).
//!
//! Parity with `internal/swarmwriter/{coordinator.go,witness.go,swarmwriter_test.go}`.

pub mod coordinator;
pub mod witness;

pub use coordinator::{
    Coordinator, CoordinatorConfig, FinalizeRequest, GCProtectionReport, PinRecord,
    PublishedAdmissionRecord, RecoveryReport, SliceRecord, SwarmRecord, SwarmStatus,
    ALLOWED_ADMISSION_ROLES, SCHEMA_VERSION_SWARM_STATE, SWARM_REF_PREFIX,
};
pub use witness::{WitnessRecord, WitnessStore, MAX_WITNESS_STORE_BYTES, SCHEMA_VERSION_WITNESS_STORE};

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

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

pub(crate) struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub(crate) fn reject_direct_symlink(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "swarmwriter: refusing symlink {label} {:?}",
            path.display()
        ));
    }
    Ok(())
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        return Ok(());
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("swarmwriter: mkdir {}: {e}", dir.display()))
}

pub(crate) fn lock_file_exclusive(lock_path: &Path) -> Result<FileLockGuard, String> {
    if let Some(parent) = lock_path.parent() {
        ensure_private_dir(parent)?;
    }
    reject_direct_symlink(lock_path, "lock path")?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(lock_path)
        .map_err(|e| format!("swarmwriter: open lock file {}: {e}", lock_path.display()))?;
    file.lock()
        .map_err(|e| format!("swarmwriter: flock {}: {e}", lock_path.display()))?;
    Ok(FileLockGuard { file })
}

pub(crate) fn write_file_atomic(path: &Path, data: &[u8], perm: u32) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("swarmwriter: path has no parent: {}", path.display()))?;
    ensure_private_dir(dir)?;
    reject_direct_symlink(path, "target path")?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".oath-swarm-")
        .suffix(".tmp")
        .tempfile_in(dir)
        .map_err(|e| format!("swarmwriter: create temp file: {e}"))?;
    tmp.write_all(data)
        .map_err(|e| format!("swarmwriter: write temp file: {e}"))?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(perm))
        .map_err(|e| format!("swarmwriter: chmod temp file: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("swarmwriter: sync temp file: {e}"))?;
    tmp.persist(path)
        .map_err(|e| format!("swarmwriter: rename temp file: {e}"))?;
    Ok(())
}
