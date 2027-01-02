//! Isolated, filter-bypassing checkout materialization using Gitoxide only
//! (zero Git subprocesses).
//!
//! Exact behavioral port of `MaterializeIsolatedCheckout` in
//! `internal/gitplumb/gitplumb.go`.

#[cfg(feature = "gitoxide")]
use crate::collisions::{
    canonical_collision_key, is_escaping_rel_path_bytes, is_escaping_symlink_target,
    validate_symlink_tree,
};
#[cfg(feature = "gitoxide")]
use crate::error::GitError;
#[cfg(feature = "gitoxide")]
use crate::oid::Oid;
#[cfg(feature = "gitoxide")]
use crate::session::GitSession;
#[cfg(feature = "gitoxide")]
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(feature = "gitoxide")]
use std::fs::{self, DirBuilder, OpenOptions};
#[cfg(feature = "gitoxide")]
use std::io::{ErrorKind, Write};
#[cfg(feature = "gitoxide")]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
#[cfg(feature = "gitoxide")]
use std::path::PathBuf;

const LFS_HEADER_LINE: &str = "version https://git-lfs.github.com/spec/v1";

/// Checks whether raw blob bytes form a Git LFS pointer (exact match with Go `isLFSPointer`).
pub fn is_lfs_pointer(data: &[u8]) -> bool {
    if data.is_empty() || data.len() > 4096 {
        return false;
    }
    let s = String::from_utf8_lossy(data);
    let normalized = s.replace("\r\n", "\n");
    let mut lines = normalized.split('\n');
    let Some(first) = lines.next() else {
        return false;
    };
    if first != LFS_HEADER_LINE {
        return false;
    }
    lines.any(|line| line.starts_with("oid sha256:"))
}

/// Reports whether `candidate` is equal to `root` or strictly inside `root`
/// (component-wise check, never vulnerable to prefix collisions like `/tmp/out` vs `/tmp/out2`).
pub fn is_path_within_root(root: &Path, candidate: &Path) -> bool {
    candidate.starts_with(root)
}

#[cfg(feature = "gitoxide")]
impl GitSession {
    /// Materializes `commit_oid` into an empty or non-existent `dest_dir` directly
    /// from the Git object database via Gitoxide (zero Git subprocesses).
    ///
    /// Bypasses `.gitattributes`, `export-ignore`, clean/smudge filters, and hooks.
    /// Pre-validates the entire tree before writing any files:
    /// - rejects escaping paths (`..`, `/`, `\`, drive letters, NUL, invalid UTF-8)
    /// - rejects submodules (`160000`), LFS pointers, and unsupported modes
    /// - rejects case-folding, trailing dot/space, and Unicode NFC/NFD collisions
    ///   (for both full paths and every parent directory segment)
    /// - rejects file/symlink-vs-directory prefix collisions
    /// - rejects escaping and chained/cyclic symlink trees (max 40 hops)
    /// - writes regular files with `O_CREAT | O_EXCL | O_WRONLY` and `fsync`
    /// - creates internal symlinks after files exist and verifies post-write
    ///   `fs::canonicalize` remains within `resolved_dest`.
    pub fn materialize_isolated_checkout(
        &self,
        commit_oid: Oid,
        dest_dir: impl AsRef<Path>,
    ) -> Result<(), GitError> {
        let dest_dir = dest_dir.as_ref();
        if dest_dir.as_os_str().is_empty() || dest_dir.to_string_lossy().trim().is_empty() {
            return Err(GitError::InvalidRepoPath(
                "destDir must not be empty".to_string(),
            ));
        }
        let abs_dest = if dest_dir.is_absolute() {
            dest_dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(dest_dir)
        };

        match fs::metadata(&abs_dest) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(GitError::InvalidRepoPath(format!(
                        "destDir is not a directory: {}",
                        abs_dest.display()
                    )));
                }
                let mut entries = fs::read_dir(&abs_dest)?;
                if entries.next().is_some() {
                    return Err(GitError::InvalidRepoPath(format!(
                        "refusing to materialize into non-empty destDir: {}",
                        abs_dest.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&abs_dest)?;
            }
            Err(e) => return Err(GitError::Io(e)),
        }

        let resolved_dest = fs::canonicalize(&abs_dest)?;

        let snap = self.open_commit(commit_oid)?;
        let walked = self.walk_tree(snap.tree_oid)?;

        // Pre-flight validation across the entire tree BEFORE creating any files.
        let mut folded: HashMap<String, String> = HashMap::with_capacity(walked.entries.len());
        let mut dir_set: HashSet<String> = HashSet::new();
        let mut file_set: HashSet<String> = HashSet::new();
        let mut symlink_set: HashSet<String> = HashSet::new();
        let mut symlinks: BTreeMap<String, String> = BTreeMap::new();

        for ent in &walked.entries {
            if is_escaping_rel_path_bytes(&ent.path) {
                return Err(GitError::PathViolation(format!(
                    "escaping or invalid path in tree: {:?}",
                    String::from_utf8_lossy(&ent.path)
                )));
            }
            let rel_path = std::str::from_utf8(&ent.path).map_err(|_| {
                GitError::PathViolation(format!(
                    "invalid UTF-8 path in tree: {:?}",
                    String::from_utf8_lossy(&ent.path)
                ))
            })?;

            match ent.mode_octal.as_str() {
                "160000" => {
                    return Err(GitError::SubmoduleRejected(format!(
                        "cannot materialize submodule {rel_path:?} ({})",
                        ent.oid
                    )));
                }
                "100644" | "100755" => {
                    if ent.object_type != "blob" {
                        return Err(GitError::UnexpectedObjectKind {
                            oid: ent.oid.to_hex_string(),
                            expected: "blob",
                            actual: ent.object_type.to_string(),
                        });
                    }
                    let blob = walked
                        .blobs
                        .get(&ent.oid)
                        .ok_or_else(|| GitError::MissingObject(ent.oid.to_hex_string()))?;
                    if is_lfs_pointer(blob.as_ref()) {
                        return Err(GitError::PolicyViolation(format!(
                            "cannot materialize disallowed Git LFS pointer {rel_path:?}"
                        )));
                    }
                    file_set.insert(rel_path.to_string());
                }
                "120000" => {
                    if ent.object_type != "blob" {
                        return Err(GitError::UnexpectedObjectKind {
                            oid: ent.oid.to_hex_string(),
                            expected: "blob",
                            actual: ent.object_type.to_string(),
                        });
                    }
                    let blob = walked
                        .blobs
                        .get(&ent.oid)
                        .ok_or_else(|| GitError::MissingObject(ent.oid.to_hex_string()))?;
                    let tgt = std::str::from_utf8(blob.as_ref()).map_err(|_| {
                        GitError::PathViolation(format!(
                            "symlink target for {rel_path:?} is not valid UTF-8"
                        ))
                    })?;
                    if is_escaping_symlink_target(rel_path, tgt) {
                        return Err(GitError::PathViolation(format!(
                            "escaping symlink {rel_path:?} -> {tgt:?}"
                        )));
                    }
                    symlink_set.insert(rel_path.to_string());
                    symlinks.insert(rel_path.to_string(), tgt.to_string());
                }
                other => {
                    return Err(GitError::PolicyViolation(format!(
                        "unsupported git mode {other} for {rel_path:?}"
                    )));
                }
            }

            // Track collision key for full path AND every parent directory segment.
            let key = canonical_collision_key(rel_path);
            if let Some(prev) = folded.get(&key)
                && prev != rel_path
            {
                return Err(GitError::PathViolation(format!(
                    "case/Unicode path collision between {prev:?} and {rel_path:?}"
                )));
            }
            folded.insert(key, rel_path.to_string());

            let parts: Vec<&str> = rel_path.split('/').collect();
            for i in 1..parts.len() {
                let parent = parts[..i].join("/");
                dir_set.insert(parent.clone());
                let pkey = canonical_collision_key(&parent);
                if let Some(prev) = folded.get(&pkey)
                    && prev != &parent
                {
                    return Err(GitError::PathViolation(format!(
                        "case/Unicode directory collision between {prev:?} and {parent:?}"
                    )));
                }
                folded.insert(pkey, parent);
            }
        }

        for d in &dir_set {
            if file_set.contains(d) || symlink_set.contains(d) {
                return Err(GitError::PathViolation(format!(
                    "file/symlink collides with directory {d:?}"
                )));
            }
        }

        validate_symlink_tree(&symlinks).map_err(|e| GitError::PathViolation(e.to_string()))?;

        // Materialize regular files first, bypassing Git filters and .gitattributes.
        for ent in &walked.entries {
            if ent.mode_octal != "100644" && ent.mode_octal != "100755" {
                continue;
            }
            let rel_path = std::str::from_utf8(&ent.path).map_err(|_| {
                GitError::PathViolation(format!(
                    "invalid UTF-8 path in tree: {:?}",
                    String::from_utf8_lossy(&ent.path)
                ))
            })?;
            let full_path = join_rel_path(&resolved_dest, rel_path);
            if let Some(parent) = full_path.parent() {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(parent)?;
            }
            let blob = walked
                .blobs
                .get(&ent.oid)
                .ok_or_else(|| GitError::MissingObject(ent.oid.to_hex_string()))?;
            let perm = if ent.mode_octal == "100755" {
                0o755
            } else {
                0o644
            };
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(perm)
                .open(&full_path)?;
            file.write_all(blob.as_ref())?;
            file.sync_all()?;
            drop(file);
        }

        // Materialize validated internal symlinks after all directories and files exist.
        let mut created_links: Vec<(&str, PathBuf, &str)> = Vec::with_capacity(symlinks.len());
        for ent in &walked.entries {
            if ent.mode_octal != "120000" {
                continue;
            }
            let rel_path = std::str::from_utf8(&ent.path).map_err(|_| {
                GitError::PathViolation(format!(
                    "invalid UTF-8 path in tree: {:?}",
                    String::from_utf8_lossy(&ent.path)
                ))
            })?;
            let full_path = join_rel_path(&resolved_dest, rel_path);
            let parent_dir = full_path.parent().ok_or_else(|| {
                GitError::PathViolation(format!("missing parent dir for symlink {rel_path:?}"))
            })?;
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent_dir)?;
            let resolved_parent = fs::canonicalize(parent_dir).map_err(|e| {
                GitError::PathViolation(format!(
                    "symlink parent resolution failed for {rel_path:?}: {e}"
                ))
            })?;
            if !is_path_within_root(&resolved_dest, &resolved_parent) {
                return Err(GitError::PathViolation(format!(
                    "symlink parent escapes checkout root: {rel_path:?}"
                )));
            }
            let tgt = symlinks
                .get(rel_path)
                .map(String::as_str)
                .ok_or_else(|| GitError::MissingObject(ent.oid.to_hex_string()))?;
            std::os::unix::fs::symlink(tgt, &full_path)?;
            created_links.push((rel_path, full_path, tgt));
        }

        // Post-write filesystem verification via canonicalize against resolved_dest.
        for (rel_path, full_path, tgt) in created_links {
            match fs::canonicalize(&full_path) {
                Ok(resolved) => {
                    if !is_path_within_root(&resolved_dest, &resolved) {
                        let _ = fs::remove_file(&full_path);
                        return Err(GitError::PathViolation(format!(
                            "symlink escapes checkout root after materialization: {rel_path:?} -> {tgt:?} (resolved {})",
                            resolved.display()
                        )));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    // Allow dangling internal symlinks already proven safe by validate_symlink_tree.
                    continue;
                }
                Err(e) => {
                    let _ = fs::remove_file(&full_path);
                    return Err(GitError::PathViolation(format!(
                        "symlink resolution failed for {rel_path:?} -> {tgt:?}: {e}"
                    )));
                }
            }
        }

        Ok(())
    }
}

#[cfg(feature = "gitoxide")]
fn join_rel_path(root: &Path, rel_path: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for seg in rel_path.split('/') {
        out.push(seg);
    }
    out
}
