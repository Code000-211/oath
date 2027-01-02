//! Local working-tree checkpoints using a private `GIT_INDEX_FILE` seeded from a
//! base commit, NUL-safe raw byte hashing, symlink target hashing, concurrent-edit
//! detection, and an optional cleanly rebuildable derived local index (R61, SPEC §8).
//!
//! Parity with `internal/attempt/attempt.go` and `internal/attempt/index.go`.

pub mod index;

pub use index::{
    DerivedIndex, DEFAULT_INDEX_OPEN_TIMEOUT, MAX_DERIVED_INDEX_BYTES,
    SCHEMA_VERSION_DERIVED_INDEX,
};

use chrono::{DateTime, SecondsFormat, Utc};
use git_core::{is_valid_git_ref_name, GitSession, Oid};
use oath_core::jcs::{canonical_json_and_sha256, canonicalize_json, sha256_hex};
use oath_core::{
    GateStatus, OathError, REASON_AUTHORITATIVE_CONFLICT, REASON_INCOMPLETE_EXECUTION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA,
};
use oath_evidence::dsse::decode_strict_json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;
use thiserror::Error;

/// Schema version identifying canonical checkpoint commit metadata.
pub const SCHEMA_VERSION_ATTEMPT: &str = "oath.attempt/v1";

/// Local Git ref namespace pinning checkpoints.
pub const ATTEMPT_REF_PREFIX: &str = "refs/oath/attempts/";

const MAX_WORKSPACE_LEN: usize = 128;

pub const ERR_CONCURRENT_EDIT: &str =
    "attempt: concurrent working-tree edit detected during capture";
pub const ERR_INDEX_CONTENTION: &str =
    "attempt: derived index lock contention (fallback to miss)";

/// Errors returned by attempt checkpointing and derived index operations.
#[derive(Debug, Error)]
pub enum AttemptError {
    #[error("{ERR_CONCURRENT_EDIT}: {detail}")]
    ConcurrentEdit {
        detail: String,
        record: Box<CheckpointRecord>,
    },

    #[error("{ERR_INDEX_CONTENTION}")]
    IndexContention,

    #[error(transparent)]
    Oath(#[from] OathError),

    #[error(transparent)]
    Git(#[from] git_core::GitError),

    #[error("{0}")]
    Other(String),
}

impl AttemptError {
    pub fn is_concurrent_edit(&self) -> bool {
        matches!(self, Self::ConcurrentEdit { .. })
    }

    pub fn is_index_contention(&self) -> bool {
        matches!(self, Self::IndexContention)
    }

    pub fn gate_status_and_reason(&self) -> (GateStatus, &'static str, bool) {
        match self {
            Self::ConcurrentEdit { .. } => {
                (GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION, true)
            }
            Self::IndexContention => (GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION, true),
            Self::Oath(e) => e.gate_details(GateStatus::PolicyViolation, REASON_INVALID_SIGNATURE_OR_SCHEMA),
            Self::Git(_) | Self::Other(_) => {
                (GateStatus::Inconclusive, "infra_fault", false)
            }
        }
    }
}

/// Single captured path inside a checkpoint metadata blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryRecord {
    pub path: String,
    pub kind: String, // "file", "exec", "symlink", "deleted"
    pub git_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blob_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_sha256: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub staged_only: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Immutable metadata for a local checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointRecord {
    pub schema_version: String,
    pub workspace: String,
    pub base_oid: String,
    #[serde(default)]
    pub tree_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ref_name: String,
    #[serde(default)]
    pub provisional: bool,
    #[serde(default)]
    pub concurrent_edit: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<EntryRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub metadata_digest: String,
    #[serde(with = "oath_core::types::rfc3339_nano")]
    pub captured_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub index_contended: bool,
}

/// Snapshot capture tuning options.
#[derive(Clone)]
pub struct CaptureOptions {
    pub include_untracked: bool,
    pub include_staged: bool,
    pub keep_provisional: bool,
    pub now: Option<DateTime<Utc>>,
    /// Test hook run strictly between hashing files and post-capture verification.
    pub(crate) pre_verify_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            include_untracked: true,
            include_staged: true,
            keep_provisional: false,
            now: None,
            pre_verify_hook: None,
        }
    }
}

impl CaptureOptions {
    #[cfg(test)]
    pub fn with_pre_verify_hook(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.pre_verify_hook = Some(Arc::new(hook));
        self
    }
}

#[derive(Debug, Clone)]
struct PathFingerprint {
    exists: bool,
    kind: &'static str, // "file", "exec", "symlink", "deleted"
    mode: u32,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    dev: u64,
    ino: u64,
    ctime_sec: i64,
    ctime_nsec: i64,
    sha256_hex: String,
    raw_content: Vec<u8>,
}

impl PathFingerprint {
    fn deleted() -> Self {
        Self {
            exists: false,
            kind: "deleted",
            mode: 0,
            size: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            dev: 0,
            ino: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            sha256_hex: String::new(),
            raw_content: Vec::new(),
        }
    }

    fn equal_stable(&self, other: &Self) -> bool {
        if self.exists != other.exists || self.kind != other.kind {
            return false;
        }
        if !self.exists {
            return true;
        }
        self.mode == other.mode
            && self.size == other.size
            && self.mtime_sec == other.mtime_sec
            && self.mtime_nsec == other.mtime_nsec
            && self.dev == other.dev
            && self.ino == other.ino
            && self.ctime_sec == other.ctime_sec
            && self.ctime_nsec == other.ctime_nsec
            && self.sha256_hex == other.sha256_hex
    }
}

#[derive(Debug, Clone)]
struct BaseTreeEntry {
    mode: String,
    oid: String,
}

#[derive(Debug, Clone)]
struct StagedIndexEntry {
    mode: String,
    oid: String,
}

/// Manages local working-tree checkpoints pinned under `refs/oath/attempts/<workspace>/<oid>`
/// without mutating the repository's real `.git/index`.
pub struct CheckpointManager {
    repo_root: PathBuf,
    git_bin: PathBuf,
    path_env: String,
    git: GitSession,
    index: Option<Arc<DerivedIndex>>,
}

type GitCmdOutput = (Vec<u8>, Vec<u8>, Option<i32>);

impl CheckpointManager {
    /// Creates a manager bound to `repo_root` with an optional `DerivedIndex`.
    pub fn new(
        repo_root: impl AsRef<Path>,
        index: Option<Arc<DerivedIndex>>,
    ) -> Result<Self, AttemptError> {
        let raw = repo_root.as_ref();
        if raw.as_os_str().is_empty() {
            return Err(AttemptError::Other("attempt: repoRoot must not be empty".into()));
        }
        let resolved = fs::canonicalize(raw)
            .map_err(|e| AttemptError::Other(format!("attempt: canonicalize repoRoot: {e}")))?;
        if !resolved.is_dir() {
            return Err(AttemptError::Other(format!(
                "attempt: repoRoot is not a directory: {}",
                resolved.display()
            )));
        }
        let git = GitSession::open(&resolved)?;
        let path_env = sanitize_path(env::var_os("PATH").as_deref());
        let git_bin = look_path_clean("git", &path_env)?;
        Ok(Self {
            repo_root: resolved,
            git_bin,
            path_env,
            git,
            index,
        })
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn derived_index(&self) -> Option<&Arc<DerivedIndex>> {
        self.index.as_ref()
    }

    /// Ensures the optional derived index holds no open file descriptor or lock
    /// before executing `f` (e.g., an external verifier).
    pub fn run_with_index_closed<T>(
        &self,
        f: impl FnOnce() -> Result<T, AttemptError>,
    ) -> Result<T, AttemptError> {
        if let Some(idx) = &self.index {
            idx.close()?;
        }
        f()
    }

    /// Snapshots the repository working tree (plus optional staged-only edits)
    /// relative to `base_oid` using a private temporary `GIT_INDEX_FILE` seeded via
    /// `git read-tree <baseOID>`. The repository's real `.git/index` is never modified.
    pub fn capture(
        &self,
        workspace: &str,
        base_oid: &str,
        opts: CaptureOptions,
    ) -> Result<CheckpointRecord, AttemptError> {
        validate_workspace_name(workspace)?;
        let resolved_oid = self.git.resolve_rev_cli(base_oid)?;
        let _ = self.git.open_commit(resolved_oid)?;
        let resolved_base = resolved_oid.to_hex_string();
        let captured_at = opts.now.unwrap_or_else(Utc::now);

        let base_entries = self.read_base_tree_entries(&resolved_base)?;
        let staged_map = if opts.include_staged {
            self.read_real_index_staged()?
        } else {
            BTreeMap::new()
        };

        let mut path_set: BTreeSet<String> = BTreeSet::new();
        for p in base_entries.keys() {
            path_set.insert(p.clone());
        }
        for p in staged_map.keys() {
            path_set.insert(p.clone());
        }
        if opts.include_untracked {
            for p in self.walk_working_tree()? {
                path_set.insert(p);
            }
        }
        let all_paths: Vec<String> = path_set.into_iter().collect();

        let mut pre: BTreeMap<String, PathFingerprint> = BTreeMap::new();
        for rel in &all_paths {
            pre.insert(rel.clone(), self.fingerprint_path(rel)?);
        }

        // Seed a private temp GIT_INDEX_FILE outside the repository.
        let tmp_dir = TempDir::new()
            .map_err(|e| AttemptError::Other(format!("attempt: create temp index dir: {e}")))?;
        let tmp_index_path = tmp_dir.path().join("index");

        let (_, stderr, _) =
            self.run_git(Some(&tmp_index_path), None, &[], &["read-tree", &resolved_base])?;
        let _ = stderr;

        let mut entries = Vec::new();
        let mut deleted_paths = Vec::new();
        let mut index_info = Vec::new();
        let mut remove_list = Vec::new();

        for rel in &all_paths {
            let fp = &pre[rel];
            let base_entry = base_entries.get(rel);
            let staged_entry = staged_map.get(rel);

            // Staged-only new file removed from working tree.
            if opts.include_staged
                && base_entry.is_none()
                && let Some(se) = staged_entry
                && !fp.exists
            {
                let staged_digest = self.blob_sha256(&se.oid)?;
                let kind = mode_to_kind(&se.mode);
                index_info.extend_from_slice(
                    format!("{} blob {}\t{}\0", se.mode, se.oid, rel).as_bytes(),
                );
                entries.push(EntryRecord {
                    path: rel.clone(),
                    kind: kind.to_string(),
                    git_mode: se.mode.clone(),
                    blob_oid: se.oid.clone(),
                    content_sha256: staged_digest,
                    staged_only: true,
                });
                continue;
            }

            // Genuine staged-only edit/deletion where working tree still matches base.
            if opts.include_staged
                && let Some(be) = base_entry
                && fp.exists
                && self.working_tree_matches_base(fp, be)
            {
                match staged_entry {
                    None => {
                        // Staged deletion (`git rm --cached`) while file remains on disk.
                        remove_list.extend_from_slice(rel.as_bytes());
                        remove_list.push(0);
                        deleted_paths.push(rel.clone());
                        entries.push(EntryRecord {
                            path: rel.clone(),
                            kind: "deleted".to_string(),
                            git_mode: "000000".to_string(),
                            blob_oid: String::new(),
                            content_sha256: String::new(),
                            staged_only: true,
                        });
                        continue;
                    }
                    Some(se) if se.oid != be.oid || se.mode != be.mode => {
                        let staged_digest = self.blob_sha256(&se.oid)?;
                        let kind = mode_to_kind(&se.mode);
                        index_info.extend_from_slice(
                            format!("{} blob {}\t{}\0", se.mode, se.oid, rel).as_bytes(),
                        );
                        entries.push(EntryRecord {
                            path: rel.clone(),
                            kind: kind.to_string(),
                            git_mode: se.mode.clone(),
                            blob_oid: se.oid.clone(),
                            content_sha256: staged_digest,
                            staged_only: true,
                        });
                        continue;
                    }
                    Some(_) => {}
                }
            }

            if !fp.exists {
                if base_entry.is_some() {
                    remove_list.extend_from_slice(rel.as_bytes());
                    remove_list.push(0);
                    deleted_paths.push(rel.clone());
                    entries.push(EntryRecord {
                        path: rel.clone(),
                        kind: "deleted".to_string(),
                        git_mode: "000000".to_string(),
                        blob_oid: String::new(),
                        content_sha256: String::new(),
                        staged_only: false,
                    });
                }
                continue;
            }

            let git_mode = kind_to_mode(fp.kind);
            let blob_oid = self.hash_blob_no_filters(&tmp_index_path, &fp.raw_content)?;
            index_info.extend_from_slice(
                format!("{git_mode} blob {blob_oid}\t{rel}\0").as_bytes(),
            );
            entries.push(EntryRecord {
                path: rel.clone(),
                kind: fp.kind.to_string(),
                git_mode: git_mode.to_string(),
                blob_oid,
                content_sha256: fp.sha256_hex.clone(),
                staged_only: false,
            });
        }

        if !remove_list.is_empty() {
            self.run_git(
                Some(&tmp_index_path),
                Some(&remove_list),
                &[],
                &["update-index", "--force-remove", "-z", "--stdin"],
            )?;
        }
        if !index_info.is_empty() {
            self.run_git(
                Some(&tmp_index_path),
                Some(&index_info),
                &[],
                &["update-index", "-z", "--index-info"],
            )?;
        }

        if let Some(hook) = &opts.pre_verify_hook {
            hook();
        }

        // Post-capture fingerprint verification (concurrent-edit detection).
        let mut post_set: BTreeSet<String> = all_paths.iter().cloned().collect();
        if opts.include_untracked {
            for p in self.walk_working_tree()? {
                post_set.insert(p);
            }
        }
        let mut changed_paths = Vec::new();
        for rel in &post_set {
            let after = self.fingerprint_path(rel)?;
            match pre.get(rel) {
                None => {
                    if after.exists {
                        changed_paths.push(rel.clone());
                    }
                }
                Some(before) => {
                    if !before.equal_stable(&after) {
                        changed_paths.push(rel.clone());
                    }
                }
            }
        }

        let concurrent = !changed_paths.is_empty();
        if concurrent && !opts.keep_provisional {
            let detail = format!("concurrent edit detected on {} path(s)", changed_paths.len());
            let rec = CheckpointRecord {
                schema_version: SCHEMA_VERSION_ATTEMPT.to_string(),
                workspace: workspace.to_string(),
                base_oid: resolved_base,
                tree_oid: String::new(),
                commit_oid: String::new(),
                ref_name: String::new(),
                provisional: true,
                concurrent_edit: true,
                changed_paths,
                entries: Vec::new(),
                deleted_paths: Vec::new(),
                metadata_digest: String::new(),
                captured_at,
                index_contended: false,
            };
            return Err(AttemptError::ConcurrentEdit {
                detail,
                record: Box::new(rec),
            });
        }

        let (tree_out, _, _) = self.run_git(Some(&tmp_index_path), None, &[], &["write-tree"])?;
        let tree_oid = String::from_utf8_lossy(&tree_out).trim().to_string();

        let mut rec = CheckpointRecord {
            schema_version: SCHEMA_VERSION_ATTEMPT.to_string(),
            workspace: workspace.to_string(),
            base_oid: resolved_base.clone(),
            tree_oid: tree_oid.clone(),
            commit_oid: String::new(),
            ref_name: String::new(),
            provisional: concurrent,
            concurrent_edit: concurrent,
            changed_paths: changed_paths.clone(),
            entries,
            deleted_paths,
            metadata_digest: String::new(),
            captured_at,
            index_contended: false,
        };
        let (_, meta_digest) = canonical_json_and_sha256(&rec)?;
        rec.metadata_digest = meta_digest;

        let raw_json = serde_json::to_vec(&rec)
            .map_err(|e| AttemptError::Other(format!("attempt: marshal record: {e}")))?;
        let meta_json = canonicalize_json(&raw_json)?;
        let meta_str = std::str::from_utf8(&meta_json)
            .map_err(|e| AttemptError::Other(format!("attempt: metadata UTF-8: {e}")))?;

        let msg = format!("oath-checkpoint {workspace}\n\n{meta_str}\n");
        let ts = captured_at.to_rfc3339_opts(SecondsFormat::Secs, true);
        let author_date = format!("GIT_AUTHOR_DATE={ts}");
        let committer_date = format!("GIT_COMMITTER_DATE={ts}");
        let commit_env = [
            "GIT_AUTHOR_NAME=oath-attempt",
            "GIT_AUTHOR_EMAIL=oath@local",
            author_date.as_str(),
            "GIT_COMMITTER_NAME=oath-attempt",
            "GIT_COMMITTER_EMAIL=oath@local",
            committer_date.as_str(),
        ];
        let (commit_out, _, _) = self.run_git(
            Some(&tmp_index_path),
            Some(msg.as_bytes()),
            &commit_env,
            &["commit-tree", &tree_oid, "-p", &resolved_base],
        )?;
        let commit_oid_str = String::from_utf8_lossy(&commit_out).trim().to_string();
        let commit_oid = Oid::from_hex_for_kind(&commit_oid_str, self.git.hash_kind())?;
        let ref_name = format!("{ATTEMPT_REF_PREFIX}{workspace}/{commit_oid_str}");

        // Idempotent pinning when the ref already points at commit_oid.
        let already_pinned = self
            .git
            .resolve_rev_cli(&ref_name)
            .map(|cur| cur == commit_oid)
            .unwrap_or(false);
        if !already_pinned {
            self.git
                .conditional_update_ref(&ref_name, commit_oid, None)?;
        }

        rec.commit_oid = commit_oid_str;
        rec.ref_name = ref_name;

        // Best-effort derived index write with strict bounded timeout.
        if let Some(idx) = &self.index {
            match idx.put(&rec) {
                Ok(()) => {}
                Err(AttemptError::IndexContention) => {
                    rec.index_contended = true;
                }
                Err(e) => return Err(e),
            }
        }

        if concurrent {
            let detail = format!(
                "provisional checkpoint captured with concurrent edits on {} path(s)",
                changed_paths.len()
            );
            return Err(AttemptError::ConcurrentEdit {
                detail,
                record: Box::new(rec),
            });
        }
        Ok(rec)
    }

    /// Reconstructs all checkpoint records directly from local Git refs under
    /// `refs/oath/attempts/` (filtered by `workspace` if non-empty).
    pub fn list_from_refs(&self, workspace: &str) -> Result<Vec<CheckpointRecord>, AttemptError> {
        let prefix = if workspace.is_empty() {
            ATTEMPT_REF_PREFIX.to_string()
        } else {
            validate_workspace_name(workspace)?;
            format!("{ATTEMPT_REF_PREFIX}{workspace}/")
        };
        let (out, _, _) = self.run_git(
            None,
            None,
            &[],
            &["for-each-ref", "--format=%(refname)%00%(objectname)", &prefix],
        )?;
        if out.is_empty() {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        for raw_line in out.split(|b| *b == b'\n') {
            let line = trim_ascii_ws(raw_line);
            if line.is_empty() {
                continue;
            }
            let Some(nul) = line.iter().position(|b| *b == 0) else {
                return Err(AttemptError::Other(format!(
                    "attempt: malformed for-each-ref line {:?}",
                    String::from_utf8_lossy(line)
                )));
            };
            let ref_name = String::from_utf8_lossy(&line[..nul]).into_owned();
            let commit_oid = String::from_utf8_lossy(&line[nul + 1..]).trim().to_string();
            records.push(self.read_checkpoint_commit(&ref_name, &commit_oid)?);
        }
        records.sort_by(|a, b| {
            a.workspace
                .cmp(&b.workspace)
                .then_with(|| a.commit_oid.cmp(&b.commit_oid))
        });
        Ok(records)
    }

    /// Cleanly rebuilds the attached derived index entirely from Git refs.
    pub fn rebuild_index(&self) -> Result<usize, AttemptError> {
        let idx = self
            .index
            .as_ref()
            .ok_or_else(|| AttemptError::Other("attempt: no derived index configured".into()))?;
        idx.rebuild_from_refs(self)
    }

    fn read_checkpoint_commit(
        &self,
        ref_name: &str,
        commit_oid_str: &str,
    ) -> Result<CheckpointRecord, AttemptError> {
        let (body, _, _) =
            self.run_git(None, None, &[], &["show", "-s", "--format=%B", commit_oid_str])?;
        let Some(sep) = body.windows(2).position(|w| w == b"\n\n") else {
            return Err(AttemptError::Other(format!(
                "attempt: commit {commit_oid_str} missing metadata payload"
            )));
        };
        let meta_raw = trim_ascii_ws(&body[sep + 2..]);
        let mut rec: CheckpointRecord = decode_strict_json(meta_raw)?;
        if rec.schema_version != SCHEMA_VERSION_ATTEMPT {
            return Err(AttemptError::Other(format!(
                "attempt: commit {commit_oid_str} unsupported schema {:?}",
                rec.schema_version
            )));
        }
        validate_workspace_name(&rec.workspace)?;
        let expected_ref = format!("{ATTEMPT_REF_PREFIX}{}/{commit_oid_str}", rec.workspace);
        if ref_name != expected_ref {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "attempt: commit {commit_oid_str} workspace {:?} does not match ref {ref_name:?}",
                    rec.workspace
                ),
                false,
            )
            .into());
        }
        if rec.metadata_digest.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("attempt: commit {commit_oid_str} missing metadata_digest"),
                false,
            )
            .into());
        }
        let mut check_copy = rec.clone();
        check_copy.commit_oid.clear();
        check_copy.ref_name.clear();
        check_copy.metadata_digest.clear();
        check_copy.index_contended = false;
        let (_, computed_digest) = canonical_json_and_sha256(&check_copy)?;
        if computed_digest != rec.metadata_digest {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "attempt: commit {commit_oid_str} metadata_digest mismatch: got {} want {computed_digest}",
                    rec.metadata_digest
                ),
                false,
            )
            .into());
        }
        let commit_oid = Oid::from_hex_for_kind(commit_oid_str, self.git.hash_kind())?;
        let snap = self.git.open_commit(commit_oid)?;
        let actual_tree = snap.tree_oid.to_hex_string();
        if actual_tree != rec.tree_oid {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "attempt: commit {commit_oid_str} tree mismatch: git={actual_tree} metadata={}",
                    rec.tree_oid
                ),
                false,
            )
            .into());
        }
        let parents = self.git.commit_parents(commit_oid)?;
        if parents.len() != 1 || parents[0].to_hex_string() != rec.base_oid {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "attempt: commit {commit_oid_str} parent mismatch: git={parents:?} metadata={}",
                    rec.base_oid
                ),
                false,
            )
            .into());
        }
        rec.commit_oid = commit_oid_str.to_string();
        rec.ref_name = ref_name.to_string();
        Ok(rec)
    }

    fn read_base_tree_entries(
        &self,
        base_oid: &str,
    ) -> Result<BTreeMap<String, BaseTreeEntry>, AttemptError> {
        let (out, _, _) = self.run_git(None, None, &[], &["ls-tree", "-r", "-z", base_oid])?;
        let mut res = BTreeMap::new();
        for chunk in out.split(|b| *b == 0) {
            if chunk.is_empty() {
                continue;
            }
            let Some(tab) = chunk.iter().position(|b| *b == b'\t') else {
                return Err(AttemptError::Other(format!(
                    "attempt: malformed ls-tree entry {:?}",
                    String::from_utf8_lossy(chunk)
                )));
            };
            let header = std::str::from_utf8(&chunk[..tab])
                .map_err(|e| AttemptError::Other(format!("attempt: ls-tree header UTF-8: {e}")))?;
            let fields: Vec<&str> = header.split_whitespace().collect();
            if fields.len() != 3 {
                return Err(AttemptError::Other(format!(
                    "attempt: malformed ls-tree header {header:?}"
                )));
            }
            if fields[1] != "blob" {
                continue;
            }
            let path = std::str::from_utf8(&chunk[tab + 1..])
                .map_err(|e| AttemptError::Other(format!("attempt: ls-tree path UTF-8: {e}")))?;
            res.insert(
                path.to_string(),
                BaseTreeEntry {
                    mode: fields[0].to_string(),
                    oid: fields[2].to_string(),
                },
            );
        }
        Ok(res)
    }

    fn read_real_index_staged(&self) -> Result<BTreeMap<String, StagedIndexEntry>, AttemptError> {
        // Strictly read-only inspection (GIT_OPTIONAL_LOCKS=0); never mutates .git/index.
        let (out, _, _) = self.run_git(None, None, &[], &["ls-files", "--stage", "-z"])?;
        let mut res = BTreeMap::new();
        for chunk in out.split(|b| *b == 0) {
            if chunk.is_empty() {
                continue;
            }
            let Some(tab) = chunk.iter().position(|b| *b == b'\t') else {
                return Err(AttemptError::Other(format!(
                    "attempt: malformed ls-files entry {:?}",
                    String::from_utf8_lossy(chunk)
                )));
            };
            let header = std::str::from_utf8(&chunk[..tab])
                .map_err(|e| AttemptError::Other(format!("attempt: ls-files header UTF-8: {e}")))?;
            let fields: Vec<&str> = header.split_whitespace().collect();
            if fields.len() != 3 {
                return Err(AttemptError::Other(format!(
                    "attempt: malformed ls-files header {header:?}"
                )));
            }
            // Keep stage 0 only.
            if fields[2] == "0" {
                let path = std::str::from_utf8(&chunk[tab + 1..])
                    .map_err(|e| AttemptError::Other(format!("attempt: ls-files path UTF-8: {e}")))?;
                res.insert(
                    path.to_string(),
                    StagedIndexEntry {
                        mode: fields[0].to_string(),
                        oid: fields[1].to_string(),
                    },
                );
            }
        }
        Ok(res)
    }

    fn working_tree_matches_base(&self, fp: &PathFingerprint, base: &BaseTreeEntry) -> bool {
        if kind_to_mode(fp.kind) != base.mode {
            return false;
        }
        let Ok((blob, _, _)) = self.run_git(None, None, &[], &["cat-file", "blob", &base.oid]) else {
            return false;
        };
        sha256_hex(&blob) == fp.sha256_hex
    }

    fn blob_sha256(&self, oid: &str) -> Result<String, AttemptError> {
        let (data, _, _) = self.run_git(None, None, &[], &["cat-file", "blob", oid])?;
        Ok(sha256_hex(&data))
    }

    fn hash_blob_no_filters(
        &self,
        tmp_index_path: &Path,
        raw: &[u8],
    ) -> Result<String, AttemptError> {
        let (out, _, _) = self.run_git(
            Some(tmp_index_path),
            Some(raw),
            &[],
            &["hash-object", "-w", "--no-filters", "--stdin"],
        )?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    fn walk_working_tree(&self) -> Result<Vec<String>, AttemptError> {
        let mut paths = Vec::new();
        self.walk_dir(&self.repo_root, &mut paths)?;
        paths.sort();
        Ok(paths)
    }

    fn walk_dir(&self, dir: &Path, out: &mut Vec<String>) -> Result<(), AttemptError> {
        let rd = fs::read_dir(dir).map_err(|e| {
            AttemptError::Other(format!("attempt: read_dir {}: {e}", dir.display()))
        })?;
        for entry in rd {
            let entry = entry.map_err(|e| {
                AttemptError::Other(format!("attempt: walk working tree: {e}"))
            })?;
            let full = entry.path();
            if entry.file_name() == ".git" {
                continue;
            }
            let rel = full.strip_prefix(&self.repo_root).map_err(|e| {
                AttemptError::Other(format!("attempt: strip_prefix {}: {e}", full.display()))
            })?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| AttemptError::Other(format!("attempt: non-UTF8 path {rel:?}")))?
                .replace(std::path::MAIN_SEPARATOR, "/");
            if rel_str.split('/').any(|seg| seg == ".git") {
                continue;
            }
            let ft = entry.file_type().map_err(|e| {
                AttemptError::Other(format!("attempt: file_type {}: {e}", full.display()))
            })?;
            if ft.is_dir() {
                self.walk_dir(&full, out)?;
            } else {
                out.push(rel_str);
            }
        }
        Ok(())
    }

    fn fingerprint_path(&self, rel: &str) -> Result<PathFingerprint, AttemptError> {
        let full_path = self.repo_root.join(rel);
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PathFingerprint::deleted()),
            Err(e) => {
                return Err(AttemptError::Other(format!(
                    "attempt: lstat {rel:?}: {e}"
                )));
            }
        };
        let mut fp = PathFingerprint {
            exists: true,
            kind: "file",
            mode: meta.mode(),
            size: meta.size(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            sha256_hex: String::new(),
            raw_content: Vec::new(),
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full_path).map_err(|e| {
                AttemptError::Other(format!("attempt: readlink {rel:?}: {e}"))
            })?;
            let raw = target.to_string_lossy().as_bytes().to_vec();
            fp.kind = "symlink";
            fp.sha256_hex = sha256_hex(&raw);
            fp.raw_content = raw;
            return Ok(fp);
        }
        if !meta.file_type().is_file() {
            return Ok(PathFingerprint::deleted());
        }
        let mut file = match File::open(&full_path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PathFingerprint::deleted()),
            Err(e) => {
                return Err(AttemptError::Other(format!("attempt: open {rel:?}: {e}")));
            }
        };
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
            .map_err(|e| AttemptError::Other(format!("attempt: read {rel:?}: {e}")))?;
        fp.kind = if meta.permissions().mode() & 0o111 != 0 {
            "exec"
        } else {
            "file"
        };
        fp.sha256_hex = sha256_hex(&raw);
        fp.raw_content = raw;
        Ok(fp)
    }

    fn run_git(
        &self,
        index_file: Option<&Path>,
        stdin: Option<&[u8]>,
        extra_env: &[&str],
        sub_args: &[&str],
    ) -> Result<GitCmdOutput, AttemptError> {
        let repo_str = self.repo_root.to_string_lossy().into_owned();
        let safe_dir = format!("safe.directory={repo_str}");
        let mut cmd = Command::new(&self.git_bin);
        cmd.env_clear()
            .env("PATH", &self.path_env)
            .env("HOME", "/nonexistent")
            .env("XDG_CONFIG_HOME", "/nonexistent")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_REPLACE_REF_BASE", "refs/oath-no-replace-never/")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_PAGER", "cat")
            .env("LC_ALL", "C")
            .env("TZ", "UTC");
        if let Some(idx) = index_file {
            cmd.env("GIT_INDEX_FILE", idx);
        }
        for kv in extra_env {
            if let Some((k, v)) = kv.split_once('=') {
                cmd.env(k, v);
            }
        }
        cmd.args([
            "-C",
            &repo_str,
            "--no-replace-objects",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.safecrlf=false",
            "-c",
            "core.eol=lf",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.pager=cat",
            "-c",
            "core.quotePath=false",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.excludesFile=/dev/null",
            "-c",
            "core.symlinks=true",
            "-c",
            "gpg.program=/dev/null",
            "-c",
            "advice.detachedHead=false",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "safe.bareRepository=all",
            "-c",
            &safe_dir,
        ]);
        cmd.args(sub_args);

        let output = if let Some(input) = stdin {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd
                .spawn()
                .map_err(|e| AttemptError::Other(format!("attempt: spawn git {sub_args:?}: {e}")))?;
            if let Some(mut child_stdin) = child.stdin.take()
                && let Err(e) = child_stdin.write_all(input)
                && e.kind() != ErrorKind::BrokenPipe
            {
                return Err(AttemptError::Other(format!(
                    "attempt: write git stdin: {e}"
                )));
            }
            child
                .wait_with_output()
                .map_err(|e| AttemptError::Other(format!("attempt: wait git: {e}")))?
        } else {
            cmd.stdin(Stdio::null())
                .output()
                .map_err(|e| AttemptError::Other(format!("attempt: spawn git {sub_args:?}: {e}")))?
        };
        if !output.status.success() {
            return Err(AttemptError::Other(format!(
                "attempt: git {:?} failed (exit {:?}): {}",
                sub_args,
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok((output.stdout, output.stderr, output.status.code()))
    }
}

/// Validates a workspace name against strict ref-safety rules.
pub fn validate_workspace_name(ws: &str) -> Result<(), OathError> {
    let invalid = |msg: String| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            msg,
            false,
        )
    };
    if ws.is_empty() || ws.len() > MAX_WORKSPACE_LEN {
        return Err(invalid(format!("attempt: invalid workspace name {ws:?}")));
    }
    if ws.contains("..") || ws.starts_with('.') || ws.starts_with('-') || ws.ends_with('.') {
        return Err(invalid(format!("attempt: invalid workspace name {ws:?}")));
    }
    if ws.to_ascii_lowercase().ends_with(".lock") {
        return Err(invalid(format!(
            "attempt: workspace name {ws:?} must not end with .lock"
        )));
    }
    for b in ws.bytes() {
        let ok = b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        if !ok {
            return Err(invalid(format!(
                "attempt: illegal character in workspace name {ws:?}"
            )));
        }
    }
    let sample_ref = format!("{ATTEMPT_REF_PREFIX}{ws}/{}", "a".repeat(40));
    if !is_valid_git_ref_name(&sample_ref) {
        return Err(invalid(format!(
            "attempt: workspace name {ws:?} produces invalid git ref {sample_ref:?}"
        )));
    }
    Ok(())
}

fn kind_to_mode(kind: &str) -> &'static str {
    match kind {
        "exec" => "100755",
        "symlink" => "120000",
        _ => "100644",
    }
}

fn mode_to_kind(mode: &str) -> &'static str {
    match mode {
        "100755" => "exec",
        "120000" => "symlink",
        _ => "file",
    }
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn sanitize_path(raw: Option<&OsStr>) -> String {
    const FALLBACK: &str = "/usr/bin:/bin";
    let Some(raw) = raw else {
        return FALLBACK.to_string();
    };
    let mut seen = HashSet::new();
    let mut clean = Vec::new();
    for p in env::split_paths(raw) {
        if p.as_os_str().is_empty() || !p.is_absolute() || p.to_string_lossy().contains('\0') {
            continue;
        }
        let mut norm = PathBuf::new();
        for comp in p.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    norm.pop();
                }
                other => norm.push(other.as_os_str()),
            }
        }
        if norm.is_absolute() && seen.insert(norm.clone()) {
            clean.push(norm);
        }
    }
    if clean.is_empty() {
        FALLBACK.to_string()
    } else {
        env::join_paths(clean)
            .map(|os| os.to_string_lossy().into_owned())
            .unwrap_or_else(|_| FALLBACK.to_string())
    }
}

fn look_path_clean(file: &str, clean_path: &str) -> Result<PathBuf, AttemptError> {
    for dir in env::split_paths(clean_path) {
        let cand = dir.join(file);
        if let Ok(meta) = fs::metadata(&cand)
            && !meta.is_dir()
            && (meta.permissions().mode() & 0o111 != 0)
        {
            return Ok(cand);
        }
    }
    Err(AttemptError::Other(format!(
        "attempt: {file} binary not found in sanitized PATH ({clean_path})"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::os::unix::fs::symlink;
    use std::time::{Duration, Instant};

    fn run_git_test(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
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

    fn init_test_repo() -> (TempDir, String) {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        run_git_test(p, &["init", "-b", "main"]);
        fs::write(p.join("keep.txt"), "keep\n").unwrap();
        fs::write(p.join("delete-me.txt"), "gone soon\n").unwrap();
        fs::write(p.join("staged-edit.txt"), "v1\n").unwrap();
        run_git_test(p, &["add", "."]);
        run_git_test(p, &["commit", "-m", "initial"]);
        let head = run_git_test(p, &["rev-parse", "HEAD"]);
        (dir, head)
    }

    #[test]
    fn capture_deletes_symlinks_unusual_paths_and_staged_only() {
        let (repo_dir, base_oid) = init_test_repo();
        let repo = repo_dir.path();

        // Stage a blob-only edit to staged-edit.txt without changing working tree bytes.
        let mut child = Command::new("git")
            .args(["hash-object", "-w", "--stdin"])
            .current_dir(repo)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"v2-staged-only\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let v2_oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        run_git_test(
            repo,
            &[
                "update-index",
                "--cacheinfo",
                &format!("100644,{v2_oid},staged-edit.txt"),
            ],
        );

        let index_path = repo.join(".git").join("index");
        let index_before = fs::read(&index_path).unwrap();

        fs::remove_file(repo.join("delete-me.txt")).unwrap();

        let symlink_target = "../target with spaces/café.txt";
        symlink(symlink_target, repo.join("link-to-target")).unwrap();
        let want_sym_hash = sha256_hex(symlink_target.as_bytes());

        let unusual_paths = [
            "dir with spaces/file \"quoted\".txt",
            "üñîçødê/αβγ.txt",
            "-leading-dash.txt",
        ];
        for rel in unusual_paths {
            let full = repo.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full, format!("payload:{rel}\n")).unwrap();
        }

        let run_sh = repo.join("run.sh");
        fs::write(&run_sh, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&run_sh, fs::Permissions::from_mode(0o755)).unwrap();

        let idx_dir = TempDir::new().unwrap();
        let idx_path = idx_dir.path().join("derived-index.json");
        let idx = Arc::new(DerivedIndex::new(&idx_path, Duration::from_millis(50)).unwrap());
        let mgr = CheckpointManager::new(repo, Some(Arc::clone(&idx))).unwrap();

        let rec = mgr
            .capture("ws-alpha", &base_oid, CaptureOptions::default())
            .unwrap();
        assert!(!rec.provisional && !rec.concurrent_edit);
        assert!(rec
            .ref_name
            .starts_with(&format!("{ATTEMPT_REF_PREFIX}ws-alpha/{}", rec.commit_oid)));

        // Real .git/index must be byte-for-byte untouched.
        let index_after = fs::read(&index_path).unwrap();
        assert_eq!(index_before, index_after);

        assert_eq!(rec.deleted_paths, vec!["delete-me.txt"]);
        let raw_tree = Command::new("git")
            .args(["ls-tree", "-r", "-z", "--name-only", &rec.commit_oid])
            .current_dir(repo)
            .output()
            .unwrap()
            .stdout;
        let tree_files: HashSet<String> = raw_tree
            .split(|b| *b == 0)
            .filter(|b| !b.is_empty())
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        assert!(!tree_files.contains("delete-me.txt"));
        for rel in unusual_paths {
            assert!(tree_files.contains(rel), "missing unusual path {rel:?}");
        }

        let mut found_sym = false;
        let mut found_staged = false;
        let mut found_exec = false;
        for e in &rec.entries {
            if e.path == "link-to-target" {
                found_sym = true;
                assert_eq!(e.git_mode, "120000");
                assert_eq!(e.kind, "symlink");
                assert_eq!(e.content_sha256, want_sym_hash);
            }
            if e.path == "staged-edit.txt" {
                found_staged = true;
                assert!(e.staged_only);
                assert_eq!(e.blob_oid, v2_oid);
            }
            if e.path == "run.sh" {
                found_exec = true;
                assert_eq!(e.git_mode, "100755");
                assert_eq!(e.kind, "exec");
            }
        }
        assert!(found_sym && found_staged && found_exec);

        let got_staged = run_git_test(repo, &["show", &format!("{}:staged-edit.txt", rec.commit_oid)]);
        assert_eq!(got_staged, "v2-staged-only");

        let mut verifier_ran = false;
        mgr.run_with_index_closed(|| {
            assert!(idx.is_closed());
            verifier_ran = true;
            Ok(())
        })
        .unwrap();
        assert!(verifier_ran);
        idx.reopen();

        // Delete AND corrupt derived index, then rebuild 100% cleanly from Git refs.
        fs::remove_file(&idx_path).unwrap();
        assert!(idx.get(&rec.commit_oid).unwrap().is_none());
        fs::write(&idx_path, "{corrupted json").unwrap();
        assert!(idx.get(&rec.commit_oid).unwrap().is_none());

        let rebuilt = mgr.rebuild_index().unwrap();
        assert_eq!(rebuilt, 1);
        let got = idx.get(&rec.commit_oid).unwrap().unwrap();
        assert_eq!(got.tree_oid, rec.tree_oid);
        assert_eq!(got.metadata_digest, rec.metadata_digest);
        assert_eq!(got.entries.len(), rec.entries.len());
    }

    #[test]
    fn concurrent_edit_detection() {
        let (repo_dir, base_oid) = init_test_repo();
        let repo = repo_dir.path();
        let mgr = CheckpointManager::new(repo, None).unwrap();

        let target = repo.join("keep.txt");
        let target_clone = target.clone();
        let opts = CaptureOptions::default().with_pre_verify_hook(move || {
            let _ = fs::write(&target_clone, "mutated-mid-capture!\n");
        });
        let err = mgr.capture("ws-race", &base_oid, opts).unwrap_err();
        match err {
            AttemptError::ConcurrentEdit { record, .. } => {
                assert!(record.provisional && record.concurrent_edit);
                assert_eq!(record.changed_paths, vec!["keep.txt"]);
            }
            other => panic!("expected ConcurrentEdit, got {other:?}"),
        }
        // Default keep_provisional=false must NOT pin a torn read.
        let refs = run_git_test(repo, &["for-each-ref", ATTEMPT_REF_PREFIX]);
        assert!(refs.is_empty(), "expected no pinned ref, got {refs:?}");

        // With keep_provisional=true, it pins as provisional while still returning ConcurrentEdit.
        let target_clone2 = target;
        let mut opts2 = CaptureOptions::default().with_pre_verify_hook(move || {
            let _ = fs::write(&target_clone2, "mutated-again!\n");
        });
        opts2.keep_provisional = true;
        let err2 = mgr.capture("ws-race", &base_oid, opts2).unwrap_err();
        match err2 {
            AttemptError::ConcurrentEdit { record, .. } => {
                assert!(record.provisional);
                assert!(!record.commit_oid.is_empty());
                assert!(!record.ref_name.is_empty());
            }
            other => panic!("expected ConcurrentEdit, got {other:?}"),
        }
    }

    #[test]
    fn derived_index_lock_contention_fallback() {
        let (repo_dir, base_oid) = init_test_repo();
        let repo = repo_dir.path();
        let idx_dir = TempDir::new().unwrap();
        let idx_path = idx_dir.path().join("contended.json");
        let idx = Arc::new(DerivedIndex::new(&idx_path, Duration::from_millis(30)).unwrap());
        let mgr = CheckpointManager::new(repo, Some(Arc::clone(&idx))).unwrap();

        let lock_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(idx.lock_path())
            .unwrap();
        lock_file.lock().unwrap();

        let start = Instant::now();
        let rec = mgr
            .capture("ws-contend", &base_oid, CaptureOptions::default())
            .unwrap();
        let elapsed = start.elapsed();
        assert!(rec.index_contended);
        assert!(elapsed < Duration::from_millis(500), "took {elapsed:?}");
        assert!(idx.get(&rec.commit_oid).unwrap().is_none());

        lock_file.unlock().unwrap();
        drop(lock_file);

        let count = mgr.rebuild_index().unwrap();
        assert_eq!(count, 1);
        let got = idx.get(&rec.commit_oid).unwrap().unwrap();
        assert_eq!(got.commit_oid, rec.commit_oid);
    }

    #[test]
    fn p107_and_p202_attempt_hardening_regressions() {
        let (repo_dir, base_oid) = init_test_repo();
        let repo = repo_dir.path();
        let mgr = CheckpointManager::new(repo, None).unwrap();

        // 1. Reject .lock suffix (case-insensitive) and trailing '.' as PolicyViolation.
        for bad_ws in ["foo.lock", "BAR.LOCK", "ws.", "../evil", "a/b", "-dash"] {
            let err = mgr
                .capture(bad_ws, &base_oid, CaptureOptions::default())
                .unwrap_err();
            let (status, reason, _) = err.gate_status_and_reason();
            assert_eq!(status, GateStatus::PolicyViolation, "ws={bad_ws:?}");
            assert_eq!(reason, REASON_INVALID_SIGNATURE_OR_SCHEMA, "ws={bad_ws:?}");
        }

        // 2. Staged-only NEW file removed from working tree MUST be captured.
        let new_staged = repo.join("staged-new.txt");
        fs::write(&new_staged, "brand new staged\n").unwrap();
        run_git_test(repo, &["add", "staged-new.txt"]);
        let staged_new_oid = run_git_test(repo, &["ls-files", "-s", "staged-new.txt"])
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_string();
        fs::remove_file(&new_staged).unwrap();

        // 3. Nested sub/.git/ directory MUST be skipped.
        let nested_git = repo.join("nested").join(".git");
        fs::create_dir_all(&nested_git).unwrap();
        fs::write(nested_git.join("config"), "[core]\n").unwrap();

        let fixed_time = Utc.with_ymd_and_hms(2027, 2, 1, 12, 0, 0).unwrap();
        let opts = CaptureOptions {
            now: Some(fixed_time),
            ..CaptureOptions::default()
        };
        let rec1 = mgr.capture("ws-hardened", &base_oid, opts.clone()).unwrap();

        let mut saw_staged_new = false;
        for e in &rec1.entries {
            if e.path == "staged-new.txt" {
                saw_staged_new = true;
                assert!(e.staged_only);
                assert_eq!(e.blob_oid, staged_new_oid);
            }
            assert!(!e.path.contains(".git"), "leaked .git path: {}", e.path);
        }
        assert!(saw_staged_new);
        let got_new = run_git_test(
            repo,
            &["show", &format!("{}:staged-new.txt", rec1.commit_oid)],
        );
        assert_eq!(got_new, "brand new staged");

        // 4. Re-capturing identical checkpoint OID is idempotent.
        let rec2 = mgr.capture("ws-hardened", &base_oid, opts).unwrap();
        assert_eq!(rec2.commit_oid, rec1.commit_oid);

        // 5. Reject tampered metadata_digest and workspace mismatch against refName.
        assert_eq!(mgr.list_from_refs("ws-hardened").unwrap().len(), 1);

        let make_commit_with_rec = |rec: &CheckpointRecord, label: &str| -> String {
            let raw = serde_json::to_vec(rec).unwrap();
            let canon = canonicalize_json(&raw).unwrap();
            let msg = format!("oath-checkpoint {label}\n\n{}\n", std::str::from_utf8(&canon).unwrap());
            let mut child = Command::new("git")
                .args(["commit-tree", &rec.tree_oid, "-p", &base_oid])
                .current_dir(repo)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(msg.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        let forged = CheckpointRecord {
            schema_version: SCHEMA_VERSION_ATTEMPT.to_string(),
            workspace: "ws-forged".to_string(),
            base_oid: base_oid.clone(),
            tree_oid: rec1.tree_oid.clone(),
            commit_oid: String::new(),
            ref_name: String::new(),
            provisional: false,
            concurrent_edit: false,
            changed_paths: Vec::new(),
            entries: Vec::new(),
            deleted_paths: Vec::new(),
            metadata_digest: "0".repeat(64),
            captured_at: fixed_time,
            index_contended: false,
        };
        let forged_oid = make_commit_with_rec(&forged, "ws-forged");
        run_git_test(
            repo,
            &[
                "update-ref",
                &format!("{ATTEMPT_REF_PREFIX}ws-forged/{forged_oid}"),
                &forged_oid,
            ],
        );
        assert!(mgr.list_from_refs("ws-forged").is_err());

        let mut mismatch = CheckpointRecord {
            schema_version: SCHEMA_VERSION_ATTEMPT.to_string(),
            workspace: "ws-other".to_string(),
            base_oid: base_oid.clone(),
            tree_oid: rec1.tree_oid.clone(),
            commit_oid: String::new(),
            ref_name: String::new(),
            provisional: false,
            concurrent_edit: false,
            changed_paths: Vec::new(),
            entries: Vec::new(),
            deleted_paths: Vec::new(),
            metadata_digest: String::new(),
            captured_at: fixed_time,
            index_contended: false,
        };
        mismatch.metadata_digest = canonical_json_and_sha256(&mismatch).unwrap().1;
        let mismatch_oid = make_commit_with_rec(&mismatch, "ws-other");
        run_git_test(
            repo,
            &[
                "update-ref",
                &format!("{ATTEMPT_REF_PREFIX}ws-mismatch/{mismatch_oid}"),
                &mismatch_oid,
            ],
        );
        assert!(mgr.list_from_refs("ws-mismatch").is_err());

        // 6. DerivedIndex: 0o700 dir perms, symlink rejection on path & lockPath, 16 MiB cap.
        let tmp = TempDir::new().unwrap();
        let real_target = tmp.path().join("target.json");
        fs::write(&real_target, "{}").unwrap();
        let sec_dir = tmp.path().join("idxdir");
        fs::create_dir_all(&sec_dir).unwrap();
        let sym_idx_path = sec_dir.join("idx.json");
        symlink(&real_target, &sym_idx_path).unwrap();
        let sym_idx = DerivedIndex::new(&sym_idx_path, Duration::from_millis(50)).unwrap();
        assert!(sym_idx.put(&rec1).is_err());

        let sym_lock_dir = tmp.path().join("lockdir");
        fs::create_dir_all(&sym_lock_dir).unwrap();
        let lock_idx_path = sym_lock_dir.join("idx.json");
        symlink(&real_target, format!("{}.lock", lock_idx_path.display())).unwrap();
        let sym_lock_idx = DerivedIndex::new(&lock_idx_path, Duration::from_millis(50)).unwrap();
        assert!(sym_lock_idx.put(&rec1).is_err());

        let perm_dir = tmp.path().join("new-private-dir");
        let perm_idx =
            DerivedIndex::new(perm_dir.join("idx.json"), Duration::from_millis(50)).unwrap();
        perm_idx.put(&rec1).unwrap();
        let perm_meta = fs::metadata(&perm_dir).unwrap();
        assert_eq!(perm_meta.permissions().mode() & 0o077, 0);

        let oversized = tmp.path().join("huge.json");
        let f = File::create(&oversized).unwrap();
        f.set_len((MAX_DERIVED_INDEX_BYTES + 1024) as u64).unwrap();
        drop(f);
        let huge_idx = DerivedIndex::new(&oversized, Duration::from_millis(50)).unwrap();
        assert!(huge_idx.load_unlocked_for_test().is_err());
    }
}
