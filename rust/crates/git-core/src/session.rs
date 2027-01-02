use crate::diff::{DiffBackendPolicy, DiffReport};
use crate::error::GitError;
use crate::objects::{PathBlobLookup, SnapshotPair};
#[cfg(feature = "gitoxide")]
use crate::oid::is_valid_hex_oid;
use crate::oid::{HashKind, Oid};
use crate::walk::WalkedTree;
#[cfg(feature = "gitoxide")]
use std::fs;
#[cfg(feature = "gitoxide")]
use std::path::Path;
use std::path::PathBuf;

/// Read-only interface over immutable Git commits, trees, blobs, and controlled diffs.
///
/// Implemented by [`GitSession`] when the `gitoxide` feature is enabled.
pub trait GitObjectReader {
    fn hash_kind(&self) -> HashKind;
    fn open_snapshot(&self, base_hex: &str, candidate_hex: &str) -> Result<SnapshotPair, GitError>;
    fn walk_tree(&self, tree_oid: Oid) -> Result<WalkedTree, GitError>;
    fn read_blob_at_tree(&self, tree_oid: Oid, rel_path: &str) -> Result<PathBlobLookup, GitError>;
    fn diff_trees(
        &self,
        base_tree: Oid,
        cand_tree: Oid,
        policy: DiffBackendPolicy,
    ) -> Result<DiffReport, GitError>;
}

/// Resource limits applied to every object read and tree traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoLimits {
    /// Maximum decoded byte size of any single Git object.
    pub max_object_bytes: u64,
    /// Maximum aggregate decoded bytes across all unique objects read in one request.
    pub max_total_decoded_bytes: u64,
    /// Maximum tree nesting depth.
    pub max_tree_depth: usize,
    /// Maximum number of leaf entries in a walked tree.
    pub max_entries: usize,
    /// Maximum aggregate retained bytes in the request-scoped blob map.
    pub max_retained_bytes: u64,
}

impl Default for RepoLimits {
    fn default() -> Self {
        Self {
            max_object_bytes: 64 * 1024 * 1024,         // 64 MiB per object
            max_total_decoded_bytes: 512 * 1024 * 1024, // 512 MiB aggregate decoded
            max_tree_depth: 256,
            max_entries: 500_000,
            max_retained_bytes: 512 * 1024 * 1024, // 512 MiB retained memory
        }
    }
}

/// Verified repository identity metadata captured at session open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoIdentity {
    pub canonical_git_dir: PathBuf,
    pub canonical_common_dir: PathBuf,
    pub canonical_work_dir: Option<PathBuf>,
    pub is_bare: bool,
    pub is_linked_worktree: bool,
    pub hash_kind: HashKind,
}

/// Isolated, read-only Gitoxide session bound to one controller-selected repository.
///
/// Opening with `gix::open::Options::isolated()` ignores user/system/environment Git config
/// and disables replacement objects (`core.useReplaceRefs=false`). It explicitly rejects
/// shallow repositories, object alternates, and partial-clone promisor repositories.
#[cfg(feature = "gitoxide")]
pub struct GitSession {
    pub(crate) repo: gix::Repository,
    identity: RepoIdentity,
    limits: RepoLimits,
    repo_root_input: PathBuf,
}

#[cfg(feature = "gitoxide")]
impl GitSession {
    /// Open a controller-selected repository with default safety limits.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GitError> {
        Self::open_with_limits(path, RepoLimits::default())
    }

    /// Open a controller-selected repository with explicit resource limits.
    pub fn open_with_limits(path: impl AsRef<Path>, limits: RepoLimits) -> Result<Self, GitError> {
        let raw_path = path.as_ref();
        if raw_path.as_os_str().is_empty() {
            return Err(GitError::InvalidRepoPath("repository path must not be empty".into()));
        }
        let abs = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            std::env::current_dir()?.join(raw_path)
        };
        let meta = fs::metadata(&abs).map_err(|e| {
            GitError::InvalidRepoPath(format!("stat {}: {e}", abs.display()))
        })?;
        if !meta.is_dir() {
            return Err(GitError::InvalidRepoPath(format!(
                "repository path is not a directory: {}",
                abs.display()
            )));
        }

        let opts = gix::open::Options::isolated()
            .config_overrides(["core.useReplaceRefs=false"]);
        let repo = gix::open_opts(&abs, opts)
            .map_err(|e| GitError::OpenFailed(format!("{}: {e}", abs.display())))?;

        let git_dir = repo.git_dir().to_path_buf();
        let common_dir = repo.common_dir().to_path_buf();
        let objects_dir = common_dir.join("objects");
        if !objects_dir.is_dir() {
            return Err(GitError::UnsupportedRepository(format!(
                "object directory missing: {}",
                objects_dir.display()
            )));
        }

        // Reject shallow repositories explicitly.
        if repo
            .is_shallow()
            .map_err(|e| GitError::OpenFailed(format!("check shallow state: {e}")))?
        {
            return Err(GitError::UnsupportedRepository(
                "shallow repositories are not supported".into(),
            ));
        }

        // Reject object alternates (external untrusted object stores).
        let alternates_file = objects_dir.join("info").join("alternates");
        if alternates_file.exists() {
            let content = fs::read_to_string(&alternates_file).map_err(|e| {
                GitError::UnsupportedRepository(format!(
                    "failed to inspect alternates file {}: {e}",
                    alternates_file.display()
                ))
            })?;
            let has_alternate = content
                .lines()
                .map(str::trim)
                .any(|l| !l.is_empty() && !l.starts_with('#'));
            if has_alternate {
                return Err(GitError::UnsupportedRepository(
                    "repository object alternates are not supported".into(),
                ));
            }
        }

        // Reject partial-clone / promisor repositories (incomplete object database).
        let pack_dir = objects_dir.join("pack");
        if pack_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&pack_dir)
        {
            for ent in entries.flatten() {
                if ent.file_name().to_string_lossy().ends_with(".promisor") {
                    return Err(GitError::UnsupportedRepository(
                        "partial-clone / promisor repositories are not supported".into(),
                    ));
                }
            }
        }
        if repo
            .config_snapshot()
            .string("extensions.partialclone")
            .is_some()
        {
            return Err(GitError::UnsupportedRepository(
                "extensions.partialClone repositories are not supported".into(),
            ));
        }

        // Verify replacement objects are completely inactive.
        if repo.objects.store_ref().replacements().next().is_some() {
            return Err(GitError::UnsupportedRepository(
                "active replacement objects are not permitted".into(),
            ));
        }

        let canonical_git_dir = fs::canonicalize(&git_dir)?;
        let canonical_common_dir = fs::canonicalize(&common_dir)?;
        let canonical_work_dir = match repo.workdir() {
            Some(wd) => Some(fs::canonicalize(wd)?),
            None => None,
        };
        let is_linked_worktree = canonical_git_dir != canonical_common_dir;
        let is_bare = canonical_work_dir.is_none();
        let hash_kind = HashKind::from_gix(repo.object_hash());

        Ok(Self {
            repo,
            identity: RepoIdentity {
                canonical_git_dir,
                canonical_common_dir,
                canonical_work_dir,
                is_bare,
                is_linked_worktree,
                hash_kind,
            },
            limits,
            repo_root_input: abs,
        })
    }

    pub fn identity(&self) -> &RepoIdentity {
        &self.identity
    }

    pub fn limits(&self) -> RepoLimits {
        self.limits
    }

    pub fn hash_kind(&self) -> HashKind {
        self.identity.hash_kind
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root_input
    }

    /// Resolve a CLI revision expression (e.g., `HEAD`, `refs/heads/main`, or a hex OID)
    /// using Gitoxide only (zero Git subprocesses).
    ///
    /// Matches Git `rev-parse --verify` behavior at the CLI boundary:
    /// - Rejects empty strings, leading `-`, and NUL bytes.
    /// - If `rev` is a syntactically valid full hex OID for this repository's hash format,
    ///   returns the lowercase OID directly (deferring existence/commit validation to
    ///   `open_commit`, matching Go's `cmd/oath/check.go`).
    /// - Otherwise resolves the symbolic revision against refs/HEAD.
    pub fn resolve_rev_cli(&self, rev: &str) -> Result<Oid, GitError> {
        validate_rev_arg(rev)?;
        if is_valid_hex_oid(rev) && rev.len() == self.hash_kind().hex_len() {
            return Oid::from_hex_for_kind(rev, self.hash_kind());
        }

        // Handle optional ~N / ^ suffix for common CLI expressions (e.g. HEAD~1, main^).
        let (base_spec, ancestors) = parse_simple_ancestry(rev);
        let base_oid = if base_spec == "HEAD" {
            let id = self.repo.head_id().map_err(|e| GitError::ResolveFailed {
                rev: rev.to_string(),
                detail: e.to_string(),
            })?;
            Oid::from_gix(id.detach())
        } else if is_valid_hex_oid(base_spec) && base_spec.len() == self.hash_kind().hex_len() {
            Oid::from_hex_for_kind(base_spec, self.hash_kind())?
        } else {
            let Some(mut reference) =
                self.repo
                    .try_find_reference(base_spec)
                    .map_err(|e| GitError::ResolveFailed {
                        rev: rev.to_string(),
                        detail: e.to_string(),
                    })?
            else {
                return Err(GitError::ResolveFailed {
                    rev: rev.to_string(),
                    detail: "reference not found".into(),
                });
            };
            let id = reference.peel_to_id().map_err(|e| GitError::ResolveFailed {
                rev: rev.to_string(),
                detail: e.to_string(),
            })?;
            Oid::from_gix(id.detach())
        };

        let mut cur = base_oid;
        for _ in 0..ancestors {
            let commit = self.repo.find_commit(cur.as_gix()).map_err(|e| {
                GitError::ResolveFailed {
                    rev: rev.to_string(),
                    detail: e.to_string(),
                }
            })?;
            let Some(parent) = commit.parent_ids().next() else {
                return Err(GitError::ResolveFailed {
                    rev: rev.to_string(),
                    detail: "commit has no parent".into(),
                });
            };
            cur = Oid::from_gix(parent.detach());
        }
        Ok(cur)
    }
}

#[cfg(feature = "gitoxide")]
impl GitObjectReader for GitSession {
    fn hash_kind(&self) -> HashKind {
        GitSession::hash_kind(self)
    }

    fn open_snapshot(&self, base_hex: &str, candidate_hex: &str) -> Result<SnapshotPair, GitError> {
        GitSession::open_snapshot(self, base_hex, candidate_hex)
    }

    fn walk_tree(&self, tree_oid: Oid) -> Result<WalkedTree, GitError> {
        GitSession::walk_tree(self, tree_oid)
    }

    fn read_blob_at_tree(&self, tree_oid: Oid, rel_path: &str) -> Result<PathBlobLookup, GitError> {
        GitSession::read_blob_at_tree(self, tree_oid, rel_path)
    }

    fn diff_trees(
        &self,
        base_tree: Oid,
        cand_tree: Oid,
        policy: DiffBackendPolicy,
    ) -> Result<DiffReport, GitError> {
        GitSession::diff_trees(self, base_tree, cand_tree, policy)
    }
}

#[cfg(feature = "gitoxide")]
fn parse_simple_ancestry(rev: &str) -> (&str, usize) {
    if let Some((base, n_str)) = rev.rsplit_once('~')
        && !base.is_empty()
    {
        if n_str.is_empty() {
            return (base, 1);
        }
        if let Ok(n) = n_str.parse::<usize>() {
            return (base, n);
        }
    }
    let carets = rev.bytes().rev().take_while(|b| *b == b'^').count();
    if carets > 0 && carets < rev.len() {
        return (&rev[..rev.len() - carets], carets);
    }
    (rev, 0)
}

pub fn validate_rev_arg(rev: &str) -> Result<(), GitError> {
    if rev.is_empty() {
        return Err(GitError::InvalidRevision("revision must not be empty".into()));
    }
    if rev.starts_with('-') {
        return Err(GitError::InvalidRevision(format!(
            "revision must not start with '-': {rev:?}"
        )));
    }
    if rev.as_bytes().contains(&0) {
        return Err(GitError::InvalidRevision(
            "revision must not contain NUL byte".into(),
        ));
    }
    Ok(())
}
