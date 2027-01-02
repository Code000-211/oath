#[cfg(feature = "gitoxide")]
use crate::error::GitError;
use crate::oid::Oid;
#[cfg(feature = "gitoxide")]
use crate::session::{GitSession, RepoLimits};
#[cfg(feature = "gitoxide")]
use std::collections::HashMap;
#[cfg(feature = "gitoxide")]
use std::sync::Arc;

/// Immutable commit identity and its root tree OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitSnapshot {
    pub commit_oid: Oid,
    pub tree_oid: Oid,
}

/// Pair of immutable base (`B`) and candidate (`C`) commit snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPair {
    pub base: CommitSnapshot,
    pub candidate: CommitSnapshot,
}

/// Result of reading a single blob path directly from a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathBlobLookup {
    /// Entry does not exist in the tree.
    NotFound,
    /// Entry is a symlink (mode `120000`), refused when reading as regular blob.
    Symlink { mode_octal: String, oid: Oid },
    /// Entry is neither a regular blob nor a symlink (e.g. directory or gitlink).
    NotABlob {
        mode_octal: String,
        object_type: &'static str,
    },
    /// Regular blob bytes (`100644` or `100755`).
    Blob {
        mode_octal: String,
        oid: Oid,
        bytes: Vec<u8>,
    },
}

/// Request-scoped deduplicating blob reader enforcing strict memory and decode limits.
#[cfg(feature = "gitoxide")]
pub struct BoundedBlobCache<'a> {
    session: &'a GitSession,
    limits: RepoLimits,
    cache: HashMap<Oid, Arc<[u8]>>,
    total_decoded_bytes: u64,
    retained_bytes: u64,
}

#[cfg(feature = "gitoxide")]
impl<'a> BoundedBlobCache<'a> {
    pub fn new(session: &'a GitSession) -> Self {
        Self {
            session,
            limits: session.limits(),
            cache: HashMap::new(),
            total_decoded_bytes: 0,
            retained_bytes: 0,
        }
    }

    pub fn unique_blobs_read(&self) -> usize {
        self.cache.len()
    }

    pub fn total_decoded_bytes(&self) -> u64 {
        self.total_decoded_bytes
    }

    pub fn retained_bytes(&self) -> u64 {
        self.retained_bytes
    }

    pub fn into_map(self) -> HashMap<Oid, Arc<[u8]>> {
        self.cache
    }

    /// Read a blob by OID, deduplicating identical OIDs within this request and
    /// checking header kind & size limits BEFORE decoding.
    pub fn read_blob(&mut self, oid: Oid) -> Result<Arc<[u8]>, GitError> {
        if let Some(existing) = self.cache.get(&oid) {
            return Ok(Arc::clone(existing));
        }

        let header = self
            .session
            .repo
            .find_header(oid.as_gix())
            .map_err(|_| GitError::MissingObject(oid.to_hex_string()))?;

        if header.kind() != gix::object::Kind::Blob {
            return Err(GitError::UnexpectedObjectKind {
                oid: oid.to_hex_string(),
                expected: "blob",
                actual: header.kind().to_string(),
            });
        }

        let size = header.size();
        if size > self.limits.max_object_bytes {
            return Err(GitError::BudgetExceeded {
                resource: "single_object_bytes",
                limit: self.limits.max_object_bytes,
                observed: size,
            });
        }

        let next_decoded = self.total_decoded_bytes.saturating_add(size);
        if next_decoded > self.limits.max_total_decoded_bytes {
            return Err(GitError::BudgetExceeded {
                resource: "total_decoded_bytes",
                limit: self.limits.max_total_decoded_bytes,
                observed: next_decoded,
            });
        }

        let next_retained = self.retained_bytes.saturating_add(size);
        if next_retained > self.limits.max_retained_bytes {
            return Err(GitError::BudgetExceeded {
                resource: "retained_bytes",
                limit: self.limits.max_retained_bytes,
                observed: next_retained,
            });
        }

        let blob = self
            .session
            .repo
            .find_blob(oid.as_gix())
            .map_err(|_| GitError::MissingObject(oid.to_hex_string()))?;

        let data = blob.detach().data;
        let actual_len = data.len() as u64;
        if actual_len > self.limits.max_object_bytes {
            return Err(GitError::BudgetExceeded {
                resource: "single_object_bytes",
                limit: self.limits.max_object_bytes,
                observed: actual_len,
            });
        }

        self.total_decoded_bytes = self.total_decoded_bytes.saturating_add(actual_len);
        self.retained_bytes = self.retained_bytes.saturating_add(actual_len);
        let arc: Arc<[u8]> = Arc::from(data.into_boxed_slice());
        self.cache.insert(oid, Arc::clone(&arc));
        Ok(arc)
    }
}

#[cfg(feature = "gitoxide")]
impl GitSession {
    /// Resolve a full commit OID strictly to an immutable `CommitSnapshot`.
    /// Requires the target object to exist and be a Git commit object (`find_commit`).
    pub fn open_commit(&self, commit_oid: Oid) -> Result<CommitSnapshot, GitError> {
        let header = self
            .repo
            .find_header(commit_oid.as_gix())
            .map_err(|_| GitError::MissingObject(commit_oid.to_hex_string()))?;
        if header.kind() != gix::object::Kind::Commit {
            return Err(GitError::UnexpectedObjectKind {
                oid: commit_oid.to_hex_string(),
                expected: "commit",
                actual: header.kind().to_string(),
            });
        }
        let commit = self
            .repo
            .find_commit(commit_oid.as_gix())
            .map_err(|_| GitError::MissingObject(commit_oid.to_hex_string()))?;
        let tree_id = commit.tree_id().map_err(|e| {
            GitError::MissingObject(format!("tree of commit {commit_oid}: {e}"))
        })?;
        Ok(CommitSnapshot {
            commit_oid,
            tree_oid: Oid::from_gix(tree_id.detach()),
        })
    }

    /// Resolve an explicit pair of full hex commit IDs (`B` and `C`) into immutable snapshots.
    pub fn open_snapshot(&self, base_hex: &str, candidate_hex: &str) -> Result<SnapshotPair, GitError> {
        let kind = self.hash_kind();
        let base_oid = Oid::from_hex_for_kind(base_hex, kind)?;
        let cand_oid = Oid::from_hex_for_kind(candidate_hex, kind)?;
        let base = self.open_commit(base_oid)?;
        let candidate = self.open_commit(cand_oid)?;
        Ok(SnapshotPair { base, candidate })
    }

    /// Read a single bounded blob by OID without caching.
    pub fn read_blob_bytes(&self, oid: Oid) -> Result<Vec<u8>, GitError> {
        let header = self
            .repo
            .find_header(oid.as_gix())
            .map_err(|_| GitError::MissingObject(oid.to_hex_string()))?;
        if header.kind() != gix::object::Kind::Blob {
            return Err(GitError::UnexpectedObjectKind {
                oid: oid.to_hex_string(),
                expected: "blob",
                actual: header.kind().to_string(),
            });
        }
        if header.size() > self.limits().max_object_bytes {
            return Err(GitError::BudgetExceeded {
                resource: "single_object_bytes",
                limit: self.limits().max_object_bytes,
                observed: header.size(),
            });
        }
        let blob = self
            .repo
            .find_blob(oid.as_gix())
            .map_err(|_| GitError::MissingObject(oid.to_hex_string()))?;
        Ok(blob.detach().data)
    }

    /// Look up and read a single relative slash-delimited path directly inside `tree_oid`
    /// without traversing unrelated subtrees or launching Git.
    pub fn read_blob_at_tree(&self, tree_oid: Oid, rel_path: &str) -> Result<PathBlobLookup, GitError> {
        if rel_path.is_empty()
            || rel_path.starts_with('/')
            || rel_path.contains('\\')
            || rel_path.as_bytes().contains(&0)
        {
            return Err(GitError::PathViolation(format!(
                "invalid relative path {rel_path:?}"
            )));
        }
        let segments: Vec<&str> = rel_path.split('/').collect();
        for seg in &segments {
            if seg.is_empty() || *seg == "." || *seg == ".." {
                return Err(GitError::PathViolation(format!(
                    "escaping or malformed path segment in {rel_path:?}"
                )));
            }
        }
        if segments.len() > self.limits().max_tree_depth {
            return Err(GitError::BudgetExceeded {
                resource: "tree_depth",
                limit: self.limits().max_tree_depth as u64,
                observed: segments.len() as u64,
            });
        }

        let mut cur_tree_oid = tree_oid;
        for (idx, seg) in segments.iter().enumerate() {
            let tree = self
                .repo
                .find_tree(cur_tree_oid.as_gix())
                .map_err(|_| GitError::MissingObject(cur_tree_oid.to_hex_string()))?;
            let decoded = tree
                .decode()
                .map_err(|e| GitError::MissingObject(format!("decode tree {cur_tree_oid}: {e}")))?;

            let mut found = None;
            for entry in decoded.entries.iter() {
                let name_bytes: &[u8] = entry.filename.as_ref();
                if name_bytes == seg.as_bytes() {
                    found = Some((entry.mode, Oid::from_gix(entry.oid.to_owned())));
                    break;
                }
            }
            let Some((mode, entry_oid)) = found else {
                return Ok(PathBlobLookup::NotFound);
            };
            let mode_octal = format!("{:06o}", mode.value());
            let is_last = idx + 1 == segments.len();

            if !is_last {
                if mode.kind() == gix::object::tree::EntryKind::Tree {
                    cur_tree_oid = entry_oid;
                    continue;
                }
                if mode.kind() == gix::object::tree::EntryKind::Link {
                    return Ok(PathBlobLookup::Symlink {
                        mode_octal,
                        oid: entry_oid,
                    });
                }
                return Ok(PathBlobLookup::NotFound);
            }

            return match mode.kind() {
                gix::object::tree::EntryKind::Link => Ok(PathBlobLookup::Symlink {
                    mode_octal,
                    oid: entry_oid,
                }),
                gix::object::tree::EntryKind::Blob
                | gix::object::tree::EntryKind::BlobExecutable => {
                    let bytes = self.read_blob_bytes(entry_oid)?;
                    Ok(PathBlobLookup::Blob {
                        mode_octal,
                        oid: entry_oid,
                        bytes,
                    })
                }
                gix::object::tree::EntryKind::Tree => Ok(PathBlobLookup::NotABlob {
                    mode_octal,
                    object_type: "tree",
                }),
                gix::object::tree::EntryKind::Commit => Ok(PathBlobLookup::NotABlob {
                    mode_octal,
                    object_type: "commit",
                }),
            };
        }

        Ok(PathBlobLookup::NotFound)
    }
}
