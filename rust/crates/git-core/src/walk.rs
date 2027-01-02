#[cfg(feature = "gitoxide")]
use crate::error::GitError;
#[cfg(feature = "gitoxide")]
use crate::objects::BoundedBlobCache;
use crate::oid::Oid;
#[cfg(feature = "gitoxide")]
use crate::session::GitSession;
use std::collections::HashMap;
use std::sync::Arc;

/// One leaf entry discovered during a raw Git tree walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTreeEntry {
    /// Raw path bytes relative to tree root, separated by `/`, never lossily UTF-8 decoded.
    pub path: Vec<u8>,
    /// Exact 6-digit octal mode string (e.g. `"100644"`, `"100755"`, `"120000"`, `"160000"`).
    pub mode_octal: String,
    /// Raw numeric mode bits.
    pub mode_raw: u32,
    /// Git object type (`"blob"`, `"commit"`, `"tree"`).
    pub object_type: &'static str,
    /// Object ID referenced by the tree entry.
    pub oid: Oid,
}

/// Telemetry counters recorded during a bounded tree walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalkStats {
    pub entries_visited: usize,
    pub trees_visited: usize,
    pub unique_blobs_read: usize,
    pub total_decoded_bytes: u64,
    pub retained_bytes: u64,
}

/// Complete, sorted, deduplicated tree snapshot produced by `walk_tree`.
#[derive(Debug, Clone)]
pub struct WalkedTree {
    pub tree_oid: Oid,
    /// Entries sorted strictly by raw `path` bytes; duplicate paths are rejected.
    pub entries: Vec<RawTreeEntry>,
    /// Deduplicated raw bytes for every regular file and symlink blob referenced in `entries`.
    pub blobs: HashMap<Oid, Arc<[u8]>>,
    pub stats: WalkStats,
}

#[cfg(feature = "gitoxide")]
impl GitSession {
    /// Walk an entire tree recursively using Gitoxide only (zero subprocesses, zero worktree reads).
    ///
    /// Enforces `max_tree_depth`, `max_entries`, `max_object_bytes`, `max_total_decoded_bytes`,
    /// and `max_retained_bytes`. Deduplicates identical blob OIDs within the request while
    /// preserving every path and mode. Treats gitlinks (`160000`) as identities without following them.
    pub fn walk_tree(&self, tree_oid: Oid) -> Result<WalkedTree, GitError> {
        let limits = self.limits();
        let mut entries: Vec<RawTreeEntry> = Vec::new();
        let mut blob_cache = BoundedBlobCache::new(self);
        let mut trees_visited: usize = 0;

        // Iterative explicit stack: (tree_oid, prefix_bytes, depth)
        let mut stack: Vec<(Oid, Vec<u8>, usize)> = vec![(tree_oid, Vec::new(), 0)];

        while let Some((cur_oid, prefix, depth)) = stack.pop() {
            if depth > limits.max_tree_depth {
                return Err(GitError::BudgetExceeded {
                    resource: "tree_depth",
                    limit: limits.max_tree_depth as u64,
                    observed: depth as u64,
                });
            }

            let header = self
                .repo
                .find_header(cur_oid.as_gix())
                .map_err(|_| GitError::MissingObject(cur_oid.to_hex_string()))?;
            if header.kind() != gix::object::Kind::Tree {
                return Err(GitError::UnexpectedObjectKind {
                    oid: cur_oid.to_hex_string(),
                    expected: "tree",
                    actual: header.kind().to_string(),
                });
            }
            if header.size() > limits.max_object_bytes {
                return Err(GitError::BudgetExceeded {
                    resource: "single_object_bytes",
                    limit: limits.max_object_bytes,
                    observed: header.size(),
                });
            }

            let tree = self
                .repo
                .find_tree(cur_oid.as_gix())
                .map_err(|_| GitError::MissingObject(cur_oid.to_hex_string()))?;
            let decoded = tree
                .decode()
                .map_err(|e| GitError::MissingObject(format!("decode tree {cur_oid}: {e}")))?;
            trees_visited += 1;

            let mut subtrees: Vec<(Oid, Vec<u8>, usize)> = Vec::new();

            for entry in decoded.entries.iter() {
                let name_bytes: &[u8] = entry.filename.as_ref();
                let mut full_path = Vec::with_capacity(
                    if prefix.is_empty() {
                        name_bytes.len()
                    } else {
                        prefix.len() + 1 + name_bytes.len()
                    },
                );
                if !prefix.is_empty() {
                    full_path.extend_from_slice(&prefix);
                    full_path.push(b'/');
                }
                full_path.extend_from_slice(name_bytes);

                let mode_raw = u32::from(entry.mode.value());
                let mode_octal = format!("{mode_raw:06o}");
                let oid = Oid::from_gix(entry.oid.to_owned());

                match entry.mode.kind() {
                    gix::object::tree::EntryKind::Tree => {
                        subtrees.push((oid, full_path, depth + 1));
                    }
                    gix::object::tree::EntryKind::Commit => {
                        // Gitlink / submodule: treat strictly as identity, never follow.
                        entries.push(RawTreeEntry {
                            path: full_path,
                            mode_octal,
                            mode_raw,
                            object_type: "commit",
                            oid,
                        });
                    }
                    gix::object::tree::EntryKind::Blob
                    | gix::object::tree::EntryKind::BlobExecutable
                    | gix::object::tree::EntryKind::Link => {
                        let _ = blob_cache.read_blob(oid)?;
                        entries.push(RawTreeEntry {
                            path: full_path,
                            mode_octal,
                            mode_raw,
                            object_type: "blob",
                            oid,
                        });
                    }
                }

                if entries.len() > limits.max_entries {
                    return Err(GitError::BudgetExceeded {
                        resource: "tree_entries",
                        limit: limits.max_entries as u64,
                        observed: entries.len() as u64,
                    });
                }
            }

            // Push subtrees in reverse order for deterministic DFS order.
            for sub in subtrees.into_iter().rev() {
                stack.push(sub);
            }
        }

        // Sort strictly by raw path bytes and reject duplicate paths (matches Go gitplumb).
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        for pair in entries.windows(2) {
            if pair[0].path == pair[1].path {
                return Err(GitError::DuplicatePath(
                    String::from_utf8_lossy(&pair[1].path).into_owned(),
                ));
            }
        }

        let stats = WalkStats {
            entries_visited: entries.len(),
            trees_visited,
            unique_blobs_read: blob_cache.unique_blobs_read(),
            total_decoded_bytes: blob_cache.total_decoded_bytes(),
            retained_bytes: blob_cache.retained_bytes(),
        };

        Ok(WalkedTree {
            tree_oid,
            entries,
            blobs: blob_cache.into_map(),
            stats,
        })
    }
}
