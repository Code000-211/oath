//! Tree comparison with controlled fallback (M2 / PR 4).
//!
//! Combines a pure-Gitoxide native tree diff (zero Git subprocesses for equal trees
//! and change classes where rename/copy detection cannot fire) with an explicit
//! hardened `git diff-tree -r -z -M -C --raw --full-index --no-ext-diff --no-textconv --no-color`
//! reference backend for tree pairs that may contain renames or copies.

#[cfg(feature = "gitoxide")]
pub mod native;
pub mod reference;

#[cfg(feature = "gitoxide")]
use crate::error::GitError;
#[cfg(feature = "gitoxide")]
use crate::oid::Oid;
#[cfg(feature = "gitoxide")]
use crate::session::GitSession;
use serde::{Deserialize, Serialize};

/// Controls which diff backend may execute for a tree pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffBackendPolicy {
    /// Use native Gitoxide diff when provably complete; fall back to the
    /// whole-tree Git reference diff whenever rename/copy detection could apply.
    #[default]
    Auto,
    /// Always run the hardened Git reference backend for non-identical trees.
    ReferenceOnly,
    /// Require fully native execution with zero Git subprocesses; fail explicitly
    /// with `GitError::UnsupportedNativeDiff` if rename/copy detection could apply.
    NativeOnly,
}

/// Records which backend actually produced a `DiffReport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffBackendUsed {
    EqualTrees,
    Native,
    GitReference,
}

/// Provenance attached to every tree diff result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffProvenance {
    pub backend: DiffBackendUsed,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub git_subprocesses: u32,
}

/// Lossless raw diff record preserving exact path and symlink target bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawDiffEntry {
    /// Normalized single-character Git status (`"A"`, `"M"`, `"D"`, `"R"`, `"C"`, `"T"`).
    pub status: String,
    pub old_path: Vec<u8>,
    pub new_path: Vec<u8>,
    pub old_mode: String,
    pub new_mode: String,
    pub old_oid: String,
    pub new_oid: String,
    pub symlink_target: Vec<u8>,
}

/// Output of `diff_trees` including normalized entries and backend provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub entries: Vec<RawDiffEntry>,
    pub provenance: DiffProvenance,
}

#[cfg(feature = "gitoxide")]
impl GitSession {
    /// Compare two immutable tree OIDs according to `policy`.
    ///
    /// - Identical trees always return empty with `DiffBackendUsed::EqualTrees` and 0 subprocesses.
    /// - Never performs a partial comparison or retries with a weaker backend on failure.
    pub fn diff_trees(
        &self,
        base_tree: Oid,
        cand_tree: Oid,
        policy: DiffBackendPolicy,
    ) -> Result<DiffReport, GitError> {
        if base_tree == cand_tree {
            return Ok(DiffReport {
                entries: Vec::new(),
                provenance: DiffProvenance {
                    backend: DiffBackendUsed::EqualTrees,
                    fallback_reason: None,
                    git_subprocesses: 0,
                },
            });
        }

        match policy {
            DiffBackendPolicy::ReferenceOnly => {
                let entries = reference::diff_trees_reference(self, base_tree, cand_tree)?;
                Ok(DiffReport {
                    entries,
                    provenance: DiffProvenance {
                        backend: DiffBackendUsed::GitReference,
                        fallback_reason: Some("policy_reference_only".to_string()),
                        git_subprocesses: 1,
                    },
                })
            }
            DiffBackendPolicy::NativeOnly => match native::diff_trees_native(self, base_tree, cand_tree)? {
                native::NativeDiffOutcome::Exact(entries) => Ok(DiffReport {
                    entries,
                    provenance: DiffProvenance {
                        backend: DiffBackendUsed::Native,
                        fallback_reason: None,
                        git_subprocesses: 0,
                    },
                }),
                native::NativeDiffOutcome::NeedsRenameCopyDetection(reason) => {
                    Err(GitError::UnsupportedNativeDiff(reason))
                }
            },
            DiffBackendPolicy::Auto => match native::diff_trees_native(self, base_tree, cand_tree)? {
                native::NativeDiffOutcome::Exact(entries) => Ok(DiffReport {
                    entries,
                    provenance: DiffProvenance {
                        backend: DiffBackendUsed::Native,
                        fallback_reason: None,
                        git_subprocesses: 0,
                    },
                }),
                native::NativeDiffOutcome::NeedsRenameCopyDetection(reason) => {
                    let entries = reference::diff_trees_reference(self, base_tree, cand_tree)?;
                    Ok(DiffReport {
                        entries,
                        provenance: DiffProvenance {
                            backend: DiffBackendUsed::GitReference,
                            fallback_reason: Some(reason),
                            git_subprocesses: 1,
                        },
                    })
                }
            },
        }
    }
}
