//! Native Gitoxide tree comparison with conservative rename/copy fallback trigger.
//!
//! Computes exact `A`/`D`/`M`/`T` tree differences without launching Git whenever
//! rename (`-M`) and copy (`-C`, without `--find-copies-harder`) detection cannot
//! fire. Whenever additions coincide with deletions, modifications, or typechanges,
//! returns `NeedsRenameCopyDetection` so the caller falls back cleanly over the
//! entire tree pair (or fails explicitly under `DiffBackendPolicy::NativeOnly`).

use crate::diff::RawDiffEntry;
use crate::error::GitError;
use crate::oid::Oid;
use crate::session::GitSession;
use std::collections::BTreeMap;

/// Outcome of attempting a pure-Gitoxide native tree diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeDiffOutcome {
    /// Complete, provably equivalent to `git diff-tree -r -z -M -C --raw --full-index`.
    Exact(Vec<RawDiffEntry>),
    /// Tree pair contains changes where Git `-M` or `-C` could fire; caller must
    /// either compare the whole tree pair via the reference backend or fail explicitly.
    NeedsRenameCopyDetection(String),
}

#[derive(Debug, Clone)]
struct TreeItem {
    is_tree: bool,
    mode_octal: String,
    mode_raw: u32,
    oid: Oid,
}

/// Performs a bounded recursive native tree comparison over `base_tree` and `cand_tree`.
pub fn diff_trees_native(
    session: &GitSession,
    base_tree: Oid,
    cand_tree: Oid,
) -> Result<NativeDiffOutcome, GitError> {
    if base_tree == cand_tree {
        return Ok(NativeDiffOutcome::Exact(Vec::new()));
    }

    let mut raw_entries = Vec::new();
    let mut has_add = false;
    let mut has_del = false;
    let mut has_mod_or_type = false;

    diff_subtrees(
        session,
        Some(base_tree),
        Some(cand_tree),
        &[],
        0,
        &mut raw_entries,
        &mut has_add,
        &mut has_del,
        &mut has_mod_or_type,
    )?;

    // In `git diff-tree -M -C` (without --find-copies-harder):
    // - Rename (-M) matches an added entry against a deleted entry.
    // - Copy (-C) matches an added entry against a modified or deleted entry in the same diff.
    // Therefore, if there are additions AND any deletion/modification/typechange,
    // rename/copy detection could change diff entries and classification.
    if has_add && (has_del || has_mod_or_type) {
        let reason = if has_del {
            "additions_and_deletions_may_trigger_rename_or_copy".to_string()
        } else {
            "additions_and_modifications_may_trigger_copy".to_string()
        };
        return Ok(NativeDiffOutcome::NeedsRenameCopyDetection(reason));
    }

    // Populate symlink target bytes directly via Gitoxide for any added/modified/typechanged symlink.
    for ent in &mut raw_entries {
        if ent.new_mode == "120000" && ent.status != "D" {
            let oid = Oid::from_hex_for_kind(&ent.new_oid, session.hash_kind())?;
            if !oid.is_zero() {
                ent.symlink_target = session.read_blob_bytes(oid)?;
            }
        }
    }

    Ok(NativeDiffOutcome::Exact(raw_entries))
}

#[allow(clippy::too_many_arguments)]
fn diff_subtrees(
    session: &GitSession,
    base_tree: Option<Oid>,
    cand_tree: Option<Oid>,
    prefix: &[u8],
    depth: usize,
    out: &mut Vec<RawDiffEntry>,
    has_add: &mut bool,
    has_del: &mut bool,
    has_mod_or_type: &mut bool,
) -> Result<(), GitError> {
    let limits = session.limits();
    if depth > limits.max_tree_depth {
        return Err(GitError::BudgetExceeded {
            resource: "tree_depth",
            limit: limits.max_tree_depth as u64,
            observed: depth as u64,
        });
    }
    if base_tree == cand_tree {
        return Ok(());
    }

    let base_map = match base_tree {
        Some(oid) => read_tree_map(session, oid)?,
        None => BTreeMap::new(),
    };
    let cand_map = match cand_tree {
        Some(oid) => read_tree_map(session, oid)?,
        None => BTreeMap::new(),
    };

    let zero_hex = session.hash_kind().zero_hex();

    // Collect union of entry names in deterministic byte order.
    let mut names: Vec<&[u8]> = base_map
        .keys()
        .chain(cand_map.keys())
        .map(Vec::as_slice)
        .collect();
    names.sort_unstable();
    names.dedup();

    for name in names {
        let mut full_path = Vec::with_capacity(
            if prefix.is_empty() {
                name.len()
            } else {
                prefix.len() + 1 + name.len()
            },
        );
        if !prefix.is_empty() {
            full_path.extend_from_slice(prefix);
            full_path.push(b'/');
        }
        full_path.extend_from_slice(name);

        match (base_map.get(name), cand_map.get(name)) {
            (Some(b), Some(c)) => {
                if b.is_tree && c.is_tree {
                    if b.oid != c.oid {
                        diff_subtrees(
                            session,
                            Some(b.oid),
                            Some(c.oid),
                            &full_path,
                            depth + 1,
                            out,
                            has_add,
                            has_del,
                            has_mod_or_type,
                        )?;
                    }
                } else if b.is_tree && !c.is_tree {
                    // Directory replaced by file/symlink/submodule.
                    diff_subtrees(
                        session,
                        Some(b.oid),
                        None,
                        &full_path,
                        depth + 1,
                        out,
                        has_add,
                        has_del,
                        has_mod_or_type,
                    )?;
                    *has_add = true;
                    out.push(RawDiffEntry {
                        status: "A".to_string(),
                        old_path: Vec::new(),
                        new_path: full_path,
                        old_mode: "000000".to_string(),
                        new_mode: c.mode_octal.clone(),
                        old_oid: zero_hex.to_string(),
                        new_oid: c.oid.to_hex_string(),
                        symlink_target: Vec::new(),
                    });
                } else if !b.is_tree && c.is_tree {
                    // File/symlink/submodule replaced by directory.
                    *has_del = true;
                    out.push(RawDiffEntry {
                        status: "D".to_string(),
                        old_path: full_path.clone(),
                        new_path: Vec::new(),
                        old_mode: b.mode_octal.clone(),
                        new_mode: "000000".to_string(),
                        old_oid: b.oid.to_hex_string(),
                        new_oid: zero_hex.to_string(),
                        symlink_target: Vec::new(),
                    });
                    diff_subtrees(
                        session,
                        None,
                        Some(c.oid),
                        &full_path,
                        depth + 1,
                        out,
                        has_add,
                        has_del,
                        has_mod_or_type,
                    )?;
                } else if b.mode_raw != c.mode_raw || b.oid != c.oid {
                    *has_mod_or_type = true;
                    let status = if is_typechange(b.mode_raw, c.mode_raw) {
                        "T"
                    } else {
                        "M"
                    };
                    out.push(RawDiffEntry {
                        status: status.to_string(),
                        old_path: full_path.clone(),
                        new_path: full_path,
                        old_mode: b.mode_octal.clone(),
                        new_mode: c.mode_octal.clone(),
                        old_oid: b.oid.to_hex_string(),
                        new_oid: c.oid.to_hex_string(),
                        symlink_target: Vec::new(),
                    });
                }
            }
            (Some(b), None) => {
                if b.is_tree {
                    diff_subtrees(
                        session,
                        Some(b.oid),
                        None,
                        &full_path,
                        depth + 1,
                        out,
                        has_add,
                        has_del,
                        has_mod_or_type,
                    )?;
                } else {
                    *has_del = true;
                    out.push(RawDiffEntry {
                        status: "D".to_string(),
                        old_path: full_path,
                        new_path: Vec::new(),
                        old_mode: b.mode_octal.clone(),
                        new_mode: "000000".to_string(),
                        old_oid: b.oid.to_hex_string(),
                        new_oid: zero_hex.to_string(),
                        symlink_target: Vec::new(),
                    });
                }
            }
            (None, Some(c)) => {
                if c.is_tree {
                    diff_subtrees(
                        session,
                        None,
                        Some(c.oid),
                        &full_path,
                        depth + 1,
                        out,
                        has_add,
                        has_del,
                        has_mod_or_type,
                    )?;
                } else {
                    *has_add = true;
                    out.push(RawDiffEntry {
                        status: "A".to_string(),
                        old_path: Vec::new(),
                        new_path: full_path,
                        old_mode: "000000".to_string(),
                        new_mode: c.mode_octal.clone(),
                        old_oid: zero_hex.to_string(),
                        new_oid: c.oid.to_hex_string(),
                        symlink_target: Vec::new(),
                    });
                }
            }
            (None, None) => {}
        }

        if out.len() > limits.max_entries {
            return Err(GitError::BudgetExceeded {
                resource: "diff_entries",
                limit: limits.max_entries as u64,
                observed: out.len() as u64,
            });
        }
    }

    Ok(())
}

fn read_tree_map(session: &GitSession, tree_oid: Oid) -> Result<BTreeMap<Vec<u8>, TreeItem>, GitError> {
    let header = session
        .repo
        .find_header(tree_oid.as_gix())
        .map_err(|_| GitError::MissingObject(tree_oid.to_hex_string()))?;
    if header.kind() != gix::object::Kind::Tree {
        return Err(GitError::UnexpectedObjectKind {
            oid: tree_oid.to_hex_string(),
            expected: "tree",
            actual: header.kind().to_string(),
        });
    }
    let tree = session
        .repo
        .find_tree(tree_oid.as_gix())
        .map_err(|_| GitError::MissingObject(tree_oid.to_hex_string()))?;
    let decoded = tree
        .decode()
        .map_err(|e| GitError::MissingObject(format!("decode tree {tree_oid}: {e}")))?;

    let mut map = BTreeMap::new();
    for entry in decoded.entries.iter() {
        let name: &[u8] = entry.filename.as_ref();
        let mode_raw = u32::from(entry.mode.value());
        let item = TreeItem {
            is_tree: entry.mode.kind() == gix::object::tree::EntryKind::Tree,
            mode_octal: format!("{mode_raw:06o}"),
            mode_raw,
            oid: Oid::from_gix(entry.oid.to_owned()),
        };
        if map.insert(name.to_vec(), item).is_some() {
            return Err(GitError::DuplicatePath(
                String::from_utf8_lossy(name).into_owned(),
            ));
        }
    }
    Ok(map)
}

/// Returns true iff `old_mode` and `new_mode` represent distinct Git entry types
/// (where regular non-exec `100644` and regular exec `100755` share the same type).
fn is_typechange(old_mode: u32, new_mode: u32) -> bool {
    (old_mode & 0o170000) != (new_mode & 0o170000)
}
