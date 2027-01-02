//! Hardened Git reference diff backend:
//! `git diff-tree -r -z -M -C --raw --full-index --no-ext-diff --no-textconv --no-color <B_TREE> <C_TREE>`
//! with symlink target bytes resolved directly via Gitoxide (zero `cat-file` subprocesses).

use crate::diff::RawDiffEntry;
use crate::error::GitError;
#[cfg(feature = "gitoxide")]
use crate::oid::{is_valid_hex_oid, Oid};
#[cfg(feature = "gitoxide")]
use crate::ops::run_hardened_git;
#[cfg(feature = "gitoxide")]
use crate::session::GitSession;

/// Executes the hardened Git reference `diff-tree` command over two tree OIDs
/// and resolves any new symlink targets directly through Gitoxide.
#[cfg(feature = "gitoxide")]
pub fn diff_trees_reference(
    session: &GitSession,
    base_tree: Oid,
    cand_tree: Oid,
) -> Result<Vec<RawDiffEntry>, GitError> {
    if base_tree == cand_tree {
        return Ok(Vec::new());
    }

    let git_dir = &session.identity().canonical_git_dir;
    let base_hex = base_tree.to_hex_string();
    let cand_hex = cand_tree.to_hex_string();

    let output = run_hardened_git(
        git_dir,
        None,
        false,
        &[
            "diff-tree",
            "-r",
            "-z",
            "-M",
            "-C",
            "--raw",
            "--full-index",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            &base_hex,
            &cand_hex,
        ],
    )
    .map_err(|e| GitError::DiffFailed(e.to_string()))?;

    if !output.status.success() {
        return Err(GitError::DiffFailed(format!(
            "git diff-tree {base_hex} {cand_hex} failed (exit {:?}): {}",
            output.exit_code,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let mut entries = parse_diff_tree_raw_z(&output.stdout)?;

    // Resolve new symlink targets via Gitoxide (zero cat-file subprocesses).
    for ent in &mut entries {
        if ent.new_mode == "120000" && ent.status != "D" && is_valid_hex_oid(&ent.new_oid) {
            let oid = Oid::from_hex_for_kind(&ent.new_oid, session.hash_kind())?;
            if !oid.is_zero() {
                ent.symlink_target = session.read_blob_bytes(oid)?;
            }
        }
    }

    Ok(entries)
}

/// Parses NUL-delimited `git diff-tree -r -z -M -C --raw --full-index` output,
/// preserving exact raw path bytes and stripping similarity scores from status.
pub fn parse_diff_tree_raw_z(data: &[u8]) -> Result<Vec<RawDiffEntry>, GitError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut tokens: Vec<&[u8]> = data.split(|b| *b == 0).collect();
    while tokens.last().is_some_and(|t| t.is_empty()) {
        tokens.pop();
    }

    let mut entries = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let hdr = std::str::from_utf8(tokens[i]).map_err(|_| {
            GitError::DiffFailed("malformed non-UTF-8 diff-tree header".into())
        })?;
        i += 1;
        let Some(rest) = hdr.strip_prefix(':') else {
            return Err(GitError::DiffFailed(format!(
                "malformed diff-tree header {hdr:?}"
            )));
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(GitError::DiffFailed(format!(
                "malformed diff-tree metadata {hdr:?}"
            )));
        }
        let old_mode = fields[0].to_string();
        let new_mode = fields[1].to_string();
        let old_oid = fields[2].to_ascii_lowercase();
        let new_oid = fields[3].to_ascii_lowercase();
        let raw_status = fields[4];
        if raw_status.is_empty() {
            return Err(GitError::DiffFailed(format!(
                "empty diff-tree status in {hdr:?}"
            )));
        }
        let status = raw_status[..1].to_string();

        let (old_path, new_path) = match status.as_str() {
            "R" | "C" => {
                if i + 1 >= tokens.len() {
                    return Err(GitError::DiffFailed(format!(
                        "truncated rename/copy paths for {hdr:?}"
                    )));
                }
                let op = tokens[i].to_vec();
                let np = tokens[i + 1].to_vec();
                i += 2;
                (op, np)
            }
            _ => {
                if i >= tokens.len() {
                    return Err(GitError::DiffFailed(format!(
                        "truncated path for {hdr:?}"
                    )));
                }
                let p = tokens[i].to_vec();
                i += 1;
                match status.as_str() {
                    "A" => (Vec::new(), p),
                    "D" => (p, Vec::new()),
                    _ => (p.clone(), p),
                }
            }
        };

        entries.push(RawDiffEntry {
            status,
            old_path,
            new_path,
            old_mode,
            new_mode,
            old_oid,
            new_oid,
            symlink_target: Vec::new(),
        });
    }

    Ok(entries)
}
