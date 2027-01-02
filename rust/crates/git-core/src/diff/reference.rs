//! Hardened Git reference diff backend:
//! `git diff-tree -r -z -M -C --raw --full-index --no-ext-diff --no-textconv --no-color <B_TREE> <C_TREE>`
//! with symlink target bytes resolved directly via Gitoxide (zero `cat-file` subprocesses).

use crate::diff::RawDiffEntry;
use crate::error::GitError;
use crate::oid::{is_valid_hex_oid, Oid};
use crate::session::GitSession;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Executes the hardened Git reference `diff-tree` command over two tree OIDs
/// and resolves any new symlink targets directly through Gitoxide.
pub fn diff_trees_reference(
    session: &GitSession,
    base_tree: Oid,
    cand_tree: Oid,
) -> Result<Vec<RawDiffEntry>, GitError> {
    if base_tree == cand_tree {
        return Ok(Vec::new());
    }

    let clean_path = sanitize_path(env::var_os("PATH").as_deref());
    let git_bin = look_path_in_clean_path("git", &clean_path)?;

    let git_dir = session.identity().canonical_git_dir.to_string_lossy().into_owned();
    let base_hex = base_tree.to_hex_string();
    let cand_hex = cand_tree.to_hex_string();

    let mut cmd = Command::new(&git_bin);
    cmd.env_clear()
        .env("PATH", &clean_path)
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
        .env("TZ", "UTC")
        .args([
            "--git-dir",
            &git_dir,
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
            "diff.external=",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "gpg.program=/dev/null",
            "-c",
            "advice.detachedHead=false",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "safe.bareRepository=all",
            "-c",
            &format!("safe.directory={git_dir}"),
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
        ]);

    let output = cmd
        .output()
        .map_err(|e| GitError::DiffFailed(format!("spawn git diff-tree: {e}")))?;

    if !output.status.success() {
        return Err(GitError::DiffFailed(format!(
            "git diff-tree {base_hex} {cand_hex} failed (exit {:?}): {}",
            output.status.code(),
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

fn sanitize_path(raw: Option<&std::ffi::OsStr>) -> String {
    const FALLBACK: &str = "/usr/bin:/bin";
    let Some(raw) = raw else {
        return FALLBACK.to_string();
    };
    let mut seen = HashSet::new();
    let mut clean = Vec::new();
    for p in env::split_paths(raw) {
        if p.as_os_str().is_empty() || !p.is_absolute() {
            continue;
        }
        let s = p.to_string_lossy();
        if s.contains('\0') {
            continue;
        }
        let norm = clean_lexical_abs(&p);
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

fn clean_lexical_abs(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn look_path_in_clean_path(file: &str, clean_path: &str) -> Result<PathBuf, GitError> {
    for dir in env::split_paths(clean_path) {
        let cand = dir.join(file);
        if let Ok(meta) = fs::metadata(&cand) {
            if !meta.is_dir() && (meta.permissions().mode() & 0o111 != 0) {
                return Ok(cand);
            }
        }
    }
    Err(GitError::DiffFailed(format!(
        "git binary not found in sanitized PATH ({clean_path})"
    )))
}
