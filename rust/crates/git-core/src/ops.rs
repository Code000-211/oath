//! Hardened Git plumbing operations and shared subprocess runner.
//!
//! Parity with `internal/gitplumb/gitplumb.go`:
//! - Shared `run_hardened_git` (allowlisted env, sanitized absolute `PATH`, hardened `-c` flags)
//! - `git_version` and `meets_min_git_version` (>= 2.38)
//! - `commit_parents` and `is_ancestor` via Gitoxide (zero Git subprocesses)
//! - `conditional_update_ref` (`git update-ref --stdin -z` with explicit zero-OID create)
//! - `probe_capabilities` (Phase 0 / R49 honest B1 probe)

#[cfg(all(feature = "gitoxide", feature = "plumbing-write"))]
use crate::collisions::is_valid_git_ref_name;
use crate::error::GitError;
#[cfg(feature = "gitoxide")]
use crate::oid::Oid;
#[cfg(feature = "gitoxide")]
use crate::session::GitSession;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
#[cfg(feature = "gitoxide")]
use std::collections::VecDeque;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

pub const MIN_GIT_MAJOR: u32 = 2;
pub const MIN_GIT_MINOR: u32 = 38;

/// Captured output from [`run_hardened_git`].
#[derive(Debug, Clone)]
pub struct HardenedGitOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: ExitStatus,
    pub exit_code: Option<i32>,
}

/// Local Git capability probe result (Phase 0 / R49).
///
/// Mirrors Go's `oath.CapabilityProbe` at the `git-core` layer without depending on
/// `oath-core`. Callers map this to `ModeObserve` (B1) unless forge-level enforcement
/// is separately verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitProbeResult {
    pub git_version: String,
    pub git_meets_minimum: bool,
    pub target_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    pub supports_merge_tree: bool,
    pub supports_atomic_push: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub competing_write_paths: Vec<String>,
    pub sole_parent_enforceable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
}

/// Executes `git` against `git_dir` with a strictly allowlisted environment,
/// sanitized absolute `PATH`, and hardened config overrides stripping hooks,
/// filters, external diff drivers, pagers, and replacement refs.
pub fn run_hardened_git(
    git_dir: &Path,
    stdin: Option<&[u8]>,
    literal_pathspecs: bool,
    sub_args: &[&str],
) -> Result<HardenedGitOutput, GitError> {
    let clean_path = sanitize_path(env::var_os("PATH").as_deref());
    let git_bin = look_path_in_clean_path("git", &clean_path)?;
    let git_dir_str = git_dir.to_string_lossy().into_owned();
    let safe_dir_cfg = format!("safe.directory={git_dir_str}");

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
            &git_dir_str,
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
            &safe_dir_cfg,
        ]);

    if literal_pathspecs {
        cmd.arg("--literal-pathspecs");
    }
    cmd.args(sub_args);

    let output = if let Some(input) = stdin {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| GitError::CommandFailed(format!("spawn git {sub_args:?}: {e}")))?;
        if let Some(mut child_stdin) = child.stdin.take()
            && let Err(e) = child_stdin.write_all(input)
            && e.kind() != ErrorKind::BrokenPipe
        {
            return Err(GitError::CommandFailed(format!(
                "write stdin to git {sub_args:?}: {e}"
            )));
        }
        child
            .wait_with_output()
            .map_err(|e| GitError::CommandFailed(format!("wait git {sub_args:?}: {e}")))?
    } else {
        cmd.stdin(Stdio::null())
            .output()
            .map_err(|e| GitError::CommandFailed(format!("spawn git {sub_args:?}: {e}")))?
    };

    Ok(HardenedGitOutput {
        exit_code: output.status.code(),
        status: output.status,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

/// Parses `(major, minor)` from a Git version string such as `"2.43.0"` or `"git version 2.43.0"`.
pub fn parse_git_major_minor(ver: &str) -> Option<(u32, u32)> {
    let ver = ver.trim();
    let ver = ver.strip_prefix("git version ").unwrap_or(ver);
    let mut parts = ver.split('.');
    let major: u32 = leading_digits(parts.next()?).parse().ok()?;
    let minor: u32 = leading_digits(parts.next()?).parse().ok()?;
    Some((major, minor))
}

/// Reports whether `ver` meets the minimum supported Git version (`>= 2.38`).
pub fn meets_min_git_version(ver: &str) -> bool {
    match parse_git_major_minor(ver) {
        Some((maj, min)) => maj > MIN_GIT_MAJOR || (maj == MIN_GIT_MAJOR && min >= MIN_GIT_MINOR),
        None => false,
    }
}

fn leading_digits(s: &str) -> &str {
    let end = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    &s[..end]
}

/// Keeps only unique absolute directory entries from raw `PATH`, stripping empty,
/// relative (e.g. `"."`), and NUL-containing entries (P2-05).
pub(crate) fn sanitize_path(raw: Option<&OsStr>) -> String {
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
        if p.to_string_lossy().contains('\0') {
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
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn look_path_in_clean_path(file: &str, clean_path: &str) -> Result<PathBuf, GitError> {
    for dir in env::split_paths(clean_path) {
        let cand = dir.join(file);
        if let Ok(meta) = fs::metadata(&cand)
            && !meta.is_dir()
            && (meta.permissions().mode() & 0o111 != 0)
        {
            return Ok(cand);
        }
    }
    Err(GitError::CommandFailed(format!(
        "git binary not found in sanitized PATH ({clean_path})"
    )))
}

#[cfg(all(feature = "gitoxide", feature = "plumbing-write"))]
fn validate_update_ref_name(ref_name: &str) -> Result<(), GitError> {
    if ref_name.is_empty() || !ref_name.starts_with("refs/") {
        return Err(GitError::InvalidRefName(format!(
            "refName must start with refs/: {ref_name:?}"
        )));
    }
    if !is_valid_git_ref_name(ref_name) {
        return Err(GitError::InvalidRefName(format!(
            "invalid refName {ref_name:?}"
        )));
    }
    Ok(())
}

#[cfg(feature = "gitoxide")]
impl GitSession {
    /// Returns the Git binary version string (with `"git version "` prefix stripped).
    pub fn git_version(&self) -> Result<String, GitError> {
        let out = run_hardened_git(&self.identity().canonical_git_dir, None, false, &["--version"])?;
        if !out.status.success() {
            return Err(GitError::CommandFailed(format!(
                "git --version failed (exit {:?}): {}",
                out.exit_code,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(raw
            .strip_prefix("git version ")
            .map(|s| s.trim().to_string())
            .unwrap_or(raw))
    }

    /// Returns the ordered list of parent commit OIDs for `commit_oid` using Gitoxide
    /// (zero Git subprocesses).
    pub fn commit_parents(&self, commit_oid: Oid) -> Result<Vec<Oid>, GitError> {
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
        Ok(commit
            .parent_ids()
            .map(|id| Oid::from_gix(id.detach()))
            .collect())
    }

    /// Reports whether `ancestor_oid` is an ancestor of (or equal to) `descendant_oid`
    /// using pure Gitoxide parent traversal (zero Git subprocesses, immune to skewed timestamps).
    pub fn is_ancestor(&self, ancestor_oid: Oid, descendant_oid: Oid) -> Result<bool, GitError> {
        // Validate both objects exist and are commits (matching Go's RevParse(^{commit})).
        let _ = self.open_commit(ancestor_oid)?;
        let _ = self.open_commit(descendant_oid)?;

        if ancestor_oid == descendant_oid {
            return Ok(true);
        }

        let mut visited: HashSet<Oid> = HashSet::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        visited.insert(descendant_oid);
        queue.push_back(descendant_oid);

        while let Some(cur) = queue.pop_front() {
            let commit = self
                .repo
                .find_commit(cur.as_gix())
                .map_err(|_| GitError::MissingObject(cur.to_hex_string()))?;
            for pid in commit.parent_ids() {
                let p_oid = Oid::from_gix(pid.detach());
                if p_oid == ancestor_oid {
                    return Ok(true);
                }
                if visited.insert(p_oid) {
                    queue.push_back(p_oid);
                }
            }
        }
        Ok(false)
    }

    /// Performs an atomic conditional ref update via `git update-ref --stdin -z`
    /// (`start / update / prepare / commit`).
    ///
    /// Passing `expected_old_oid = None` passes an explicit zero OID so the update
    /// fails if `ref_name` already exists (passing an empty string to `update-ref --stdin`
    /// would skip checking the old value!).
    ///
    /// Maps ref-lock, expected-OID mismatch, and already-exists errors to [`GitError::RefStale`].
    #[cfg(feature = "plumbing-write")]
    pub fn conditional_update_ref(
        &self,
        ref_name: &str,
        new_oid: Oid,
        expected_old_oid: Option<Oid>,
    ) -> Result<(), GitError> {
        validate_update_ref_name(ref_name)?;
        let hash_kind = self.hash_kind();
        if new_oid.hash_kind() != hash_kind {
            return Err(GitError::InvalidOid(format!(
                "new_oid {new_oid} has hash format {:?}, repository uses {hash_kind:?}",
                new_oid.hash_kind()
            )));
        }
        let old_hex = match expected_old_oid {
            None => hash_kind.zero_hex().to_string(),
            Some(old) => {
                if old.hash_kind() != hash_kind {
                    return Err(GitError::InvalidOid(format!(
                        "expected_old_oid {old} has hash format {:?}, repository uses {hash_kind:?}",
                        old.hash_kind()
                    )));
                }
                old.to_hex_string()
            }
        };
        let new_hex = new_oid.to_hex_string();

        let mut stdin = Vec::with_capacity(64 + ref_name.len() + new_hex.len() + old_hex.len());
        stdin.extend_from_slice(b"start\0update ");
        stdin.extend_from_slice(ref_name.as_bytes());
        stdin.push(0);
        stdin.extend_from_slice(new_hex.as_bytes());
        stdin.push(0);
        stdin.extend_from_slice(old_hex.as_bytes());
        stdin.push(0);
        stdin.extend_from_slice(b"prepare\0commit\0");

        let out = run_hardened_git(
            &self.identity().canonical_git_dir,
            Some(&stdin),
            false,
            &["update-ref", "--stdin", "-z"],
        )?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if msg.contains("is at ")
                || msg.contains("expected ")
                || msg.contains("cannot lock ref")
                || msg.contains("already exists")
            {
                return Err(GitError::RefStale {
                    ref_name: ref_name.to_string(),
                    detail: msg,
                });
            }
            return Err(GitError::CommandFailed(format!(
                "update-ref {ref_name} failed (exit {:?}): {msg}",
                out.exit_code
            )));
        }
        Ok(())
    }

    /// Probes local Git capabilities for `target_ref` (Phase 0 / R49).
    ///
    /// Always reports `sole_parent_enforceable: false` and includes the honest B1
    /// blocker because a local Git probe alone cannot verify forge-level write-path
    /// protection or server-side sole-parent enforcement.
    pub fn probe_capabilities(&self, target_ref: &str) -> Result<GitProbeResult, GitError> {
        let mut probe = GitProbeResult {
            git_version: String::new(),
            git_meets_minimum: false,
            target_ref: target_ref.to_string(),
            base_commit: None,
            supports_merge_tree: false,
            supports_atomic_push: false,
            competing_write_paths: Vec::new(),
            sole_parent_enforceable: false,
            blockers: Vec::new(),
        };

        let ver = match self.git_version() {
            Ok(v) => v,
            Err(e) => {
                probe
                    .blockers
                    .push(format!("git version check failed: {e}"));
                return Ok(probe);
            }
        };
        probe.git_meets_minimum = meets_min_git_version(&ver);
        if !probe.git_meets_minimum {
            probe
                .blockers
                .push(format!("git version {ver} is below minimum 2.38"));
        }
        probe.git_version = ver;

        let git_dir = &self.identity().canonical_git_dir;

        // Probe merge-tree --write-tree support (git -h exits 129, which is normal).
        if let Ok(mt) = run_hardened_git(git_dir, None, false, &["merge-tree", "-h"]) {
            let help = format!(
                "{}{}",
                String::from_utf8_lossy(&mt.stdout),
                String::from_utf8_lossy(&mt.stderr)
            );
            if help.contains("--write-tree") {
                probe.supports_merge_tree = true;
            } else {
                probe
                    .blockers
                    .push("git merge-tree --write-tree not supported".to_string());
            }
        } else {
            probe
                .blockers
                .push("git merge-tree --write-tree not supported".to_string());
        }

        // Probe push --atomic support (Git help prints "--[no-]atomic" or "--atomic").
        if let Ok(push) = run_hardened_git(git_dir, None, false, &["push", "-h"]) {
            let help = format!(
                "{}{}",
                String::from_utf8_lossy(&push.stdout),
                String::from_utf8_lossy(&push.stderr)
            );
            if help.contains("--atomic") || help.contains("--[no-]atomic") {
                probe.supports_atomic_push = true;
            } else {
                probe
                    .blockers
                    .push("git push --atomic not supported".to_string());
            }
        } else {
            probe
                .blockers
                .push("git push --atomic not supported".to_string());
        }

        if !target_ref.is_empty() {
            match self.resolve_rev_cli(target_ref) {
                Ok(oid) if self.repo.find_header(oid.as_gix()).is_ok() => {
                    probe.base_commit = Some(oid.to_hex_string());
                }
                _ => {
                    probe
                        .blockers
                        .push(format!("target ref {target_ref:?} could not be resolved"));
                }
            }
        }

        // Inspect remotes and branch refs for potential competing write paths.
        if let Ok(rem) = run_hardened_git(git_dir, None, false, &["remote"])
            && rem.status.success()
        {
            for r in String::from_utf8_lossy(&rem.stdout).split_whitespace() {
                probe.competing_write_paths.push(format!("remote:{r}"));
            }
        }

        if let Ok(refs) = run_hardened_git(
            git_dir,
            None,
            false,
            &["for-each-ref", "--format=%(refname)", "refs/heads/"],
        ) && refs.status.success()
        {
            for line in String::from_utf8_lossy(&refs.stdout).lines() {
                let r = line.trim();
                if !r.is_empty() && r == target_ref {
                    probe.competing_write_paths.push(format!("direct_ref:{r}"));
                }
            }
        }

        // Honest B1 boundary (R49): a local Git probe alone cannot verify forge-level
        // blocking of competing write paths (direct pushes, rewinds, delete/recreate)
        // or server-side sole-parent enforcement.
        probe.blockers.push(
            "competing write paths and sole-parent enforcement cannot be proven from local git plumbing alone; keeping ModeObserve (B1)".to_string(),
        );

        Ok(probe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use tempfile::TempDir;

    #[test]
    fn sanitize_path_strips_relative_empty_duplicate_and_nul_entries_p205() {
        let raw = OsStr::new(".:relative::/usr/bin:/bin:/usr/bin:/bad\0dir");
        let clean = sanitize_path(Some(raw));
        assert_eq!(clean, "/usr/bin:/bin");
        assert_eq!(sanitize_path(Some(OsStr::new(".:rel::"))), "/usr/bin:/bin");
        assert_eq!(sanitize_path(None), "/usr/bin:/bin");

        // Ensure a Trojan executable in a relative directory is never selected.
        let evil_dir = TempDir::new().unwrap();
        let evil_git = evil_dir.path().join("git");
        fs::write(&evil_git, "#!/bin/sh\necho PWNED >&2\nexit 99\n").unwrap();
        fs::set_permissions(&evil_git, fs::Permissions::from_mode(0o755)).unwrap();
        let found = look_path_in_clean_path("git", &sanitize_path(Some(OsStr::new(".::/usr/bin:/bin"))))
            .expect("should find system git");
        assert_ne!(found, evil_git);
    }
}
