//! Normalized diff representation and canonical diff digest (M2 / PR 4),
//! matching `pkg/oath/interfaces.go` (`GitDiffEntry`) and
//! `internal/policy/policy.go` (`ClassifyDiff` diff digest) byte for byte.

use crate::jcs::canonical_json_and_sha256;
use crate::types::OathError;
use git_core::diff::RawDiffEntry;
use serde::{Deserialize, Serialize};

/// Exact Go-compatible `GitDiffEntry` wire shape for canonical diff digest calculation.
///
/// Preserves Go's exported PascalCase field names and empty strings (matching `pkg/oath/interfaces.go`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDiffEntry {
    #[serde(rename = "Status")]
    pub status: String,
    #[serde(rename = "OldPath")]
    pub old_path: String,
    #[serde(rename = "NewPath")]
    pub new_path: String,
    #[serde(rename = "OldMode")]
    pub old_mode: String,
    #[serde(rename = "NewMode")]
    pub new_mode: String,
    #[serde(rename = "OldOID")]
    pub old_oid: String,
    #[serde(rename = "NewOID")]
    pub new_oid: String,
    #[serde(rename = "SymlinkTarget")]
    pub symlink_target: String,
}

/// Diff entry pairing raw lossless bytes with the Go-compatible string projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedDiffEntry {
    pub raw: RawDiffEntry,
    pub entry: GitDiffEntry,
}

/// Sorted, normalized diff with exact RFC 8785 canonical JSON bytes and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedDiff {
    pub entries: Vec<NormalizedDiffEntry>,
    pub wire_entries: Vec<GitDiffEntry>,
    pub diff_canonical_bytes: Vec<u8>,
    pub diff_digest: String,
}

/// Normalizes raw diff entries into Go-parity order (`NewPath`, `OldPath`, `Status`)
/// and computes both the canonical JCS bytes and the `diff_digest`.
pub fn normalize_diff(raw_entries: &[RawDiffEntry]) -> Result<NormalizedDiff, OathError> {
    // Sort on the raw byte-identical Go string order (Go's `string` comparison is byte order;
    // for valid UTF-8 strings this is identical to `str::cmp`, and for non-UTF-8 raw paths
    // Go `string(bytes)` sorts by raw bytes before `json.Marshal` performs U+FFFD replacement!).
    let mut paired: Vec<NormalizedDiffEntry> = raw_entries
        .iter()
        .map(|raw| {
            let entry = GitDiffEntry {
                status: raw.status.clone(),
                old_path: String::from_utf8_lossy(&raw.old_path).into_owned(),
                new_path: String::from_utf8_lossy(&raw.new_path).into_owned(),
                old_mode: raw.old_mode.clone(),
                new_mode: raw.new_mode.clone(),
                old_oid: raw.old_oid.clone(),
                new_oid: raw.new_oid.clone(),
                symlink_target: String::from_utf8_lossy(&raw.symlink_target).into_owned(),
            };
            NormalizedDiffEntry {
                raw: raw.clone(),
                entry,
            }
        })
        .collect();

    paired.sort_by(|a, b| {
        a.raw
            .new_path
            .cmp(&b.raw.new_path)
            .then_with(|| a.raw.old_path.cmp(&b.raw.old_path))
            .then_with(|| a.raw.status.cmp(&b.raw.status))
    });

    let wire_entries: Vec<GitDiffEntry> = paired.iter().map(|p| p.entry.clone()).collect();
    let (diff_canonical_bytes, diff_digest) = canonical_json_and_sha256(&wire_entries)?;

    Ok(NormalizedDiff {
        entries: paired,
        wire_entries,
        diff_canonical_bytes,
        diff_digest,
    })
}

/// Computes `(canonical_bytes, diff_digest)` directly from already-converted `GitDiffEntry` slice.
pub fn compute_diff_digest_from_entries(entries: &[GitDiffEntry]) -> Result<(Vec<u8>, String), OathError> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        a.new_path
            .as_bytes()
            .cmp(b.new_path.as_bytes())
            .then_with(|| a.old_path.as_bytes().cmp(b.old_path.as_bytes()))
            .then_with(|| a.status.as_bytes().cmp(b.status.as_bytes()))
    });
    canonical_json_and_sha256(&sorted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine as _;
    use git_core::{DiffBackendPolicy, DiffBackendUsed, GitError, GitSession};
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use tempfile::TempDir;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Oath Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@oath.dev")
            .env("GIT_AUTHOR_DATE", "2027-01-01T00:00:00Z")
            .env("GIT_COMMITTER_NAME", "Oath Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@oath.dev")
            .env("GIT_COMMITTER_DATE", "2027-01-01T00:00:00Z")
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

    #[test]
    fn auto_native_and_reference_match_across_all_diff_classes() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        run_git(repo, &["init", "-b", "main"]);
        let long_body: String = (0..40)
            .map(|i| format!("line-{i:04}-deterministic-body-for-rename-copy\n"))
            .collect();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/a.txt"), &long_body).unwrap();
        fs::write(repo.join("src/b.txt"), "regular\n").unwrap();
        fs::write(repo.join("src/c.txt"), "to-delete\n").unwrap();
        fs::write(repo.join("src/unchanged.txt"), &long_body).unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "base"]);
        let b = run_git(repo, &["rev-parse", "HEAD"]);

        // 1. Pure edit + chmod -> NativeOnly succeeds with 0 Git subprocesses and matches ReferenceOnly.
        run_git(repo, &["checkout", "-b", "pure_edit", &b]);
        fs::write(repo.join("src/b.txt"), "modified\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(repo.join("src/b.txt"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "pure edit + chmod"]);
        let c_edit = run_git(repo, &["rev-parse", "HEAD"]);

        // 2. Pure addition (copies unchanged file; without --find-copies-harder Git reports A, NOT C!)
        run_git(repo, &["checkout", "-b", "pure_add", &b]);
        fs::write(repo.join("src/cloned_from_unchanged.txt"), &long_body).unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "pure add from unchanged"]);
        let c_add = run_git(repo, &["rev-parse", "HEAD"]);

        // 3. Exact & edited rename
        run_git(repo, &["checkout", "-b", "rename", &b]);
        fs::remove_file(repo.join("src/a.txt")).unwrap();
        fs::write(repo.join("src/a_moved.txt"), format!("{long_body}extra-line\n")).unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "edited rename"]);
        let c_ren = run_git(repo, &["rev-parse", "HEAD"]);

        // 4. Copy from modified source + typechange + delete
        run_git(repo, &["checkout", "-b", "copy_mod", &b]);
        fs::write(repo.join("src/a.txt"), format!("{long_body}mod-tail\n")).unwrap();
        fs::write(repo.join("src/a_copy.txt"), &long_body).unwrap();
        fs::remove_file(repo.join("src/b.txt")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("a.txt", repo.join("src/b.txt")).unwrap();
        }
        fs::remove_file(repo.join("src/c.txt")).unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "copy + typechange + delete"]);
        let c_copy = run_git(repo, &["rev-parse", "HEAD"]);

        let sess = GitSession::open(repo).unwrap();

        // Check pure edit: NativeOnly works with 0 git procs and matches ReferenceOnly identically.
        let p_edit = sess.open_snapshot(&b, &c_edit).unwrap();
        let d_nat = sess.diff_trees(p_edit.base.tree_oid, p_edit.candidate.tree_oid, DiffBackendPolicy::NativeOnly).unwrap();
        let d_ref = sess.diff_trees(p_edit.base.tree_oid, p_edit.candidate.tree_oid, DiffBackendPolicy::ReferenceOnly).unwrap();
        assert_eq!(d_nat.provenance.backend, DiffBackendUsed::Native);
        assert_eq!(d_nat.provenance.git_subprocesses, 0);
        assert_eq!(normalize_diff(&d_nat.entries).unwrap(), normalize_diff(&d_ref.entries).unwrap());

        // Check pure add (without --find-copies-harder): NativeOnly matches ReferenceOnly identically!
        let p_add = sess.open_snapshot(&b, &c_add).unwrap();
        let d_add_nat = sess.diff_trees(p_add.base.tree_oid, p_add.candidate.tree_oid, DiffBackendPolicy::NativeOnly).unwrap();
        let d_add_ref = sess.diff_trees(p_add.base.tree_oid, p_add.candidate.tree_oid, DiffBackendPolicy::ReferenceOnly).unwrap();
        assert_eq!(d_add_nat.provenance.backend, DiffBackendUsed::Native);
        assert_eq!(d_add_nat.provenance.git_subprocesses, 0);
        assert_eq!(normalize_diff(&d_add_nat.entries).unwrap(), normalize_diff(&d_add_ref.entries).unwrap());

        // Check rename: NativeOnly explicitly returns UnsupportedNativeDiff; Auto falls back cleanly and matches ReferenceOnly!
        let p_ren = sess.open_snapshot(&b, &c_ren).unwrap();
        assert!(matches!(
            sess.diff_trees(p_ren.base.tree_oid, p_ren.candidate.tree_oid, DiffBackendPolicy::NativeOnly),
            Err(GitError::UnsupportedNativeDiff(_))
        ));
        let d_ren_auto = sess.diff_trees(p_ren.base.tree_oid, p_ren.candidate.tree_oid, DiffBackendPolicy::Auto).unwrap();
        let d_ren_ref = sess.diff_trees(p_ren.base.tree_oid, p_ren.candidate.tree_oid, DiffBackendPolicy::ReferenceOnly).unwrap();
        assert_eq!(d_ren_auto.provenance.backend, DiffBackendUsed::GitReference);
        assert_eq!(d_ren_auto.provenance.git_subprocesses, 1);
        let n_ren = normalize_diff(&d_ren_auto.entries).unwrap();
        assert_eq!(n_ren, normalize_diff(&d_ren_ref.entries).unwrap());
        assert_eq!(n_ren.wire_entries[0].status, "R");
        assert_eq!(n_ren.wire_entries[0].old_path, "src/a.txt");
        assert_eq!(n_ren.wire_entries[0].new_path, "src/a_moved.txt");

        // Check copy + typechange + delete
        let p_copy = sess.open_snapshot(&b, &c_copy).unwrap();
        let d_copy_auto = sess.diff_trees(p_copy.base.tree_oid, p_copy.candidate.tree_oid, DiffBackendPolicy::Auto).unwrap();
        let d_copy_ref = sess.diff_trees(p_copy.base.tree_oid, p_copy.candidate.tree_oid, DiffBackendPolicy::ReferenceOnly).unwrap();
        let n_copy = normalize_diff(&d_copy_auto.entries).unwrap();
        assert_eq!(n_copy, normalize_diff(&d_copy_ref.entries).unwrap());
        assert!(n_copy.wire_entries.iter().any(|e| e.status == "C" && e.old_path == "src/a.txt" && e.new_path == "src/a_copy.txt"));
        assert!(n_copy.wire_entries.iter().any(|e| e.status == "T" && e.new_path == "src/b.txt" && e.symlink_target == "a.txt"));
        assert!(n_copy.wire_entries.iter().any(|e| e.status == "D" && e.old_path == "src/c.txt" && e.new_path.is_empty()));
    }

    #[test]
    fn matches_go_reference_diff_canonical_bytes_and_digests_on_corpus() {
        let corpus_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("conformance/fixtures/corpus.json");
        let raw = fs::read_to_string(&corpus_path).expect("read corpus.json");
        let entries: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        let mut checked = 0;
        for entry in &entries {
            let internal = &entry["internal"];
            let Some(exp_digest) = internal.get("diff_digest").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                continue;
            };
            let raw_diffs: Vec<RawDiffEntry> = internal["diff_entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| RawDiffEntry {
                    status: d["status"].as_str().unwrap().to_string(),
                    old_path: BASE64_STANDARD.decode(d["old_path_base64"].as_str().unwrap()).unwrap(),
                    new_path: BASE64_STANDARD.decode(d["new_path_base64"].as_str().unwrap()).unwrap(),
                    old_mode: d["old_mode"].as_str().unwrap().to_string(),
                    new_mode: d["new_mode"].as_str().unwrap().to_string(),
                    old_oid: d["old_oid"].as_str().unwrap().to_string(),
                    new_oid: d["new_oid"].as_str().unwrap().to_string(),
                    symlink_target: BASE64_STANDARD.decode(d["symlink_target_base64"].as_str().unwrap()).unwrap(),
                })
                .collect();
            let norm = normalize_diff(&raw_diffs).unwrap();
            assert_eq!(norm.diff_digest, exp_digest, "diff_digest mismatch on {}", entry["name"]);
            assert_eq!(
                BASE64_STANDARD.encode(&norm.diff_canonical_bytes),
                internal["diff_canonical_base64"].as_str().unwrap(),
                "diff_canonical_base64 mismatch on {}",
                entry["name"]
            );
            checked += 1;
        }
        assert!(checked >= 23, "expected >= 23 diff fixtures checked, got {checked}");
    }
}
