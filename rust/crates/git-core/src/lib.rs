//! Git object, tree traversal, collision validation, isolated materialization,
//! and hardened Git plumbing backend for Oath.

pub mod collisions;
pub mod diff;
pub mod error;
pub mod materialize;
pub mod objects;
pub mod oid;
pub mod ops;
pub mod session;
pub mod walk;

pub use collisions::{
    canonical_collision_key, is_escaping_rel_path, is_escaping_rel_path_bytes,
    is_escaping_symlink_target, is_valid_git_ref_name, validate_symlink_tree, SymlinkTreeError,
    MAX_SYMLINK_HOPS,
};
pub use diff::{DiffBackendPolicy, DiffBackendUsed, DiffProvenance, DiffReport, RawDiffEntry};
pub use error::GitError;
pub use materialize::{is_lfs_pointer, is_path_within_root};
#[cfg(feature = "gitoxide")]
pub use objects::BoundedBlobCache;
pub use objects::{CommitSnapshot, PathBlobLookup, SnapshotPair};
pub use oid::{is_valid_hex_oid, HashKind, Oid};
pub use ops::{
    meets_min_git_version, parse_git_major_minor, run_hardened_git, GitProbeResult,
    HardenedGitOutput, MIN_GIT_MAJOR, MIN_GIT_MINOR,
};
#[cfg(feature = "gitoxide")]
pub use session::GitSession;
pub use session::{validate_rev_arg, GitObjectReader, RepoIdentity, RepoLimits};
pub use walk::{RawTreeEntry, WalkStats, WalkedTree};

#[cfg(test)]
mod pure_tests {
    use super::*;

    #[test]
    fn raw_oid_and_reader_trait_work_without_gitoxide() {
        let sha1_hex = "0123456789abcdef0123456789abcdef01234567";
        let sha256_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let o1 = Oid::from_hex(&sha1_hex.to_ascii_uppercase()).unwrap();
        assert_eq!(o1.hash_kind(), HashKind::Sha1);
        assert_eq!(o1.to_hex_string(), sha1_hex);
        assert!(!o1.is_zero());

        let z1 = Oid::from_hex(HashKind::Sha1.zero_hex()).unwrap();
        assert!(z1.is_zero());

        let o2 = Oid::from_hex_for_kind(sha256_hex, HashKind::Sha256).unwrap();
        assert_eq!(o2.hash_kind(), HashKind::Sha256);
        assert_eq!(o2.to_hex_string(), sha256_hex);
        assert!(Oid::from_hex_for_kind(sha1_hex, HashKind::Sha256).is_err());

        assert!(meets_min_git_version("2.38.0"));
        assert!(!meets_min_git_version("2.37.9"));

        // Ensure GitObjectReader is usable as a trait bound/object.
        fn _assert_object_safe(_: &dyn GitObjectReader) {}
    }
}

#[cfg(all(test, feature = "gitoxide"))]
mod tests {
    use super::*;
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
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@oath.dev")
            .env("GIT_AUTHOR_DATE", "2027-01-01T00:00:00Z")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@oath.dev")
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

    fn init_repo(dir: &Path, object_format: &str) {
        let mut cmd = Command::new("git");
        cmd.args(["init", "-b", "main"]);
        if object_format != "sha1" {
            cmd.args(["--object-format", object_format]);
        }
        cmd.arg(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        let out = cmd.output().expect("git init");
        assert!(out.status.success());
    }

    #[test]
    fn reads_loose_and_repacked_delta_objects_sha1_and_sha256_matching_git() {
        for fmt in ["sha1", "sha256"] {
            let tmp = TempDir::new().unwrap();
            let repo = tmp.path();
            init_repo(repo, fmt);

            // Create multiple versions to exercise packed delta chains + deduplicated blobs + symlink + executable.
            let base_blob: String = (0..200).map(|i| format!("line-{i:04}-payload-content\n")).collect();
            fs::create_dir_all(repo.join("dir/sub")).unwrap();
            fs::write(repo.join("dir/a.txt"), &base_blob).unwrap();
            fs::write(repo.join("dir/dup.txt"), &base_blob).unwrap();
            fs::write(repo.join("dir/sub/run.sh"), "#!/bin/sh\necho hi\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::{symlink, PermissionsExt};
                fs::set_permissions(repo.join("dir/sub/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
                symlink("../a.txt", repo.join("dir/sub/link.txt")).unwrap();
            }
            run_git(repo, &["add", "-A"]);
            run_git(repo, &["commit", "-m", "c1"]);

            // Modify slightly to build a delta chain on repack.
            let v2 = format!("{base_blob}delta-tail-v2\n");
            fs::write(repo.join("dir/a.txt"), &v2).unwrap();
            run_git(repo, &["add", "-A"]);
            run_git(repo, &["commit", "-m", "c2"]);
            let c2 = run_git(repo, &["rev-parse", "HEAD"]);

            // Record index and refs before reading, plus add unrelated dirty working tree changes.
            let index_before = fs::read(repo.join(".git/index")).unwrap();
            let head_before = run_git(repo, &["show-ref"]);
            fs::write(repo.join("dir/a.txt"), "DIRTY WORKTREE UNRELATED TO C\n").unwrap();
            fs::write(repo.join("untracked.tmp"), "should never appear in tree walk").unwrap();

            // Check loose read.
            let session = GitSession::open(repo).unwrap();
            assert_eq!(
                session.hash_kind(),
                if fmt == "sha1" { HashKind::Sha1 } else { HashKind::Sha256 }
            );
            let snap = session.open_snapshot(&c2, &c2).unwrap();
            let walked_loose = session.walk_tree(snap.candidate.tree_oid).unwrap();

            // Compare every entry against `git ls-tree -r -z`.
            let ls_raw = Command::new("git")
                .args(["-C", &repo.to_string_lossy(), "ls-tree", "-r", "-z", "--full-tree", &c2])
                .output()
                .unwrap()
                .stdout;
            let mut git_entries: Vec<(String, String, String, Vec<u8>)> = ls_raw
                .split(|b| *b == 0)
                .filter(|r| !r.is_empty())
                .map(|r| {
                    let tab = r.iter().position(|b| *b == b'\t').unwrap();
                    let meta = std::str::from_utf8(&r[..tab]).unwrap();
                    let parts: Vec<&str> = meta.split_whitespace().collect();
                    (
                        parts[0].to_string(),
                        parts[1].to_string(),
                        parts[2].to_string(),
                        r[tab + 1..].to_vec(),
                    )
                })
                .collect();
            git_entries.sort_by(|a, b| a.3.cmp(&b.3));

            assert_eq!(walked_loose.entries.len(), git_entries.len());
            for (we, (gm, gt, goid, gp)) in walked_loose.entries.iter().zip(git_entries.iter()) {
                assert_eq!(we.path, *gp);
                assert_eq!(we.mode_octal, *gm);
                assert_eq!(we.object_type, gt.as_str());
                assert_eq!(we.oid.to_hex_string(), *goid);
                if we.object_type == "blob" {
                    let expected_bytes = Command::new("git")
                        .args(["-C", &repo.to_string_lossy(), "cat-file", "blob", goid])
                        .output()
                        .unwrap()
                        .stdout;
                    assert_eq!(walked_loose.blobs[&we.oid].as_ref(), expected_bytes.as_slice());
                }
            }

            // Verify index and refs are completely untouched.
            assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index_before);
            assert_eq!(run_git(repo, &["show-ref"]), head_before);

            // Repack with full delta compression and re-read; must match byte-for-byte.
            run_git(repo, &["repack", "-a", "-d", "-f", "--depth=50", "--window=50"]);
            let session_packed = GitSession::open(repo).unwrap();
            let snap_packed = session_packed.open_snapshot(&c2, &c2).unwrap();
            let walked_packed = session_packed.walk_tree(snap_packed.candidate.tree_oid).unwrap();
            assert_eq!(walked_packed.entries, walked_loose.entries);
            for (k, v) in &walked_loose.blobs {
                assert_eq!(walked_packed.blobs[k].as_ref(), v.as_ref());
            }
        }
    }

    #[test]
    fn deduplicates_identical_blobs_while_preserving_all_entries() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        init_repo(repo, "sha1");
        let payload = vec![b'x'; 4096];
        fs::write(repo.join("a.bin"), &payload).unwrap();
        fs::write(repo.join("b.bin"), &payload).unwrap();
        fs::write(repo.join("c.bin"), &payload).unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "dup blobs"]);
        let head = run_git(repo, &["rev-parse", "HEAD"]);

        let session = GitSession::open(repo).unwrap();
        let snap = session.open_snapshot(&head, &head).unwrap();
        let walked = session.walk_tree(snap.candidate.tree_oid).unwrap();
        assert_eq!(walked.entries.len(), 3);
        assert_eq!(walked.stats.unique_blobs_read, 1);
        assert_eq!(walked.stats.total_decoded_bytes, 4096);
    }

    #[test]
    fn supports_bare_and_linked_worktrees() {
        let tmp = TempDir::new().unwrap();
        let main_repo = tmp.path().join("main");
        init_repo(&main_repo, "sha1");
        fs::write(main_repo.join("hello.txt"), "world\n").unwrap();
        run_git(&main_repo, &["add", "-A"]);
        run_git(&main_repo, &["commit", "-m", "init"]);
        let c1 = run_git(&main_repo, &["rev-parse", "HEAD"]);

        // Linked worktree
        let wt = tmp.path().join("wt1");
        run_git(&main_repo, &["worktree", "add", "-b", "wt-branch", &wt.to_string_lossy()]);
        let wt_sess = GitSession::open(&wt).unwrap();
        assert!(wt_sess.identity().is_linked_worktree);
        assert!(!wt_sess.identity().is_bare);
        let wt_snap = wt_sess.open_snapshot(&c1, &c1).unwrap();
        let wt_walk = wt_sess.walk_tree(wt_snap.candidate.tree_oid).unwrap();
        assert_eq!(wt_walk.entries.len(), 1);

        // Bare clone
        let bare = tmp.path().join("bare.git");
        let clone = Command::new("git")
            .args(["clone", "--bare", &main_repo.to_string_lossy(), &bare.to_string_lossy()])
            .output()
            .unwrap();
        assert!(clone.status.success());
        let bare_sess = GitSession::open(&bare).unwrap();
        assert!(bare_sess.identity().is_bare);
        let bare_snap = bare_sess.open_snapshot(&c1, &c1).unwrap();
        let bare_walk = bare_sess.walk_tree(bare_snap.candidate.tree_oid).unwrap();
        assert_eq!(bare_walk.entries, wt_walk.entries);
    }

    #[test]
    fn enforces_object_size_and_entry_budgets_and_missing_objects() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        init_repo(repo, "sha1");
        fs::write(repo.join("big.bin"), vec![b'A'; 8192]).unwrap();
        fs::write(repo.join("small.txt"), b"ok").unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "big"]);
        let c1 = run_git(repo, &["rev-parse", "HEAD"]);

        // Single object size budget exceeded
        let sess_small_obj = GitSession::open_with_limits(
            repo,
            RepoLimits {
                max_object_bytes: 1024,
                ..RepoLimits::default()
            },
        )
        .unwrap();
        let snap = sess_small_obj.open_snapshot(&c1, &c1).unwrap();
        let err = sess_small_obj.walk_tree(snap.candidate.tree_oid).unwrap_err();
        assert!(matches!(err, GitError::BudgetExceeded { resource: "single_object_bytes", .. }));

        // Entry count budget exceeded
        let sess_one_entry = GitSession::open_with_limits(
            repo,
            RepoLimits {
                max_entries: 1,
                ..RepoLimits::default()
            },
        )
        .unwrap();
        let err2 = sess_one_entry.walk_tree(snap.candidate.tree_oid).unwrap_err();
        assert!(matches!(err2, GitError::BudgetExceeded { resource: "tree_entries", .. }));

        // Missing object
        let missing_oid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let err3 = sess_small_obj.open_snapshot(&c1, missing_oid).unwrap_err();
        assert!(matches!(err3, GitError::MissingObject(_)));

        // Non-commit object passed to open_snapshot
        let tree_hex = snap.candidate.tree_oid.to_hex_string();
        let err4 = sess_small_obj.open_snapshot(&c1, &tree_hex).unwrap_err();
        assert!(matches!(err4, GitError::UnexpectedObjectKind { expected: "commit", .. }));
    }

    #[test]
    fn rejects_shallow_and_alternates_and_ignores_replace_refs() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        init_repo(&repo, "sha1");
        fs::write(repo.join("f.txt"), "original\n").unwrap();
        run_git(&repo, &["add", "-A"]);
        run_git(&repo, &["commit", "-m", "c1"]);
        let c1 = run_git(&repo, &["rev-parse", "HEAD"]);
        fs::write(repo.join("f.txt"), "replaced\n").unwrap();
        run_git(&repo, &["add", "-A"]);
        run_git(&repo, &["commit", "-m", "c2"]);
        let c2 = run_git(&repo, &["rev-parse", "HEAD"]);

        // Create a git replace ref trying to substitute c1 with c2; GitSession MUST ignore it!
        run_git(&repo, &["replace", &c1, &c2]);
        let sess = GitSession::open(&repo).unwrap();
        let snap = sess.open_snapshot(&c1, &c1).unwrap();
        let walked = sess.walk_tree(snap.candidate.tree_oid).unwrap();
        let blob_bytes = walked.blobs[&walked.entries[0].oid].as_ref();
        assert_eq!(blob_bytes, b"original\n", "replace ref must NOT substitute verified commit bytes");

        // Alternates file must be rejected
        let alt_dir = tmp.path().join("alt_objects");
        fs::create_dir_all(&alt_dir).unwrap();
        fs::create_dir_all(repo.join(".git/objects/info")).unwrap();
        fs::write(
            repo.join(".git/objects/info/alternates"),
            format!("{}\n", alt_dir.display()),
        )
        .unwrap();
        let err = GitSession::open(&repo).err().expect("alternates must be rejected");
        assert!(matches!(err, GitError::UnsupportedRepository(_)));
        fs::remove_file(repo.join(".git/objects/info/alternates")).unwrap();

        // Shallow file must be rejected
        fs::write(repo.join(".git/shallow"), format!("{c1}\n")).unwrap();
        let err = GitSession::open(&repo).err().expect("shallow must be rejected");
        assert!(matches!(err, GitError::UnsupportedRepository(_)));
    }

    #[test]
    fn handles_gitlinks_non_utf8_paths_direct_blob_lookup_and_cli_rev_resolution() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        init_repo(repo, "sha1");

        // Build a raw tree containing a regular blob, symlink, gitlink, and non-UTF-8 filename.
        let blob_oid = {
            let mut child = Command::new("git")
                .args(["-C", &repo.to_string_lossy(), "hash-object", "-w", "--stdin"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"policy-bytes").unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let link_oid = {
            let mut child = Command::new("git")
                .args(["-C", &repo.to_string_lossy(), "hash-object", "-w", "--stdin"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"target.txt").unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let sub_oid = "2222222222222222222222222222222222222222";
        let mut mktree_input = Vec::new();
        mktree_input.extend_from_slice(format!("100644 blob {blob_oid}\t").as_bytes());
        mktree_input.extend_from_slice(b"raw_\xff_file.bin\0");
        mktree_input.extend_from_slice(format!("120000 blob {link_oid}\tsym\0").as_bytes());
        mktree_input.extend_from_slice(format!("160000 commit {sub_oid}\tsubmod\0").as_bytes());
        mktree_input.extend_from_slice(format!("100644 blob {blob_oid}\tregular.txt\0").as_bytes());

        let tree_oid = {
            let mut child = Command::new("git")
                .args(["-C", &repo.to_string_lossy(), "mktree", "-z"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(&mktree_input).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };

        let c1 = run_git(repo, &["commit-tree", &tree_oid, "-m", "raw tree"]);
        let c2 = run_git(repo, &["commit-tree", &tree_oid, "-p", &c1, "-m", "child"]);
        run_git(repo, &["update-ref", "refs/heads/main", &c2]);

        let sess = GitSession::open(repo).unwrap();
        assert_eq!(sess.resolve_rev_cli("HEAD").unwrap().to_hex_string(), c2);
        assert_eq!(sess.resolve_rev_cli("HEAD~1").unwrap().to_hex_string(), c1);
        assert_eq!(sess.resolve_rev_cli("refs/heads/main").unwrap().to_hex_string(), c2);
        assert!(sess.resolve_rev_cli("refs/heads/missing").is_err());

        let snap = sess.open_snapshot(&c1, &c2).unwrap();
        let walked = sess.walk_tree(snap.candidate.tree_oid).unwrap();
        assert_eq!(walked.entries.len(), 4);
        assert!(walked.entries.iter().any(|e| e.path == b"raw_\xff_file.bin"));
        let sub = walked.entries.iter().find(|e| e.path == b"submod").unwrap();
        assert_eq!(sub.mode_octal, "160000");
        assert_eq!(sub.object_type, "commit");
        assert_eq!(sub.oid.to_hex_string(), sub_oid);

        assert!(matches!(
            sess.read_blob_at_tree(snap.candidate.tree_oid, "regular.txt").unwrap(),
            PathBlobLookup::Blob { bytes, .. } if bytes == b"policy-bytes"
        ));
        assert!(matches!(
            sess.read_blob_at_tree(snap.candidate.tree_oid, "sym").unwrap(),
            PathBlobLookup::Symlink { .. }
        ));
        assert!(matches!(
            sess.read_blob_at_tree(snap.candidate.tree_oid, "submod").unwrap(),
            PathBlobLookup::NotABlob { object_type: "commit", .. }
        ));
        assert!(matches!(
            sess.read_blob_at_tree(snap.candidate.tree_oid, "absent.txt").unwrap(),
            PathBlobLookup::NotFound
        ));
    }
}
