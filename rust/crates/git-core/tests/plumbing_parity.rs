//! Integration tests porting `internal/gitplumb/gitplumb_test.go` for 100%
//! behavioral parity across `collisions`, `materialize`, and `ops`.

use git_core::{
    canonical_collision_key, is_escaping_rel_path, is_escaping_rel_path_bytes,
    is_escaping_symlink_target, is_path_within_root, is_valid_git_ref_name, run_hardened_git,
    validate_symlink_tree, MAX_SYMLINK_HOPS,
};
#[cfg(feature = "gitoxide")]
use git_core::{
    is_lfs_pointer, meets_min_git_version, parse_git_major_minor, DiffBackendPolicy, GitError,
    GitSession, Oid, PathBlobLookup,
};
use std::collections::BTreeMap;
#[cfg(feature = "gitoxide")]
use std::fs;
#[cfg(feature = "gitoxide")]
use std::io::Write;
#[cfg(feature = "gitoxide")]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;
#[cfg(feature = "gitoxide")]
use std::process::Stdio;
use tempfile::TempDir;

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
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

#[cfg(feature = "gitoxide")]
fn run_git_stdin(dir: &Path, stdin: &[u8], args: &[&str]) -> String {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git");
    child.stdin.as_mut().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.name", "Test Author"]);
    run_git(dir, &["config", "user.email", "test@example.com"]);
    run_git(dir, &["config", "commit.gpgsign", "false"]);
}

#[cfg(feature = "gitoxide")]
fn write_file(dir: &Path, rel: &str, content: &str, mode: u32) {
    let full = dir.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, content).unwrap();
    fs::set_permissions(&full, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(feature = "gitoxide")]
#[test]
fn new_and_hardened_env_ignores_hostile_repo_config() {
    assert!(GitSession::open("").is_err());
    let tmp = TempDir::new().unwrap();
    assert!(GitSession::open(tmp.path().join("missing")).is_err());
    let f = tmp.path().join("file");
    fs::write(&f, "x").unwrap();
    assert!(GitSession::open(&f).is_err());

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);
    write_file(&repo, "a.txt", "hello\n", 0o644);
    run_git(&repo, &["add", "a.txt"]);
    run_git(&repo, &["commit", "-m", "init"]);

    // Inject hostile repo-level diff.external and core.pager config.
    run_git(&repo, &["config", "diff.external", "/bin/false"]);
    run_git(&repo, &["config", "core.pager", "/bin/false"]);
    run_git(&repo, &["config", "core.hooksPath", "/nonexistent-hooks"]);

    write_file(&repo, "b.txt", "world\n", 0o644);
    run_git(&repo, &["add", "b.txt"]);
    run_git(&repo, &["commit", "-m", "second"]);

    let base_hex = run_git(&repo, &["rev-parse", "HEAD~1"]);
    let cand_hex = run_git(&repo, &["rev-parse", "HEAD"]);
    let sess = GitSession::open(&repo).unwrap();
    let pair = sess.open_snapshot(&base_hex, &cand_hex).unwrap();
    let report = sess
        .diff_trees(
            pair.base.tree_oid,
            pair.candidate.tree_oid,
            DiffBackendPolicy::ReferenceOnly,
        )
        .unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].status, "A");
    assert_eq!(report.entries[0].new_path, b"b.txt");
}

#[cfg(feature = "gitoxide")]
#[test]
fn version_rev_parse_tree_parents_ancestor() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_repo(repo);

    write_file(repo, "f.txt", "1\n", 0o644);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "c1"]);
    let c1_hex = run_git(repo, &["rev-parse", "HEAD"]);

    write_file(repo, "f.txt", "2\n", 0o644);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "c2"]);
    let c2_hex = run_git(repo, &["rev-parse", "HEAD"]);

    run_git(repo, &["checkout", "-b", "side", &c1_hex]);
    write_file(repo, "s.txt", "side\n", 0o644);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "c3"]);
    let c3_hex = run_git(repo, &["rev-parse", "HEAD"]);

    run_git(repo, &["checkout", "main"]);
    run_git(repo, &["merge", "--no-ff", "-m", "merge", "side"]);
    let m_hex = run_git(repo, &["rev-parse", "HEAD"]);

    let sess = GitSession::open(repo).unwrap();

    let ver = sess.git_version().unwrap();
    assert!(!ver.is_empty());
    assert!(meets_min_git_version(&ver));
    assert_eq!(parse_git_major_minor("2.37.9"), Some((2, 37)));
    assert!(!meets_min_git_version("2.37.9"));
    assert!(meets_min_git_version("2.38.0"));
    assert!(meets_min_git_version("git version 2.43.0.1"));
    assert!(!meets_min_git_version("invalid"));

    assert!(sess.resolve_rev_cli("-flag").is_err());

    let c1 = Oid::from_hex(&c1_hex).unwrap();
    let c2 = Oid::from_hex(&c2_hex).unwrap();
    let c3 = Oid::from_hex(&c3_hex).unwrap();
    let m = Oid::from_hex(&m_hex).unwrap();

    let snap = sess.open_commit(c1).unwrap();
    assert_eq!(
        snap.tree_oid.to_hex_string(),
        run_git(repo, &["rev-parse", &format!("{c1_hex}^{{tree}}")])
    );

    assert!(sess.commit_parents(c1).unwrap().is_empty());
    assert_eq!(sess.commit_parents(m).unwrap(), vec![c2, c3]);
    assert!(matches!(
        sess.commit_parents(snap.tree_oid),
        Err(GitError::UnexpectedObjectKind {
            expected: "commit",
            ..
        })
    ));

    assert!(sess.is_ancestor(c1, m).unwrap());
    assert!(sess.is_ancestor(c1, c1).unwrap());
    assert!(!sess.is_ancestor(c2, c3).unwrap());
    assert!(!sess.is_ancestor(m, c1).unwrap());
}

#[cfg(feature = "gitoxide")]
#[test]
fn read_blob_at_tree_and_rejects_symlink_p116() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    write_file(repo, "sub/hello world.txt", "abc123", 0o644);
    write_file(repo, "sub/[glob]*.txt", "literal", 0o644);
    write_file(repo, "real.json", r#"{"ok":true}"#, 0o644);
    symlink("real.json", repo.join("policy.json")).unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "init"]);
    let head = run_git(repo, &["rev-parse", "HEAD"]);

    let sess = GitSession::open(repo).unwrap();
    let snap = sess.open_commit(Oid::from_hex(&head).unwrap()).unwrap();

    assert!(matches!(
        sess.read_blob_at_tree(snap.tree_oid, "sub/hello world.txt").unwrap(),
        PathBlobLookup::Blob { bytes, .. } if bytes == b"abc123"
    ));
    assert!(matches!(
        sess.read_blob_at_tree(snap.tree_oid, "sub/[glob]*.txt").unwrap(),
        PathBlobLookup::Blob { bytes, .. } if bytes == b"literal"
    ));
    assert!(sess
        .read_blob_at_tree(snap.tree_oid, "../escape")
        .is_err());
    assert!(matches!(
        sess.read_blob_at_tree(snap.tree_oid, "sub").unwrap(),
        PathBlobLookup::NotABlob {
            object_type: "tree",
            ..
        }
    ));
    assert!(matches!(
        sess.read_blob_at_tree(snap.tree_oid, "missing.txt").unwrap(),
        PathBlobLookup::NotFound
    ));
    assert!(matches!(
        sess.read_blob_at_tree(snap.tree_oid, "policy.json").unwrap(),
        PathBlobLookup::Symlink { mode_octal, .. } if mode_octal == "120000"
    ));
}

#[cfg(feature = "gitoxide")]
#[test]
fn diff_tree_parity() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    write_file(repo, "keep.txt", "same\n", 0o644);
    write_file(repo, "mod.txt", "v1\n", 0o644);
    write_file(repo, "del.txt", "gone\n", 0o644);
    write_file(
        repo,
        "old.txt",
        "this is unique rename content\nline2\nline3\n",
        0o644,
    );
    write_file(repo, "typechg", "was file\n", 0o644);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "base"]);
    let base_hex = run_git(repo, &["rev-parse", "HEAD"]);

    write_file(repo, "mod.txt", "v2\n", 0o644);
    write_file(repo, "add.txt", "new\n", 0o644);
    fs::remove_file(repo.join("del.txt")).unwrap();
    fs::rename(repo.join("old.txt"), repo.join("new.txt")).unwrap();
    fs::remove_file(repo.join("typechg")).unwrap();
    symlink("keep.txt", repo.join("typechg")).unwrap();
    run_git(repo, &["add", "-A"]);
    run_git(repo, &["commit", "-m", "cand"]);
    let cand_hex = run_git(repo, &["rev-parse", "HEAD"]);

    let sess = GitSession::open(repo).unwrap();
    let pair = sess.open_snapshot(&base_hex, &cand_hex).unwrap();

    let same = sess
        .diff_trees(
            pair.base.tree_oid,
            pair.base.tree_oid,
            DiffBackendPolicy::Auto,
        )
        .unwrap();
    assert!(same.entries.is_empty());

    let report = sess
        .diff_trees(
            pair.base.tree_oid,
            pair.candidate.tree_oid,
            DiffBackendPolicy::Auto,
        )
        .unwrap();
    let by_key: BTreeMap<Vec<u8>, _> = report
        .entries
        .iter()
        .map(|d| {
            let k = if d.new_path.is_empty() {
                d.old_path.clone()
            } else {
                d.new_path.clone()
            };
            (k, d)
        })
        .collect();

    assert_eq!(by_key[b"add.txt".as_slice()].status, "A");
    assert_eq!(by_key[b"mod.txt".as_slice()].status, "M");
    assert_eq!(by_key[b"del.txt".as_slice()].status, "D");
    assert_eq!(by_key[b"del.txt".as_slice()].old_path, b"del.txt");
    assert_eq!(by_key[b"new.txt".as_slice()].status, "R");
    assert_eq!(by_key[b"new.txt".as_slice()].old_path, b"old.txt");
    let tc = by_key[b"typechg".as_slice()];
    assert_eq!(tc.status, "T");
    assert_eq!(tc.new_mode, "120000");
    assert_eq!(tc.symlink_target, b"keep.txt");
}

#[cfg(feature = "gitoxide")]
#[test]
fn materialize_isolated_checkout_and_rejections() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);
    write_file(&repo, "src/main.go", "package main\n", 0o644);
    write_file(&repo, "scripts/run.sh", "#!/bin/sh\n", 0o755);
    // Prove .gitattributes export-ignore is bypassed.
    write_file(&repo, ".gitattributes", "src/main.go export-ignore\n", 0o644);
    symlink("../src/main.go", repo.join("scripts/link.go")).unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "clean"]);
    let clean = Oid::from_hex(&run_git(&repo, &["rev-parse", "HEAD"])).unwrap();

    let sess = GitSession::open(&repo).unwrap();
    let dest = tmp.path().join("out");
    sess.materialize_isolated_checkout(clean, &dest).unwrap();

    assert_eq!(
        fs::read_to_string(dest.join("src/main.go")).unwrap(),
        "package main\n"
    );
    let mode = fs::metadata(dest.join("scripts/run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(mode & 0o100, 0, "exec bit lost");
    assert_eq!(
        fs::read_link(dest.join("scripts/link.go")).unwrap(),
        Path::new("../src/main.go")
    );

    // Refuse non-empty dest_dir.
    assert!(sess.materialize_isolated_checkout(clean, &dest).is_err());

    // Refuse file dest_dir.
    let file_dest = tmp.path().join("not_a_dir");
    fs::write(&file_dest, "x").unwrap();
    assert!(sess.materialize_isolated_checkout(clean, &file_dest).is_err());

    // Escaping relative symlink.
    symlink("../../etc/passwd", repo.join("scripts/escape")).unwrap();
    run_git(&repo, &["add", "scripts/escape"]);
    run_git(&repo, &["commit", "-m", "escape symlink"]);
    let esc = Oid::from_hex(&run_git(&repo, &["rev-parse", "HEAD"])).unwrap();
    let esc_dest = tmp.path().join("esc");
    assert!(matches!(
        sess.materialize_isolated_checkout(esc, &esc_dest),
        Err(GitError::PathViolation(_))
    ));
    assert!(!esc_dest.join("src/main.go").exists(), "must fail before writing");

    // Case-folding collision via raw mktree.
    let blob_oid = run_git_stdin(&repo, b"x", &["hash-object", "-w", "--stdin"]);
    let case_tree = run_git_stdin(
        &repo,
        format!("100644 blob {blob_oid}\tFoo.txt\n100644 blob {blob_oid}\tfoo.txt\n").as_bytes(),
        &["mktree"],
    );
    let case_commit = Oid::from_hex(&run_git(
        &repo,
        &["commit-tree", &case_tree, "-m", "case collision"],
    ))
    .unwrap();
    assert!(matches!(
        sess.materialize_isolated_checkout(case_commit, tmp.path().join("case")),
        Err(GitError::PathViolation(_))
    ));

    // Unicode NFC vs NFD collision via raw mktree.
    let nfc = "caf\u{00e9}.txt";
    let nfd = "cafe\u{0301}.txt";
    let uni_tree = run_git_stdin(
        &repo,
        format!("100644 blob {blob_oid}\t{nfc}\n100644 blob {blob_oid}\t{nfd}\n").as_bytes(),
        &["mktree"],
    );
    let uni_commit = Oid::from_hex(&run_git(
        &repo,
        &["commit-tree", &uni_tree, "-m", "unicode collision"],
    ))
    .unwrap();
    assert!(matches!(
        sess.materialize_isolated_checkout(uni_commit, tmp.path().join("uni")),
        Err(GitError::PathViolation(_))
    ));
}

#[cfg(feature = "gitoxide")]
#[test]
fn chained_symlink_escape_and_cycle_rejected_p008() {
    let tmp = TempDir::new().unwrap();

    // Exact Neon exploit: dir/rootlink -> .. and escape -> dir/rootlink/../..
    let r1 = tmp.path().join("r1");
    fs::create_dir_all(r1.join("dir")).unwrap();
    init_repo(&r1);
    write_file(&r1, "src/ok.txt", "ok\n", 0o644);
    symlink("..", r1.join("dir/rootlink")).unwrap();
    symlink("dir/rootlink/../..", r1.join("escape")).unwrap();
    run_git(&r1, &["add", "."]);
    run_git(&r1, &["commit", "-m", "chained escape"]);
    let c1 = Oid::from_hex(&run_git(&r1, &["rev-parse", "HEAD"])).unwrap();
    let s1 = GitSession::open(&r1).unwrap();
    assert!(matches!(
        s1.materialize_isolated_checkout(c1, tmp.path().join("out1")),
        Err(GitError::PathViolation(_))
    ));

    // Multi-hop chain escape: a/l1 -> ../b/l2, b/l2 -> .., escape2 -> a/l1/../..
    let r2 = tmp.path().join("r2");
    fs::create_dir_all(r2.join("a")).unwrap();
    fs::create_dir_all(r2.join("b")).unwrap();
    init_repo(&r2);
    symlink("../b/l2", r2.join("a/l1")).unwrap();
    symlink("..", r2.join("b/l2")).unwrap();
    symlink("a/l1/../..", r2.join("escape2")).unwrap();
    run_git(&r2, &["add", "."]);
    run_git(&r2, &["commit", "-m", "multi-hop escape"]);
    let c2 = Oid::from_hex(&run_git(&r2, &["rev-parse", "HEAD"])).unwrap();
    let s2 = GitSession::open(&r2).unwrap();
    assert!(matches!(
        s2.materialize_isolated_checkout(c2, tmp.path().join("out2")),
        Err(GitError::PathViolation(_))
    ));

    // Cycle: loop1 <-> loop2
    let r3 = tmp.path().join("r3");
    fs::create_dir_all(&r3).unwrap();
    init_repo(&r3);
    symlink("loop2", r3.join("loop1")).unwrap();
    symlink("loop1", r3.join("loop2")).unwrap();
    run_git(&r3, &["add", "."]);
    run_git(&r3, &["commit", "-m", "cycle"]);
    let c3 = Oid::from_hex(&run_git(&r3, &["rev-parse", "HEAD"])).unwrap();
    let s3 = GitSession::open(&r3).unwrap();
    assert!(matches!(
        s3.materialize_isolated_checkout(c3, tmp.path().join("out3")),
        Err(GitError::PathViolation(_))
    ));

    // Valid internal chained symlink + dangling internal symlink MUST succeed.
    let r4 = tmp.path().join("r4");
    fs::create_dir_all(r4.join("b")).unwrap();
    fs::create_dir_all(r4.join("c")).unwrap();
    init_repo(&r4);
    write_file(&r4, "a/real.txt", "real\n", 0o644);
    symlink("../a/real.txt", r4.join("b/l1")).unwrap();
    symlink("../b/l1", r4.join("c/l2")).unwrap();
    symlink("a/does-not-exist.txt", r4.join("dangling")).unwrap();
    run_git(&r4, &["add", "."]);
    run_git(&r4, &["commit", "-m", "valid chain"]);
    let c4 = Oid::from_hex(&run_git(&r4, &["rev-parse", "HEAD"])).unwrap();
    let s4 = GitSession::open(&r4).unwrap();
    let out4 = tmp.path().join("out4");
    s4.materialize_isolated_checkout(c4, &out4).unwrap();
    assert_eq!(fs::read_to_string(out4.join("c/l2")).unwrap(), "real\n");
    assert_eq!(
        fs::read_link(out4.join("dangling")).unwrap(),
        Path::new("a/does-not-exist.txt")
    );
}

#[cfg(feature = "gitoxide")]
#[test]
fn materialize_rejects_submodule_and_lfs_p125() {
    let tmp = TempDir::new().unwrap();

    // Submodule
    let r_sub = tmp.path().join("sub");
    fs::create_dir_all(&r_sub).unwrap();
    init_repo(&r_sub);
    write_file(&r_sub, "main.go", "package main\n", 0o644);
    run_git(&r_sub, &["add", "main.go"]);
    run_git(&r_sub, &["commit", "-m", "base"]);
    let base = run_git(&r_sub, &["rev-parse", "HEAD"]);
    run_git(
        &r_sub,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{base},submod"),
        ],
    );
    run_git(&r_sub, &["commit", "-m", "add submodule"]);
    let sub_commit = Oid::from_hex(&run_git(&r_sub, &["rev-parse", "HEAD"])).unwrap();
    let s_sub = GitSession::open(&r_sub).unwrap();
    assert!(matches!(
        s_sub.materialize_isolated_checkout(sub_commit, tmp.path().join("sub_out")),
        Err(GitError::SubmoduleRejected(_))
    ));

    // LFS pointer
    let r_lfs = tmp.path().join("lfs");
    fs::create_dir_all(&r_lfs).unwrap();
    init_repo(&r_lfs);
    let lfs_ptr = "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n";
    assert!(is_lfs_pointer(lfs_ptr.as_bytes()));
    assert!(!is_lfs_pointer(b"not an lfs pointer"));
    write_file(&r_lfs, "weights.bin", lfs_ptr, 0o644);
    run_git(&r_lfs, &["add", "."]);
    run_git(&r_lfs, &["commit", "-m", "lfs"]);
    let lfs_commit = Oid::from_hex(&run_git(&r_lfs, &["rev-parse", "HEAD"])).unwrap();
    let s_lfs = GitSession::open(&r_lfs).unwrap();
    assert!(matches!(
        s_lfs.materialize_isolated_checkout(lfs_commit, tmp.path().join("lfs_out")),
        Err(GitError::PolicyViolation(_))
    ));
}

#[cfg(feature = "gitoxide")]
#[test]
fn trailing_dot_space_collision_dir_collision_and_invalid_utf8_p201() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);
    write_file(&repo, "init.txt", "x", 0o644);
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "init"]);
    let blob_oid = run_git_stdin(&repo, b"x", &["hash-object", "-w", "--stdin"]);
    let sess = GitSession::open(&repo).unwrap();

    // Windows trailing dot collision: go.mod vs go.mod.
    let dot_tree = run_git_stdin(
        &repo,
        format!("100644 blob {blob_oid}\tgo.mod\n100644 blob {blob_oid}\tgo.mod.\n").as_bytes(),
        &["mktree"],
    );
    let dot_commit = Oid::from_hex(&run_git(
        &repo,
        &["commit-tree", &dot_tree, "-m", "dot collision"],
    ))
    .unwrap();
    assert!(matches!(
        sess.materialize_isolated_checkout(dot_commit, tmp.path().join("dot")),
        Err(GitError::PathViolation(_))
    ));

    // Windows trailing space collision: go.mod vs "go.mod "
    let space_tree = run_git_stdin(
        &repo,
        format!("100644 blob {blob_oid}\tgo.mod\n100644 blob {blob_oid}\tgo.mod \n").as_bytes(),
        &["mktree"],
    );
    let space_commit = Oid::from_hex(&run_git(
        &repo,
        &["commit-tree", &space_tree, "-m", "space collision"],
    ))
    .unwrap();
    assert!(matches!(
        sess.materialize_isolated_checkout(space_commit, tmp.path().join("space")),
        Err(GitError::PathViolation(_))
    ));

    // Invalid UTF-8 path rejected.
    let mut bad_entry = format!("100644 blob {blob_oid}\tbad").into_bytes();
    bad_entry.push(0xff);
    bad_entry.push(b'\n');
    let bad_tree = run_git_stdin(&repo, &bad_entry, &["mktree"]);
    let bad_commit = Oid::from_hex(&run_git(
        &repo,
        &["commit-tree", &bad_tree, "-m", "bad utf8"],
    ))
    .unwrap();
    assert!(matches!(
        sess.materialize_isolated_checkout(bad_commit, tmp.path().join("utf8")),
        Err(GitError::PathViolation(_))
    ));

    // Directory case collision: Dir/a.txt vs dir/b.txt
    let sub_a = run_git_stdin(
        &repo,
        format!("100644 blob {blob_oid}\ta.txt\n").as_bytes(),
        &["mktree"],
    );
    let sub_b = run_git_stdin(
        &repo,
        format!("100644 blob {blob_oid}\tb.txt\n").as_bytes(),
        &["mktree"],
    );
    let dir_tree = run_git_stdin(
        &repo,
        format!("040000 tree {sub_a}\tDir\n040000 tree {sub_b}\tdir\n").as_bytes(),
        &["mktree"],
    );
    let dir_commit = Oid::from_hex(&run_git(
        &repo,
        &["commit-tree", &dir_tree, "-m", "dir collision"],
    ))
    .unwrap();
    assert!(matches!(
        sess.materialize_isolated_checkout(dir_commit, tmp.path().join("dircol")),
        Err(GitError::PathViolation(_))
    ));
}

#[cfg(all(feature = "gitoxide", feature = "plumbing-write"))]
#[test]
fn conditional_update_ref_parity() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    write_file(repo, "f", "1", 0o644);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "c1"]);
    let c1 = Oid::from_hex(&run_git(repo, &["rev-parse", "HEAD"])).unwrap();

    write_file(repo, "f", "2", 0o644);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "c2"]);
    let c2 = Oid::from_hex(&run_git(repo, &["rev-parse", "HEAD"])).unwrap();

    let sess = GitSession::open(repo).unwrap();
    let r = "refs/heads/oath-target";

    // Invalid ref names rejected.
    assert!(matches!(
        sess.conditional_update_ref("main", c1, None),
        Err(GitError::InvalidRefName(_))
    ));
    assert!(matches!(
        sess.conditional_update_ref("refs/heads/bad..name", c1, None),
        Err(GitError::InvalidRefName(_))
    ));
    assert!(matches!(
        sess.conditional_update_ref("refs/heads/foo.lock", c1, None),
        Err(GitError::InvalidRefName(_))
    ));

    // Create succeeds with explicit zero OID (None).
    sess.conditional_update_ref(r, c1, None).unwrap();

    // Creating again with None MUST fail with RefStale!
    assert!(matches!(
        sess.conditional_update_ref(r, c2, None),
        Err(GitError::RefStale { .. })
    ));

    // Updating with wrong old OID MUST fail with RefStale!
    assert!(matches!(
        sess.conditional_update_ref(r, c2, Some(c2)),
        Err(GitError::RefStale { .. })
    ));

    // Updating with correct old OID succeeds!
    sess.conditional_update_ref(r, c2, Some(c1)).unwrap();
    assert_eq!(sess.resolve_rev_cli(r).unwrap(), c2);
}

#[cfg(feature = "gitoxide")]
#[test]
fn probe_capabilities_parity() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    init_repo(repo);
    write_file(repo, "f", "1", 0o644);
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "c1"]);
    let c1_hex = run_git(repo, &["rev-parse", "HEAD"]);

    let sess = GitSession::open(repo).unwrap();
    let probe = sess.probe_capabilities("refs/heads/main").unwrap();
    assert!(probe.git_meets_minimum, "got {}", probe.git_version);
    assert!(probe.supports_merge_tree);
    assert!(probe.supports_atomic_push);
    assert_eq!(probe.base_commit.as_deref(), Some(c1_hex.as_str()));
    assert!(!probe.sole_parent_enforceable);
    assert!(probe
        .competing_write_paths
        .iter()
        .any(|p| p == "direct_ref:refs/heads/main"));
    assert!(!probe.blockers.is_empty());
    assert!(probe
        .blockers
        .iter()
        .any(|b| b.contains("ModeObserve (B1)")));

    let missing_probe = sess.probe_capabilities("refs/heads/nope").unwrap();
    assert!(missing_probe.base_commit.is_none());
    assert!(missing_probe
        .blockers
        .iter()
        .any(|b| b.contains("could not be resolved")));
}

#[test]
fn collisions_and_ref_validation_unit_parity() {
    assert!(is_escaping_rel_path(""));
    assert!(is_escaping_rel_path("/abs"));
    assert!(is_escaping_rel_path("\\unc"));
    assert!(is_escaping_rel_path("a\\b"));
    assert!(is_escaping_rel_path("C:/win"));
    assert!(is_escaping_rel_path("a/../b"));
    assert!(is_escaping_rel_path("a/./b"));
    assert!(is_escaping_rel_path("a//b"));
    assert!(is_escaping_rel_path("a\0b"));
    assert!(!is_escaping_rel_path("src/main.rs"));
    assert!(is_escaping_rel_path_bytes(b"bad\xffname"));
    assert!(!is_escaping_rel_path_bytes(b"ok/file.txt"));

    assert!(is_escaping_symlink_target("a/link", ""));
    assert!(is_escaping_symlink_target("a/link", "/etc/passwd"));
    assert!(is_escaping_symlink_target("a/link", "../../etc/passwd"));
    assert!(is_escaping_symlink_target("a/link", "C:foo"));
    assert!(is_escaping_symlink_target("a/link", "x\\y"));
    assert!(!is_escaping_symlink_target("a/link", "../b/file.txt"));

    assert_eq!(canonical_collision_key("Foo.txt"), canonical_collision_key("foo.txt"));
    assert_eq!(canonical_collision_key("go.mod."), canonical_collision_key("go.mod "));
    assert_eq!(
        canonical_collision_key("caf\u{00e9}.txt"),
        canonical_collision_key("cafe\u{0301}.txt")
    );
    assert_eq!(canonical_collision_key("Straße"), canonical_collision_key("STRASSE"));
    assert_eq!(canonical_collision_key("ς"), canonical_collision_key("Σ"));
    // Angstrom sign U+212B -> A + ring above == a + ring above
    assert_eq!(
        canonical_collision_key("\u{212B}"),
        canonical_collision_key("a\u{030A}")
    );
    // Hangul NFC vs NFD
    assert_eq!(
        canonical_collision_key("\u{AC00}"),
        canonical_collision_key("\u{1100}\u{1161}")
    );

    assert!(is_valid_git_ref_name("refs/heads/main"));
    assert!(is_valid_git_ref_name("refs/oath/ledger-1"));
    assert!(!is_valid_git_ref_name("single"));
    assert!(!is_valid_git_ref_name(""));
    assert!(!is_valid_git_ref_name("/refs/heads/a"));
    assert!(!is_valid_git_ref_name("refs/heads/a/"));
    assert!(!is_valid_git_ref_name("refs/heads/a."));
    assert!(!is_valid_git_ref_name("refs/heads/.hidden"));
    assert!(!is_valid_git_ref_name("refs/heads/a..b"));
    assert!(!is_valid_git_ref_name("refs/heads/a@{0}"));
    assert!(!is_valid_git_ref_name("refs/heads/a.LOCK"));
    assert!(!is_valid_git_ref_name("refs/heads/a b"));
    assert!(!is_valid_git_ref_name("refs/heads/a~1"));

    // Hop limit (> 40 hops) rejected.
    let mut chain = BTreeMap::new();
    for i in 0..=MAX_SYMLINK_HOPS + 1 {
        chain.insert(format!("l{i}"), format!("l{}", i + 1));
    }
    assert!(validate_symlink_tree(&chain).is_err());

    // Component-wise path containment prevents prefix spoofing.
    assert!(is_path_within_root(Path::new("/tmp/out"), Path::new("/tmp/out")));
    assert!(is_path_within_root(
        Path::new("/tmp/out"),
        Path::new("/tmp/out/a/b")
    ));
    assert!(!is_path_within_root(
        Path::new("/tmp/out"),
        Path::new("/tmp/out2/a")
    ));

    // Direct smoke check of run_hardened_git.
    let tmp = TempDir::new().unwrap();
    init_repo(tmp.path());
    let out = run_hardened_git(&tmp.path().join(".git"), None, false, &["--version"]).unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("git version "));
}
