//! Canonical source manifest and tree content identity reproduction (M2 / PR 3),
//! matching `internal/gitplumb/gitplumb.go` (`BuildSourceManifest`,
//! `ComputeSourceManifestDigest`, `ComputeTreeContentDigest`) byte for byte.

use crate::jcs::{canonical_json_and_sha256, sha256_hex};
use crate::types::{
    GateStatus, OathError, SourceManifest, SourceManifestEntry, REASON_POLICY_VIOLATION,
    REASON_PROHIBITED_CONTROL_MUTATION, SCHEMA_VERSION_SOURCE_MANIFEST,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use git_core::{CommitSnapshot, GitSession};
use serde::Serialize;
use std::collections::HashMap;

const LFS_HEADER_LINE: &str = "version https://git-lfs.github.com/spec/v1";

/// Complete manifest output including canonical bytes and both distinct digests:
/// - `manifest_digest` commits to `commit_oid` (R45: distinct commits with identical trees differ)
/// - `tree_content_digest` omits `commit_oid` (R44: persistent failure identity)
#[derive(Debug, Clone)]
pub struct BuiltManifest {
    pub manifest: SourceManifest,
    pub manifest_canonical_bytes: Vec<u8>,
    pub manifest_digest: String,
    pub tree_content_canonical_bytes: Vec<u8>,
    pub tree_content_digest: String,
    /// Raw symlink target bytes keyed by raw tree path bytes (already read from Gitoxide).
    pub symlink_targets: HashMap<Vec<u8>, Vec<u8>>,
}

/// Checks whether raw blob bytes form a Git LFS pointer (exact match with Go `isLFSPointer`).
pub fn is_lfs_pointer(data: &[u8]) -> bool {
    if data.is_empty() || data.len() > 4096 {
        return false;
    }
    let s = String::from_utf8_lossy(data);
    let normalized = s.replace("\r\n", "\n");
    let mut lines = normalized.split('\n');
    let Some(first) = lines.next() else {
        return false;
    };
    if first != LFS_HEADER_LINE {
        return false;
    }
    lines.any(|line| line.starts_with("oid sha256:"))
}

/// Builds the complete canonical source manifest for `commit` using Gitoxide only
/// (zero subprocesses, zero worktree reads, never dereferences symlinks).
pub fn build_source_manifest(
    session: &GitSession,
    commit: &CommitSnapshot,
    allow_submodules: bool,
    allow_lfs: bool,
) -> Result<BuiltManifest, OathError> {
    let walked = session.walk_tree(commit.tree_oid)?;
    let mut entries = Vec::with_capacity(walked.entries.len());
    let mut symlink_targets = HashMap::new();

    for ent in &walked.entries {
        let path_b64 = BASE64_STANDARD.encode(&ent.path);
        let oid_hex = ent.oid.to_hex_string();

        match ent.mode_octal.as_str() {
            "160000" => {
                if !allow_submodules {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_PROHIBITED_CONTROL_MUTATION,
                        format!(
                            "disallowed submodule entry {:?} ({oid_hex})",
                            String::from_utf8_lossy(&ent.path)
                        ),
                        false,
                    ));
                }
                entries.push(SourceManifestEntry {
                    path_base64: path_b64,
                    git_mode: ent.mode_octal.clone(),
                    object_type: ent.object_type.to_string(),
                    sha256: sha256_hex(oid_hex.as_bytes()),
                    submodule_oid: oid_hex,
                    lfs_pointer: false,
                });
            }
            "120000" => {
                if ent.object_type != "blob" {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        crate::types::REASON_INFRA_FAULT,
                        format!(
                            "symlink {:?} has unexpected object type {}",
                            String::from_utf8_lossy(&ent.path),
                            ent.object_type
                        ),
                        false,
                    ));
                }
                let raw_target = walked.blobs.get(&ent.oid).ok_or_else(|| {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        crate::types::REASON_INFRA_FAULT,
                        format!("missing symlink blob {oid_hex}"),
                        false,
                    )
                })?;
                symlink_targets.insert(ent.path.clone(), raw_target.as_ref().to_vec());
                // Hash raw symlink target bytes directly without dereferencing.
                entries.push(SourceManifestEntry {
                    path_base64: path_b64,
                    git_mode: ent.mode_octal.clone(),
                    object_type: ent.object_type.to_string(),
                    sha256: sha256_hex(raw_target.as_ref()),
                    submodule_oid: String::new(),
                    lfs_pointer: false,
                });
            }
            "100644" | "100755" => {
                if ent.object_type != "blob" {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        crate::types::REASON_INFRA_FAULT,
                        format!(
                            "file {:?} has unexpected object type {}",
                            String::from_utf8_lossy(&ent.path),
                            ent.object_type
                        ),
                        false,
                    ));
                }
                let raw_blob = walked.blobs.get(&ent.oid).ok_or_else(|| {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        crate::types::REASON_INFRA_FAULT,
                        format!("missing blob {oid_hex}"),
                        false,
                    )
                })?;
                let lfs = is_lfs_pointer(raw_blob.as_ref());
                if lfs && !allow_lfs {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        format!(
                            "disallowed Git LFS pointer {:?}",
                            String::from_utf8_lossy(&ent.path)
                        ),
                        false,
                    ));
                }
                entries.push(SourceManifestEntry {
                    path_base64: path_b64,
                    git_mode: ent.mode_octal.clone(),
                    object_type: ent.object_type.to_string(),
                    sha256: sha256_hex(raw_blob.as_ref()),
                    submodule_oid: String::new(),
                    lfs_pointer: lfs,
                });
            }
            other => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "unsupported git mode {other} for {:?}",
                        String::from_utf8_lossy(&ent.path)
                    ),
                    false,
                ));
            }
        }
    }

    let mut manifest = SourceManifest {
        schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
        commit_oid: commit.commit_oid.to_hex_string(),
        tree_oid: commit.tree_oid.to_hex_string(),
        entries,
        digest: String::new(),
    };

    let (manifest_canonical_bytes, manifest_digest) = compute_source_manifest_canonical(&manifest)?;
    let (tree_content_canonical_bytes, tree_content_digest) =
        compute_tree_content_canonical(&manifest)?;
    manifest.digest = manifest_digest.clone();

    Ok(BuiltManifest {
        manifest,
        manifest_canonical_bytes,
        manifest_digest,
        tree_content_canonical_bytes,
        tree_content_digest,
        symlink_targets,
    })
}

#[derive(Serialize)]
struct CanonicalManifest<'a> {
    commit_oid: &'a str,
    entries: &'a [SourceManifestEntry],
    schema_version: &'a str,
    tree_oid: &'a str,
}

#[derive(Serialize)]
struct CanonicalTreeContent<'a> {
    entries: &'a [SourceManifestEntry],
    schema_version: &'a str,
    tree_oid: &'a str,
}

/// Computes canonical RFC 8785 bytes and SHA-256 hex digest over
/// `{commit_oid, entries, schema_version, tree_oid}`.
pub fn compute_source_manifest_canonical(m: &SourceManifest) -> Result<(Vec<u8>, String), OathError> {
    let cm = CanonicalManifest {
        commit_oid: &m.commit_oid,
        entries: &m.entries,
        schema_version: &m.schema_version,
        tree_oid: &m.tree_oid,
    };
    canonical_json_and_sha256(&cm)
}

/// Computes commit-SHA-independent canonical RFC 8785 bytes and SHA-256 hex digest
/// over `{entries, schema_version, tree_oid}` (omitting `commit_oid`).
pub fn compute_tree_content_canonical(m: &SourceManifest) -> Result<(Vec<u8>, String), OathError> {
    let ct = CanonicalTreeContent {
        entries: &m.entries,
        schema_version: &m.schema_version,
        tree_oid: &m.tree_oid,
    };
    canonical_json_and_sha256(&ct)
}

#[cfg(test)]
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
    fn identical_trees_have_distinct_manifest_digest_and_same_tree_content_digest() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        run_git(repo, &["init", "-b", "main"]);
        fs::write(repo.join("a.txt"), "hello\n").unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "c1"]);
        let c1 = run_git(repo, &["rev-parse", "HEAD"]);
        run_git(repo, &["commit", "--allow-empty", "-m", "c2"]);
        let c2 = run_git(repo, &["rev-parse", "HEAD"]);
        assert_ne!(c1, c2);

        let sess = GitSession::open(repo).unwrap();
        let pair = sess.open_snapshot(&c1, &c2).unwrap();
        assert_eq!(pair.base.tree_oid, pair.candidate.tree_oid);

        let m1 = build_source_manifest(&sess, &pair.base, false, false).unwrap();
        let m2 = build_source_manifest(&sess, &pair.candidate, false, false).unwrap();

        assert_ne!(m1.manifest_digest, m2.manifest_digest);
        assert_ne!(m1.manifest_canonical_bytes, m2.manifest_canonical_bytes);
        assert_eq!(m1.tree_content_digest, m2.tree_content_digest);
        assert_eq!(m1.tree_content_canonical_bytes, m2.tree_content_canonical_bytes);
    }

    #[test]
    fn mode_and_symlink_changes_affect_manifest_and_tree_content_digests() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        run_git(repo, &["init", "-b", "main"]);
        fs::write(repo.join("script.sh"), "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("script.sh", repo.join("link")).unwrap();
        }
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "base"]);
        let c1 = run_git(repo, &["rev-parse", "HEAD"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(repo.join("script.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "chmod +x"]);
        let c2 = run_git(repo, &["rev-parse", "HEAD"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::remove_file(repo.join("link")).unwrap();
            symlink("./script.sh", repo.join("link")).unwrap();
        }
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "change symlink target byte"]);
        let c3 = run_git(repo, &["rev-parse", "HEAD"]);

        let sess = GitSession::open(repo).unwrap();
        let s1 = sess.open_commit(git_core::Oid::from_hex(&c1).unwrap()).unwrap();
        let s2 = sess.open_commit(git_core::Oid::from_hex(&c2).unwrap()).unwrap();
        let s3 = sess.open_commit(git_core::Oid::from_hex(&c3).unwrap()).unwrap();

        let m1 = build_source_manifest(&sess, &s1, false, false).unwrap();
        let m2 = build_source_manifest(&sess, &s2, false, false).unwrap();
        let m3 = build_source_manifest(&sess, &s3, false, false).unwrap();

        assert_ne!(m1.manifest_digest, m2.manifest_digest);
        assert_ne!(m1.tree_content_digest, m2.tree_content_digest);
        assert_ne!(m2.manifest_digest, m3.manifest_digest);
        assert_ne!(m2.tree_content_digest, m3.tree_content_digest);
    }

    #[test]
    fn enforces_lfs_and_submodule_policy_rules() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        run_git(repo, &["init", "-b", "main"]);
        let lfs = b"version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 10\n";
        fs::write(repo.join("data.bin"), lfs).unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "lfs"]);
        let c_lfs = run_git(repo, &["rev-parse", "HEAD"]);

        let sess = GitSession::open(repo).unwrap();
        let snap = sess.open_commit(git_core::Oid::from_hex(&c_lfs).unwrap()).unwrap();
        assert!(build_source_manifest(&sess, &snap, false, false).is_err());
        let allowed = build_source_manifest(&sess, &snap, false, true).unwrap();
        assert!(allowed.manifest.entries[0].lfs_pointer);
    }

    #[test]
    fn matches_go_reference_canonical_bytes_and_digests_on_corpus() {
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
            let Some(m_val) = internal.get("manifest").filter(|v| !v.is_null()) else {
                continue;
            };
            let manifest: SourceManifest = serde_json::from_value(m_val.clone()).unwrap();
            let (mc_bytes, m_digest) = compute_source_manifest_canonical(&manifest).unwrap();
            let (tc_bytes, t_digest) = compute_tree_content_canonical(&manifest).unwrap();

            assert_eq!(
                m_digest,
                internal["manifest_digest"].as_str().unwrap(),
                "manifest_digest mismatch on {}",
                entry["name"]
            );
            assert_eq!(
                BASE64_STANDARD.encode(&mc_bytes),
                internal["manifest_canonical_base64"].as_str().unwrap(),
                "manifest_canonical_base64 mismatch on {}",
                entry["name"]
            );
            assert_eq!(
                t_digest,
                internal["tree_content_digest"].as_str().unwrap(),
                "tree_content_digest mismatch on {}",
                entry["name"]
            );
            assert_eq!(
                BASE64_STANDARD.encode(&tc_bytes),
                internal["tree_content_canonical_base64"].as_str().unwrap(),
                "tree_content_canonical_base64 mismatch on {}",
                entry["name"]
            );
            checked += 1;
        }
        assert!(checked >= 23, "expected >= 23 manifest fixtures checked, got {checked}");
    }
}
