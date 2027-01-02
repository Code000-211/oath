//! Physical cache isolation validation and partition registry (P1-08, R62).

use oath_core::types::{
    GateStatus, IsolationTier, OathError, REASON_CACHE_ISOLATION_VIOLATION,
};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

const MAX_TIER3_WALK_ENTRIES: usize = 10_000;

/// Enforces physical cache separation per `(tier, trust_domain)`, rejects local user cache
/// paths in CI, resolves symlinks along the longest existing ancestor before checking both
/// lexical and real paths, rejects group/world-writable existing directories, enforces
/// cold/empty or fully immutable read-only trees in Tier 3, and ensures `--no-cache` never
/// reuses an existing populated build cache (P1-08, R62).
pub fn validate_cache_config(
    tier: IsolationTier,
    trust_domain: &str,
    build_cache_dir: &str,
    ci_mode: bool,
    no_cache: bool,
) -> Result<(), OathError> {
    if build_cache_dir.is_empty() {
        return Ok(());
    }

    let raw_path = Path::new(build_cache_dir);
    if !raw_path.is_absolute() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!("build cache directory {build_cache_dir:?} must be an absolute path"),
            false,
        ));
    }

    let clean_dir = clean_path(raw_path);
    if trust_domain.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            "trust domain must be specified when using a persistent build cache directory",
            false,
        ));
    }
    if trust_domain.contains('/') || trust_domain.contains('\\') || trust_domain.contains("..") {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!("invalid trust domain identifier {trust_domain:?}"),
            false,
        ));
    }

    let resolved_dir = resolve_longest_existing_path(&clean_dir)?;

    if ci_mode {
        if is_local_user_cache_path(&clean_dir) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "local user cache path {} is forbidden in CI mode",
                    clean_dir.display()
                ),
                false,
            ));
        }
        if is_local_user_cache_path(&resolved_dir) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "cache symlink target {} resolves to forbidden local user cache path in CI mode",
                    resolved_dir.display()
                ),
                false,
            ));
        }
    }

    validate_tier_and_domain_partition(&clean_dir, tier, trust_domain)?;
    if resolved_dir != clean_dir {
        validate_tier_and_domain_partition(&resolved_dir, tier, trust_domain)?;
    }

    match fs::metadata(&clean_dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!("cache path {} is not a directory", clean_dir.display()),
                    false,
                ));
            }
            let perm = meta.permissions().mode() & 0o777;
            if perm & 0o022 != 0 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "cache directory {} has insecure writable permissions {perm:04o} (group/world write forbidden)",
                        clean_dir.display()
                    ),
                    false,
                ));
            }
            if tier == IsolationTier::Tier3 || no_cache {
                let mut entries = fs::read_dir(&clean_dir).map_err(|e| {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!("cannot inspect cache directory {}: {e}", clean_dir.display()),
                        false,
                    )
                })?;
                if entries.next().is_some() {
                    if no_cache {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_CACHE_ISOLATION_VIOLATION,
                            format!(
                                "--no-cache requires a cold/empty cache directory, but {} is non-empty",
                                clean_dir.display()
                            ),
                            false,
                        ));
                    }
                    if tier == IsolationTier::Tier3 {
                        verify_tier3_immutable_tree(&resolved_dir, &meta)?;
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!("cannot stat cache directory {}: {e}", clean_dir.display()),
                false,
            ));
        }
    }

    Ok(())
}

/// Reports whether `-count=1` must be injected into a Go test command (R62).
pub fn should_force_count_one(tier: IsolationTier, no_cache: bool, protected: bool) -> bool {
    no_cache || protected || tier >= IsolationTier::Tier2
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheOwner {
    tier: IsolationTier,
    trust_domain: String,
}

/// Verifies that distinct `(tier, trust_domain)` pairs never share overlapping
/// physical cache directories.
#[derive(Debug, Default)]
pub struct CachePartitionRegistry {
    dirs: Mutex<HashMap<PathBuf, CacheOwner>>,
}

impl CachePartitionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and records ownership of `dir` for `(tier, trust_domain)`.
    pub fn register(
        &self,
        tier: IsolationTier,
        trust_domain: &str,
        dir: &str,
        ci_mode: bool,
        no_cache: bool,
    ) -> Result<(), OathError> {
        validate_cache_config(tier, trust_domain, dir, ci_mode, no_cache)?;
        if dir.is_empty() {
            return Ok(());
        }
        let clean = resolve_longest_existing_path(&clean_path(Path::new(dir)))?;

        let mut dirs = self.dirs.lock().map_err(|_| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_CACHE_ISOLATION_VIOLATION,
                "cache partition registry lock poisoned",
                false,
            )
        })?;

        for (existing_dir, owner) in dirs.iter() {
            if owner.tier == tier && owner.trust_domain == trust_domain {
                continue;
            }
            if clean == *existing_dir
                || is_subpath(&clean, existing_dir)
                || is_subpath(existing_dir, &clean)
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "cache path {} for (tier={}, domain={}) overlaps with {} for (tier={}, domain={})",
                        clean.display(),
                        tier as i32,
                        trust_domain,
                        existing_dir.display(),
                        owner.tier as i32,
                        owner.trust_domain
                    ),
                    false,
                ));
            }
        }
        dirs.insert(
            clean,
            CacheOwner {
                tier,
                trust_domain: trust_domain.to_string(),
            },
        );
        Ok(())
    }
}

fn validate_tier_and_domain_partition(
    path: &Path,
    tier: IsolationTier,
    trust_domain: &str,
) -> Result<(), OathError> {
    let segments = split_path_segments(path);
    let tier_num = tier as i32;
    let want_a = format!("tier{tier_num}");
    let want_b = format!("tier-{tier_num}");
    let mut has_own_tier = false;

    for seg in &segments {
        let lower = seg.to_ascii_lowercase();
        if lower == want_a || lower == want_b {
            has_own_tier = true;
            continue;
        }
        for t in 0..=3 {
            if t == tier_num {
                continue;
            }
            if lower == format!("tier{t}") || lower == format!("tier-{t}") {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "cache directory {} crosses isolation tier boundary (expected tier {tier_num}, found {seg:?})",
                        path.display()
                    ),
                    false,
                ));
            }
        }
    }

    if !has_own_tier {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!(
                "cache directory {} is not physically partitioned for isolation tier {tier_num} (expected segment {want_a:?} or {want_b:?})",
                path.display()
            ),
            false,
        ));
    }

    if !segments.iter().any(|s| s == trust_domain) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!(
                "cache directory {} is not physically partitioned for trust domain {trust_domain:?}",
                path.display()
            ),
            false,
        ));
    }
    Ok(())
}

/// Resolves symlinks along the longest existing ancestor of `clean_dir`, joining any
/// non-existent trailing components back onto the resolved real path. Dangling symlinks
/// are rejected as cache isolation violations.
pub(crate) fn resolve_longest_existing_path(clean_dir: &Path) -> Result<PathBuf, OathError> {
    let mut cur = clean_dir.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match fs::canonicalize(&cur) {
            Ok(mut resolved) => {
                for comp in tail.into_iter().rev() {
                    resolved.push(comp);
                }
                return Ok(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Reject dangling symlinks rather than falling through to parent.
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cache path {} contains dangling symlink {}",
                            clean_dir.display(),
                            cur.display()
                        ),
                        false,
                    ));
                }
                let Some(parent) = cur.parent() else {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cannot resolve root ancestor for cache path {}: {e}",
                            clean_dir.display()
                        ),
                        false,
                    ));
                };
                if parent == cur {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cannot resolve root ancestor for cache path {}: {e}",
                            clean_dir.display()
                        ),
                        false,
                    ));
                }
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                }
                cur = parent.to_path_buf();
            }
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!("cannot resolve cache path {}: {e}", clean_dir.display()),
                    false,
                ));
            }
        }
    }
}

fn verify_tier3_immutable_tree(root: &Path, root_meta: &fs::Metadata) -> Result<(), OathError> {
    if root_meta.permissions().mode() & 0o222 != 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!(
                "Tier 3 requires cold/empty cache or immutable read-only base, but {} is writable and non-empty",
                root.display()
            ),
            false,
        ));
    }

    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "cannot inspect Tier 3 cache directory {}: {e}",
                    dir.display()
                ),
                false,
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "cannot read Tier 3 cache entry in {}: {e}",
                        dir.display()
                    ),
                    false,
                )
            })?;
            seen += 1;
            if seen > MAX_TIER3_WALK_ENTRIES {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "Tier 3 immutable cache {} exceeds maximum entry walk limit ({MAX_TIER3_WALK_ENTRIES})",
                        root.display()
                    ),
                    false,
                ));
            }
            let full = entry.path();
            let meta = fs::symlink_metadata(&full).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!("cannot stat Tier 3 cache entry {}: {e}", full.display()),
                    false,
                )
            })?;
            if meta.file_type().is_symlink() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!("Tier 3 immutable cache forbids symlink entry {}", full.display()),
                    false,
                ));
            }
            let perm = meta.permissions().mode() & 0o777;
            if perm & 0o222 != 0 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "Tier 3 immutable cache contains writable entry {} (mode {perm:04o})",
                        full.display()
                    ),
                    false,
                ));
            }
            if meta.is_dir() {
                stack.push(full);
            }
        }
    }
    Ok(())
}

fn is_subpath(path: &Path, base: &Path) -> bool {
    path != base && path.starts_with(base)
}

fn is_local_user_cache_path(clean_dir: &Path) -> bool {
    let lower = clean_dir.to_string_lossy().to_ascii_lowercase();
    if lower.contains("/.cache")
        || lower.contains("/appdata/local")
        || lower.contains("/go/pkg/mod")
        || lower.contains("/library/caches")
    {
        return true;
    }
    if lower.starts_with("/home/") || lower.starts_with("/users/") || lower.starts_with("/root/.") {
        return true;
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        let clean_home = clean_path(Path::new(&home))
            .to_string_lossy()
            .to_ascii_lowercase();
        let prefix = format!("{clean_home}/.cache");
        if lower == prefix || lower.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    false
}

pub(crate) fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

fn split_path_segments(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn test_validate_cache_config() {
        assert!(validate_cache_config(
            IsolationTier::Tier2,
            "ci-prod",
            "/var/cache/oath/tier2/ci-prod",
            true,
            false
        )
        .is_ok());

        assert!(validate_cache_config(
            IsolationTier::Tier2,
            "ci-prod",
            "relative/tier2/ci-prod",
            true,
            false
        )
        .is_err());

        assert!(validate_cache_config(
            IsolationTier::Tier3,
            "ci-prod",
            "/var/cache/oath/tier2/ci-prod",
            true,
            false
        )
        .is_err());

        assert!(validate_cache_config(
            IsolationTier::Tier2,
            "ci-prod",
            "/var/cache/oath/tier2/other-domain",
            true,
            false
        )
        .is_err());

        assert!(validate_cache_config(
            IsolationTier::Tier2,
            "ci-prod",
            "/home/alice/.cache/tier2/ci-prod",
            true,
            false
        )
        .is_err());

        let root = tempfile::tempdir().unwrap();
        let t3_dir = root.path().join("tier3").join("heldout");
        fs::create_dir_all(&t3_dir).unwrap();
        fs::set_permissions(&t3_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_cache_config(
            IsolationTier::Tier3,
            "heldout",
            t3_dir.to_str().unwrap(),
            true,
            false
        )
        .is_ok());

        fs::write(t3_dir.join("artifact"), b"warm").unwrap();
        assert!(validate_cache_config(
            IsolationTier::Tier3,
            "heldout",
            t3_dir.to_str().unwrap(),
            true,
            false
        )
        .is_err());

        let reg = CachePartitionRegistry::new();
        reg.register(
            IsolationTier::Tier2,
            "domA",
            "/var/cache/oath/tier2/domA",
            true,
            false,
        )
        .unwrap();
        assert!(reg
            .register(
                IsolationTier::Tier2,
                "domB",
                "/var/cache/oath/tier2/domA",
                true,
                false
            )
            .is_err());
    }

    #[test]
    fn test_validate_cache_config_symlink_perms_and_tier3_tree() {
        let root = tempfile::tempdir().unwrap();
        let real_t0 = root.path().join("tier0").join("shared");
        fs::create_dir_all(&real_t0).unwrap();
        let link_parent = root.path().join("tier2");
        fs::create_dir_all(&link_parent).unwrap();
        let link_dom_a = link_parent.join("domA");
        symlink(&real_t0, &link_dom_a).unwrap();

        assert!(validate_cache_config(
            IsolationTier::Tier2,
            "domA",
            link_dom_a.to_str().unwrap(),
            true,
            false
        )
        .is_err());
        assert!(validate_cache_config(
            IsolationTier::Tier2,
            "domA",
            link_dom_a.join("newchild").to_str().unwrap(),
            true,
            false
        )
        .is_err());

        let dangling = link_parent.join("dangling");
        symlink(root.path().join("nonexistent"), &dangling).unwrap();
        assert!(validate_cache_config(
            IsolationTier::Tier2,
            "dangling",
            dangling.to_str().unwrap(),
            true,
            false
        )
        .is_err());

        for perm in [0o775u32, 0o777u32] {
            let name = format!("perm-{perm:o}");
            let d = root.path().join("tier2").join(&name);
            fs::create_dir_all(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(perm)).unwrap();
            assert!(validate_cache_config(
                IsolationTier::Tier2,
                &name,
                d.to_str().unwrap(),
                true,
                false
            )
            .is_err());
        }

        let t3_root = root.path().join("tier3").join("immut");
        let sub_dir = t3_root.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();
        let sub_file = sub_dir.join("item");
        fs::write(&sub_file, b"data").unwrap();
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&t3_root, fs::Permissions::from_mode(0o555)).unwrap();

        assert!(validate_cache_config(
            IsolationTier::Tier3,
            "immut",
            t3_root.to_str().unwrap(),
            true,
            false
        )
        .is_err());

        fs::set_permissions(&sub_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(validate_cache_config(
            IsolationTier::Tier3,
            "immut",
            t3_root.to_str().unwrap(),
            true,
            false
        )
        .is_ok());

        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&sub_file, sub_dir.join("link")).unwrap();
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(validate_cache_config(
            IsolationTier::Tier3,
            "immut",
            t3_root.to_str().unwrap(),
            true,
            false
        )
        .is_err());

        // Restore permissions so tempdir cleans up cleanly.
        let _ = fs::set_permissions(&t3_root, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&sub_file, fs::Permissions::from_mode(0o644));
    }
}
