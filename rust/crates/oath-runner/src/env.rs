//! Strict minimal environment construction with allowlist enforcement (§2, P0-11).

use oath_core::types::{GateStatus, OathError, REASON_POLICY_VIOLATION};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

const DEFAULT_IMMUTABLE_PATH: &str = "/usr/local/go/bin:/usr/bin:/bin";

const BLOCKED_ENV_EXACT: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_CONFIG",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONOPTIMIZE",
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "JAVA_TOOL_OPTIONS",
    "PERL5OPT",
    "RUBYOPT",
    "GOFLAGS",
    "GOEXPERIMENT",
    "GOENV",
    "GOWORK",
    "GOCACHE",
    "GOMODCACHE",
    "GOPATH",
    "GOROOT",
    "GOBIN",
    "GOPROXY",
    "GONOSUMDB",
    "GOSUMDB",
    "GOINSECURE",
    "GOOS",
    "GOARCH",
    "GOTMPDIR",
    "CC",
    "CXX",
    "CGO_ENABLED",
    "CGO_CFLAGS",
    "CGO_LDFLAGS",
    "CGO_CPPFLAGS",
    "CGO_CXXFLAGS",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "NEXTEST_PROFILE",
    "CTEST_ARGS",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXTERNAL_DIFF",
    "GIT_SSH_COMMAND",
    "GIT_TEMPLATE_DIR",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "BASH_ENV",
    "ENV",
    "IFS",
];

const BLOCKED_ENV_PREFIXES: &[&str] = &["CARGO_TARGET_", "GIT_CONFIG_"];

/// Reports whether `key` is a dangerous runtime, loader, compiler,
/// test-runner, shell, or Git override environment variable (§2).
pub fn is_blocked_env_var(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if BLOCKED_ENV_EXACT.contains(&upper.as_str()) {
        return true;
    }
    BLOCKED_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// Constructs a strict minimal environment starting from an EMPTY map, sets an immutable
/// absolute `PATH`, enforces `GOTOOLCHAIN=local` by default, and enforces a TRUE allowlist
/// on `overrides`: every key in `overrides` must also be explicitly present in `allowed`
/// with an identical value, and case-insensitive key collisions are rejected in both maps (P0-11, §2).
///
/// Returns sorted `"K=V"` entries and a deterministic SHA-256 `env_digest`.
pub fn build_minimal_env(
    allowed: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> Result<(Vec<String>, String), OathError> {
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    let mut allowed_upper: HashMap<String, String> = HashMap::with_capacity(allowed.len());

    for (k, v) in allowed {
        validate_env_pair(k, v)?;
        let upper = k.to_ascii_uppercase();
        if let Some(prev) = allowed_upper.insert(upper.clone(), k.clone()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("case-insensitive environment key collision in allowed: {prev:?} and {k:?}"),
                false,
            ));
        }
        if upper == "PATH" {
            validate_absolute_path(v)?;
        }
        env_map.insert(k.clone(), v.clone());
    }

    if !allowed_upper.contains_key("PATH") {
        env_map.insert("PATH".to_string(), DEFAULT_IMMUTABLE_PATH.to_string());
    }
    if !allowed_upper.contains_key("GOTOOLCHAIN") {
        env_map.insert("GOTOOLCHAIN".to_string(), "local".to_string());
    }

    let mut overrides_upper: HashMap<String, String> = HashMap::with_capacity(overrides.len());
    for (k, v) in overrides {
        validate_env_pair(k, v)?;
        let upper = k.to_ascii_uppercase();
        if let Some(prev) = overrides_upper.insert(upper.clone(), k.clone()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "case-insensitive environment key collision in overrides: {prev:?} and {k:?}"
                ),
                false,
            ));
        }

        let Some(allowed_key) = allowed_upper.get(&upper) else {
            if upper == "PATH" {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "cannot override default immutable PATH; PATH is not explicitly allowlisted",
                    false,
                ));
            }
            if upper == "GOTOOLCHAIN" {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "GOTOOLCHAIN override to {v:?} blocked; must be \"local\" unless explicitly audited"
                    ),
                    false,
                ));
            }
            if is_blocked_env_var(k) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("blocked dangerous environment override {k:?}"),
                    false,
                ));
            }
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("environment override {k:?} rejected: key is not in allowlist"),
                false,
            ));
        };

        if k != allowed_key {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "case-insensitive environment key collision between override {k:?} and allowed {allowed_key:?}"
                ),
                false,
            ));
        }

        if upper == "PATH" {
            validate_absolute_path(v)?;
            if env_map.get(allowed_key).map(String::as_str) != Some(v.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "cannot override audited PATH",
                    false,
                ));
            }
            continue;
        }
        if upper == "GOTOOLCHAIN" {
            if env_map.get(allowed_key).map(String::as_str) != Some(v.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "cannot override audited GOTOOLCHAIN",
                    false,
                ));
            }
            continue;
        }
        if env_map.get(allowed_key).map(String::as_str) != Some(v.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "override for allowlisted environment variable {k:?} does not match allowlisted value"
                ),
                false,
            ));
        }
    }

    Ok(finalize_env_entries(&env_map))
}

/// Converts `"K=V"` entries back into `(K, V)` pairs for `Command::envs`.
pub fn env_entries_to_pairs(entries: &[String]) -> Vec<(String, String)> {
    entries
        .iter()
        .filter_map(|e| e.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())))
        .collect()
}

pub(crate) fn finalize_env_entries(env_map: &BTreeMap<String, String>) -> (Vec<String>, String) {
    let mut entries = Vec::with_capacity(env_map.len());
    let mut hasher = Sha256::new();
    for (k, v) in env_map {
        let entry = format!("{k}={v}");
        hasher.update(entry.as_bytes());
        hasher.update([0u8]);
        entries.push(entry);
    }
    let digest = hex::encode(hasher.finalize());
    (entries, digest)
}

fn validate_env_pair(k: &str, v: &str) -> Result<(), OathError> {
    if k.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "empty environment variable key",
            false,
        ));
    }
    if k.contains('=') || k.contains('\0') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("invalid environment variable key {k:?}"),
            false,
        ));
    }
    if v.contains('\0') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("NUL byte in value for environment variable {k:?}"),
            false,
        ));
    }
    Ok(())
}

fn validate_absolute_path(path_val: &str) -> Result<(), OathError> {
    if path_val.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "PATH must not be empty",
            false,
        ));
    }
    let sep = if cfg!(windows) { ';' } else { ':' };
    for part in path_val.split(sep) {
        if part.is_empty() || !Path::new(part).is_absolute() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("PATH entry {part:?} must be non-empty and absolute"),
                false,
            ));
        }
        if part == "." || part == ".." {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("relative PATH entry {part:?} forbidden"),
                false,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_minimal_env_defaults_and_digest() {
        let a1 = BTreeMap::from([
            ("FOO".to_string(), "1".to_string()),
            ("BAR".to_string(), "2".to_string()),
        ]);
        let a2 = BTreeMap::from([
            ("BAR".to_string(), "2".to_string()),
            ("FOO".to_string(), "1".to_string()),
        ]);
        let (env1, dig1) = build_minimal_env(&a1, &BTreeMap::new()).unwrap();
        let (env2, dig2) = build_minimal_env(&a2, &BTreeMap::new()).unwrap();
        assert_eq!(dig1, dig2);
        assert_eq!(env1, env2);

        let pairs: BTreeMap<_, _> = env_entries_to_pairs(&env1).into_iter().collect();
        assert_eq!(pairs.get("GOTOOLCHAIN").map(String::as_str), Some("local"));
        let path = pairs.get("PATH").expect("PATH present");
        assert!(Path::new(path.split(':').next().unwrap()).is_absolute());
    }

    #[test]
    fn test_build_minimal_env_blocks_dangerous_overrides() {
        let blocked = [
            "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONOPTIMIZE",
            "PYTEST_ADDOPTS", "PYTEST_PLUGINS", "GOFLAGS", "GOEXPERIMENT",
            "CC", "CXX", "CGO_CFLAGS", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
            "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "NEXTEST_PROFILE",
            "CTEST_ARGS", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
        ];
        for k in blocked {
            assert!(is_blocked_env_var(k), "expected {k} blocked");
            let ov = BTreeMap::from([(k.to_string(), "evil".to_string())]);
            assert!(build_minimal_env(&BTreeMap::new(), &ov).is_err());
        }

        let cc = BTreeMap::from([("CC".to_string(), "/usr/bin/clang".to_string())]);
        assert!(build_minimal_env(&cc, &BTreeMap::new()).is_ok());
        assert!(
            build_minimal_env(
                &cc,
                &BTreeMap::from([("CC".to_string(), "/tmp/evil".to_string())])
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &BTreeMap::from([("PATH".to_string(), "./bin:/usr/bin".to_string())]),
                &BTreeMap::new()
            )
            .is_err()
        );
    }

    #[test]
    fn test_build_minimal_env_strict_allowlist_and_case_collisions() {
        let extra = [
            "GOENV", "GOWORK", "GOCACHE", "GOMODCACHE", "GOPATH", "GOROOT", "GOBIN",
            "GOPROXY", "GONOSUMDB", "GOSUMDB", "GOINSECURE", "CGO_ENABLED", "CGO_LDFLAGS",
            "CGO_CPPFLAGS", "CGO_CXXFLAGS", "GOOS", "GOARCH", "GOTMPDIR",
            "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL",
            "GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND", "GIT_TEMPLATE_DIR", "GIT_DIR",
            "GIT_WORK_TREE", "BASH_ENV", "ENV", "IFS", "LD_CONFIG", "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH", "JAVA_TOOL_OPTIONS", "PERL5OPT", "RUBYOPT",
        ];
        for k in extra {
            assert!(is_blocked_env_var(k), "expected {k} blocked");
            assert!(
                build_minimal_env(
                    &BTreeMap::new(),
                    &BTreeMap::from([(k.to_string(), "evil".to_string())])
                )
                .is_err()
            );
        }

        let foo = BTreeMap::from([("FOO".to_string(), "1".to_string())]);
        assert!(
            build_minimal_env(
                &foo,
                &BTreeMap::from([("UNALLOWLISTED".to_string(), "1".to_string())])
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &foo,
                &BTreeMap::from([("FOO".to_string(), "2".to_string())])
            )
            .is_err()
        );
        assert!(build_minimal_env(&foo, &foo).is_ok());

        assert!(
            build_minimal_env(
                &BTreeMap::new(),
                &BTreeMap::from([("PATH".to_string(), "/tmp/attacker/bin".to_string())])
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &BTreeMap::from([("PATH".to_string(), "/usr/local/go/bin:/usr/bin".to_string())]),
                &BTreeMap::from([("PATH".to_string(), "/tmp/attacker/bin".to_string())])
            )
            .is_err()
        );

        assert!(
            build_minimal_env(
                &BTreeMap::from([
                    ("PATH".to_string(), "/usr/bin".to_string()),
                    ("path".to_string(), "/tmp/bad".to_string()),
                ]),
                &BTreeMap::new()
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &BTreeMap::from([
                    ("FOO".to_string(), "1".to_string()),
                    ("foo".to_string(), "2".to_string()),
                ]),
                &BTreeMap::new()
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &foo,
                &BTreeMap::from([
                    ("FOO".to_string(), "1".to_string()),
                    ("foo".to_string(), "1".to_string()),
                ])
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &BTreeMap::from([("PATH".to_string(), "/usr/bin".to_string())]),
                &BTreeMap::from([("path".to_string(), "/usr/bin".to_string())])
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &BTreeMap::new(),
                &BTreeMap::from([("gotoolchain".to_string(), "auto".to_string())])
            )
            .is_err()
        );
        assert!(
            build_minimal_env(
                &BTreeMap::from([("gotoolchain".to_string(), "local".to_string())]),
                &BTreeMap::new()
            )
            .is_ok()
        );
    }
}
