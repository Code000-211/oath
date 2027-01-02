//! Optional Phase 4 general signed verifier result cache with physical
//! `(tier, trust_domain)` isolation, strict RFC 8785 key canonicalization,
//! DSSE signature re-verification on every lookup, and an immediate
//! atomic kill-switch (R62).

use crate::cache::{validate_cache_config, CachePartitionRegistry};
use chrono::{DateTime, Utc};
use oath_core::jcs::{canonical_json_and_sha256, canonicalize_json, sha256_hex};
use oath_core::types::{
    Counter, DSSEEnvelope, DomainVerdict, GateStatus, IsolationTier, OathError, SignerIdentity,
    SubjectKind, VerifierOutcome, PREDICATE_TYPE_VERIFIER_OUTCOME, REASON_ASSURANCE_DOWNGRADE,
    REASON_CACHE_ISOLATION_VIOLATION, REASON_INCOMPLETE_EXECUTION, REASON_INFRA_FAULT,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_MISSING_INDEPENDENT_OBSERVER,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED,
    REASON_SALT_MISMATCH, REASON_SPEC_MISMATCH, REASON_SUBJECT_KIND_MISMATCH,
    REASON_UNVERIFIED_ISOLATION, SSHSIG_NAMESPACE_VERIFIER,
};
use oath_evidence::dsse::{decode_strict_json, verify_envelope_quorum};
use oath_evidence::validate::validate_verifier_outcome;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tempfile::NamedTempFile;

/// Identifies the canonical result cache key format (§7).
pub const RESULT_CACHE_KEY_SCHEMA: &str = "oath.result-cache-key/v1";
/// Identifies the persisted signed cache entry envelope.
pub const RESULT_CACHE_ENTRY_SCHEMA: &str = "oath.result-cache-entry/v1";
/// Bounds cache entry reads to prevent OOM on corrupt/poisoned files.
pub const MAX_CACHE_ENTRY_BYTES: u64 = 16 << 20; // 16 MiB

/// Reports whether `role` is permitted to sign cacheable `VerifierOutcome` envelopes.
pub fn is_allowed_verifier_role(role: &str) -> bool {
    role == "verifier"
}

/// Captures every canonical observable input field required by `docs/SPEC.md` §7
/// for general verifier result caching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultCacheKey {
    pub schema: String,
    pub salt: String,
    pub project_id: String,
    pub trust_domain: String,
    pub trust_epoch: Counter,
    pub actual_tier: IsolationTier,
    pub subject_kind: SubjectKind,
    pub manifest_digest: String,
    pub observable_inputs_digest: String,
    pub checked_subject_digest: String,
    pub obligation_revision: String,
    pub purpose: String,
    pub group_scope_digest: String,
    pub dependency_manifest_digest: String,
    pub applicable_policy_digest: String,
    pub applicable_spec_identity: String,
    pub required_inventory_scope_digest: String,
    pub discovery_rule_digest: String,
    pub verifier_id: String,
    pub verifier_binary_digest: String,
    pub checker_digest: String,
    pub invocation_digest: String,
    pub environment_digest: String,
    pub platform: String,
    pub profile: String,
    pub isolation_requirements: String,
    pub replay_requirements: String,
    pub allowed_assumptions: Option<Vec<String>>,
    pub bounds: Counter,
    pub seed: String,
    pub extra_inputs: BTreeMap<String, String>,
}

impl ResultCacheKey {
    /// Checks that all mandatory observable key fields are populated and safe.
    pub fn validate(&self) -> Result<(), OathError> {
        if self.schema != RESULT_CACHE_KEY_SCHEMA {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "cache key schema must be {RESULT_CACHE_KEY_SCHEMA:?}, got {:?}",
                    self.schema
                ),
                false,
            ));
        }
        if !is_safe_single_segment(&self.trust_domain) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!("invalid cache key trust_domain {:?}", self.trust_domain),
                false,
            ));
        }
        let required = [
            ("salt", &self.salt),
            ("project_id", &self.project_id),
            ("manifest_digest", &self.manifest_digest),
            ("observable_inputs_digest", &self.observable_inputs_digest),
            ("checked_subject_digest", &self.checked_subject_digest),
            ("obligation_revision", &self.obligation_revision),
            ("purpose", &self.purpose),
            ("group_scope_digest", &self.group_scope_digest),
            (
                "dependency_manifest_digest",
                &self.dependency_manifest_digest,
            ),
            ("applicable_policy_digest", &self.applicable_policy_digest),
            ("applicable_spec_identity", &self.applicable_spec_identity),
            (
                "required_inventory_scope_digest",
                &self.required_inventory_scope_digest,
            ),
            ("discovery_rule_digest", &self.discovery_rule_digest),
            ("verifier_id", &self.verifier_id),
            ("verifier_binary_digest", &self.verifier_binary_digest),
            ("checker_digest", &self.checker_digest),
            ("invocation_digest", &self.invocation_digest),
            ("environment_digest", &self.environment_digest),
            ("platform", &self.platform),
            ("profile", &self.profile),
            ("isolation_requirements", &self.isolation_requirements),
            ("replay_requirements", &self.replay_requirements),
        ];
        for (name, val) in required {
            if val.trim().is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("cache key missing mandatory field {name:?}"),
                    false,
                ));
            }
        }
        if !is_lower_hex_64(&self.manifest_digest) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "cache key manifest_digest must be a 64-hex sha256 digest",
                false,
            ));
        }
        Ok(())
    }

    /// Returns a deterministic copy suitable for RFC 8785 hashing:
    /// `allowed_assumptions` is deduplicated, sorted, and normalized to `[]` if `None`.
    pub fn normalized_copy(&self) -> Self {
        let mut cp = self.clone();
        let assumptions: Vec<String> = match &self.allowed_assumptions {
            Some(list) => list
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            None => Vec::new(),
        };
        cp.allowed_assumptions = Some(assumptions);
        cp
    }

    /// Returns the canonical RFC 8785 SHA-256 digest over every `ResultCacheKey` field
    /// except `observable_inputs_digest` itself, allowing `VerifierOutcome.observable_inputs_digest`
    /// to cryptographically commit to all 30+ cache-key fields.
    pub fn compute_observable_binding_digest(&self) -> Result<String, OathError> {
        let mut cp = self.normalized_copy();
        cp.observable_inputs_digest.clear();
        let (_, digest) = canonical_json_and_sha256(&cp)?;
        Ok(digest)
    }

    /// Validates `self` and returns its RFC 8785 canonical SHA-256 hex digest.
    pub fn digest(&self) -> Result<String, OathError> {
        self.validate()?;
        let (_, digest) = canonical_json_and_sha256(&self.normalized_copy())?;
        Ok(digest)
    }
}

/// Persisted wrapper stored per key inside a physical `(actual_tier, trust_domain)` partition directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheEntry {
    pub schema_version: String,
    pub key_digest: String,
    pub key: ResultCacheKey,
    pub envelope: DSSEEnvelope,
    pub stored_at: DateTime<Utc>,
}

/// Live verification rules checked on every `lookup` and `store`.
#[derive(Debug, Clone, Default)]
pub struct LookupOptions {
    pub no_cache: bool,
    pub fresh_required: bool,
    pub unbounded_inputs: bool,
    pub ci_mode: bool,
    pub allowed_signers: Vec<SignerIdentity>,
    pub required_roles: Vec<String>,
    pub expected_salt: String,
    pub expected_observable_digest: String,
    pub expected_policy_digest: String,
    pub expected_spec_identity: String,
    pub expected_manifest_digest: String,
    pub expected_trust_epoch: Counter,
    pub required_tier: IsolationTier,
    pub now: Option<DateTime<Utc>>,
}

/// Summarizes the outcome of a cache lookup.
#[derive(Debug, Clone)]
pub struct LookupResult {
    pub hit: bool,
    pub cold_build: bool,
    pub outcome: Option<VerifierOutcome>,
    pub signer: Option<SignerIdentity>,
    pub key_digest: String,
    pub miss_reason: String,
}

impl LookupResult {
    fn miss(key_digest: impl Into<String>, cold_build: bool, reason: impl Into<String>) -> Self {
        Self {
            hit: false,
            cold_build,
            outcome: None,
            signer: None,
            key_digest: key_digest.into(),
            miss_reason: reason.into(),
        }
    }
}

/// Stores and re-verifies DSSE-signed `VerifierOutcome` envelopes in physically
/// partitioned directories with an atomic kill-switch.
pub struct ResultCache {
    base_dir: PathBuf,
    resolved_base: PathBuf,
    ci_mode: bool,
    enabled: AtomicBool,
    mu: Mutex<()>,
    registry: CachePartitionRegistry,
}

impl ResultCache {
    /// Constructs a `ResultCache` rooted at `base_dir`.
    ///
    /// `base_dir` must be absolute, must not be a symlink, must not contain dangling
    /// symlinks, must not be group/world-writable if it already exists, and in CI
    /// mode must not point to a local user cache path.
    pub fn new(
        base_dir: impl AsRef<Path>,
        ci_mode: bool,
        enabled: bool,
    ) -> Result<Self, OathError> {
        let raw_base = base_dir.as_ref();
        if raw_base.as_os_str().is_empty()
            || raw_base.to_string_lossy().trim().is_empty()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                "result cache baseDir must not be empty",
                false,
            ));
        }
        if !raw_base.is_absolute() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!("result cache baseDir {} must be absolute", raw_base.display()),
                false,
            ));
        }
        let clean_base = clean_path(raw_base);
        match fs::symlink_metadata(&clean_base) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "result cache baseDir {} must not be a symlink",
                            clean_base.display()
                        ),
                        false,
                    ));
                }
                if !meta.is_dir() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "result cache baseDir {} is not a directory",
                            clean_base.display()
                        ),
                        false,
                    ));
                }
                let perm = meta.permissions().mode() & 0o777;
                if perm & 0o022 != 0 {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "result cache baseDir {} has insecure writable permissions {perm:04o}",
                            clean_base.display()
                        ),
                        false,
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "cannot lstat result cache baseDir {}: {e}",
                        clean_base.display()
                    ),
                    false,
                ));
            }
        }

        let resolved_base = resolve_base_dir(&clean_base)?;
        if ci_mode && (is_local_cache_dir(&clean_base) || is_local_cache_dir(&resolved_base)) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "result cache baseDir {} resolves to forbidden local user cache in CI mode",
                    raw_base.display()
                ),
                false,
            ));
        }

        Ok(Self {
            base_dir: clean_base,
            resolved_base,
            ci_mode,
            enabled: AtomicBool::new(enabled),
            mu: Mutex::new(()),
            registry: CachePartitionRegistry::new(),
        })
    }

    /// Activates the kill-switch so every subsequent `lookup` becomes a cold miss.
    pub fn disable(&self) {
        self.enabled.store(false, Ordering::SeqCst);
    }

    /// Clears the kill-switch.
    pub fn enable(&self) {
        self.enabled.store(true, Ordering::SeqCst);
    }

    /// Reports whether cache lookups are currently enabled.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Returns the physical directory for `(tier, trust_domain)`.
    pub fn partition_dir(&self, tier: IsolationTier, trust_domain: &str) -> PathBuf {
        self.resolved_base
            .join(format!("tier{}", tier as i32))
            .join(trust_domain)
    }

    /// Validates, verifies, and atomically persists a DSSE-signed `VerifierOutcome`
    /// under the physical partition for `(key.actual_tier, key.trust_domain)`.
    pub fn store(
        &self,
        key: &ResultCacheKey,
        env: Option<&DSSEEnvelope>,
        opts: &LookupOptions,
    ) -> Result<(), OathError> {
        if !self.enabled() || opts.no_cache || opts.fresh_required || opts.unbounded_inputs {
            return Ok(());
        }
        let key_digest = key.digest()?;
        if key.actual_tier == IsolationTier::Tier3 || opts.required_tier == IsolationTier::Tier3 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                "Tier 3 preserves cold starts and forbids mutable verifier result cache writes",
                false,
            ));
        }
        if opts.expected_trust_epoch.0 != 0 && key.trust_epoch != opts.expected_trust_epoch {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "cache key trust_epoch {} does not match expected {}",
                    key.trust_epoch.0, opts.expected_trust_epoch.0
                ),
                false,
            ));
        }

        let ci_mode = opts.ci_mode || self.ci_mode;
        let part_dir =
            self.validate_partition(key.actual_tier, &key.trust_domain, ci_mode, false)?;

        let (out, _) = self.verify_cached_envelope(env, key, opts)?;
        if opts.expected_trust_epoch.0 != 0 && out.trust_epoch != opts.expected_trust_epoch {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "outcome trust_epoch {} does not match expected {}",
                    out.trust_epoch.0, opts.expected_trust_epoch.0
                ),
                false,
            ));
        }
        if out.actual_isolation_tier < key.actual_tier
            || out.actual_isolation_tier < opts.required_tier
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_UNVERIFIED_ISOLATION,
                format!(
                    "outcome isolation tier {} below required tier (key={}, req={})",
                    out.actual_isolation_tier as i32,
                    key.actual_tier as i32,
                    opts.required_tier as i32
                ),
                false,
            ));
        }
        if (key.actual_tier >= IsolationTier::Tier2 || opts.required_tier >= IsolationTier::Tier2)
            && !out.actual_isolation_props.verified_tier2()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_UNVERIFIED_ISOLATION,
                "outcome lacks verified Tier 2 isolation properties",
                false,
            ));
        }
        if (key.actual_tier >= IsolationTier::Tier2 || opts.required_tier >= IsolationTier::Tier2)
            && (!out.independent_observer || out.oracle_independence == "candidate_self")
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_MISSING_INDEPENDENT_OBSERVER,
                "Tier 2+ outcome requires independent_observer and non-candidate_self oracle_independence",
                false,
            ));
        }
        if out.domain_verdict != DomainVerdict::Pass || !out.execution_error.is_explicit_null() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "only passing verifier outcomes with explicit null execution_error may be stored in result cache",
                false,
            ));
        }
        if !out.complete {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INCOMPLETE_EXECUTION,
                "only complete verifier outcomes may be stored in result cache",
                false,
            ));
        }

        let _guard = self.mu.lock().map_err(|_| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "result cache mutex poisoned",
                false,
            )
        })?;

        self.check_no_symlink_components(key.actual_tier, &key.trust_domain)?;
        create_dir_all_private(&part_dir)?;
        // Re-verify partition after creation to block race/symlink swap.
        let part_dir =
            self.validate_partition(key.actual_tier, &key.trust_domain, ci_mode, false)?;

        let env_cloned = env
            .ok_or_else(|| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "nil DSSE envelope",
                    false,
                )
            })?
            .clone();
        let entry = CacheEntry {
            schema_version: RESULT_CACHE_ENTRY_SCHEMA.to_string(),
            key_digest: key_digest.clone(),
            key: key.normalized_copy(),
            envelope: env_cloned,
            stored_at: opts.now.unwrap_or_else(Utc::now),
        };
        let raw = serde_json::to_vec(&entry).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("marshal cache entry: {e}"),
                false,
            )
        })?;
        let canon = canonicalize_json(&raw)?;

        let lock_path = part_dir.join(".cache.lock");
        let _lock = lock_partition(&lock_path, true).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!("acquire cache partition lock: {e}"),
                false,
            )
        })?;

        // Re-verify partition under lock against symlink swap TOCTOU.
        let part_dir =
            self.validate_partition(key.actual_tier, &key.trust_domain, ci_mode, false)?;
        let entry_path = part_dir.join(format!("{key_digest}.json"));
        self.ensure_entry_path_safe(key.actual_tier, &key.trust_domain, &part_dir, &entry_path)?;
        write_file_atomic(&entry_path, &canon, 0o600).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("write cache entry atomically: {e}"),
                true,
            )
        })?;
        Ok(())
    }

    /// Fetches and fully re-verifies a cached signed `VerifierOutcome`.
    pub fn lookup(
        &self,
        key: &ResultCacheKey,
        opts: &LookupOptions,
    ) -> Result<LookupResult, OathError> {
        if !self.enabled() {
            return Ok(LookupResult::miss("", true, "cache_disabled"));
        }
        if opts.no_cache {
            return Ok(LookupResult::miss("", true, "no_cache"));
        }
        if opts.fresh_required {
            return Ok(LookupResult::miss("", true, "fresh_required"));
        }
        if opts.unbounded_inputs {
            return Ok(LookupResult::miss("", true, "unbounded_inputs"));
        }

        let key_digest = key.digest()?;
        let ci_mode = opts.ci_mode || self.ci_mode;
        let part_dir =
            self.validate_partition(key.actual_tier, &key.trust_domain, ci_mode, false)?;

        if key.actual_tier == IsolationTier::Tier3 || opts.required_tier == IsolationTier::Tier3 {
            return Ok(LookupResult::miss(key_digest, true, "tier3_cold_start"));
        }

        // Fail closed if caller did not supply live salt / observable digest expectations.
        if opts.expected_salt.trim().is_empty() {
            return Ok(LookupResult::miss(key_digest, false, REASON_SALT_MISMATCH));
        }
        if opts.expected_observable_digest.trim().is_empty() {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
            ));
        }
        if ci_mode {
            if opts.expected_policy_digest.trim().is_empty() {
                return Ok(LookupResult::miss(
                    key_digest,
                    false,
                    REASON_POLICY_VIOLATION,
                ));
            }
            if opts.expected_spec_identity.trim().is_empty() {
                return Ok(LookupResult::miss(key_digest, false, REASON_SPEC_MISMATCH));
            }
            if opts.expected_manifest_digest.trim().is_empty() {
                return Ok(LookupResult::miss(
                    key_digest,
                    false,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                ));
            }
            if opts.expected_trust_epoch.0 == 0 {
                return Ok(LookupResult::miss(
                    key_digest,
                    false,
                    REASON_POLICY_VIOLATION,
                ));
            }
        }
        if key.salt != opts.expected_salt {
            return Ok(LookupResult::miss(key_digest, false, REASON_SALT_MISMATCH));
        }
        if key.observable_inputs_digest != opts.expected_observable_digest {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
            ));
        }
        if opts.expected_trust_epoch.0 != 0 && key.trust_epoch != opts.expected_trust_epoch {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_POLICY_VIOLATION,
            ));
        }

        if let Err(e) = fs::symlink_metadata(&part_dir)
            && e.kind() == std::io::ErrorKind::NotFound
        {
            return Ok(LookupResult::miss(key_digest, false, "not_found"));
        }

        let _guard = self.mu.lock().map_err(|_| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "result cache mutex poisoned",
                false,
            )
        })?;

        // Re-verify partition BEFORE taking lock to refuse symlinked lock directories.
        let part_dir =
            self.validate_partition(key.actual_tier, &key.trust_domain, ci_mode, false)?;

        let lock_path = part_dir.join(".cache.lock");
        let _lock = match lock_partition(&lock_path, false) {
            Ok(g) => g,
            Err(e) if is_isolation_lock_err(&e) => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!("cache lock symlink or isolation violation: {e}"),
                    false,
                ));
            }
            Err(_) => {
                return Ok(LookupResult::miss(key_digest, false, REASON_INFRA_FAULT));
            }
        };

        // Re-validate partition UNDER lock to eliminate TOCTOU symlink-swap window.
        let part_dir =
            self.validate_partition(key.actual_tier, &key.trust_domain, ci_mode, false)?;
        let entry_path = part_dir.join(format!("{key_digest}.json"));
        self.ensure_entry_path_safe(key.actual_tier, &key.trust_domain, &part_dir, &entry_path)?;

        let raw = match read_file_bounded_no_follow(&entry_path, MAX_CACHE_ENTRY_BYTES) {
            Ok(bytes) => bytes,
            Err(ReadFileError::NotFound) => {
                return Ok(LookupResult::miss(key_digest, false, "not_found"));
            }
            Err(ReadFileError::Symlink) => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!("cache entry {} must not be a symlink", entry_path.display()),
                    false,
                ));
            }
            Err(ReadFileError::TooLarge) => {
                return Ok(LookupResult::miss(
                    key_digest,
                    false,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                ));
            }
            Err(ReadFileError::Io) => {
                return Ok(LookupResult::miss(key_digest, false, "read_error"));
            }
        };

        let entry: CacheEntry = match decode_strict_json(&raw) {
            Ok(e) => e,
            Err(_) => {
                return Ok(LookupResult::miss(
                    key_digest,
                    false,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                ));
            }
        };
        if entry.schema_version != RESULT_CACHE_ENTRY_SCHEMA {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            ));
        }
        if entry.key_digest != key_digest {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
            ));
        }
        match entry.key.digest() {
            Ok(d) if d == key_digest => {}
            _ => {
                return Ok(LookupResult::miss(
                    key_digest,
                    false,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                ));
            }
        }
        if entry.key.trust_domain != key.trust_domain || entry.key.actual_tier != key.actual_tier {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                "cached entry partition identity does not match requested (tier, trust_domain)",
                false,
            ));
        }
        if entry.key.salt != opts.expected_salt {
            return Ok(LookupResult::miss(key_digest, false, REASON_SALT_MISMATCH));
        }

        let (out, signer) = match self.verify_cached_envelope(Some(&entry.envelope), key, opts) {
            Ok(res) => res,
            Err(e) => {
                return Ok(LookupResult::miss(key_digest, false, extract_reason(&e)));
            }
        };
        if opts.expected_trust_epoch.0 != 0 && out.trust_epoch != opts.expected_trust_epoch {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_POLICY_VIOLATION,
            ));
        }
        if out.actual_isolation_tier < opts.required_tier
            || out.actual_isolation_tier < key.actual_tier
        {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_UNVERIFIED_ISOLATION,
            ));
        }
        if (opts.required_tier >= IsolationTier::Tier2 || key.actual_tier >= IsolationTier::Tier2)
            && !out.actual_isolation_props.verified_tier2()
        {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_UNVERIFIED_ISOLATION,
            ));
        }
        if (opts.required_tier >= IsolationTier::Tier2 || key.actual_tier >= IsolationTier::Tier2)
            && (!out.independent_observer || out.oracle_independence == "candidate_self")
        {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_MISSING_INDEPENDENT_OBSERVER,
            ));
        }
        if !opts.expected_policy_digest.is_empty()
            && out.policy_digest != opts.expected_policy_digest
        {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_POLICY_VIOLATION,
            ));
        }
        if !opts.expected_spec_identity.is_empty()
            && out.spec_identity != opts.expected_spec_identity
        {
            return Ok(LookupResult::miss(key_digest, false, REASON_SPEC_MISMATCH));
        }
        if !opts.expected_manifest_digest.is_empty()
            && out.manifest_digest != opts.expected_manifest_digest
        {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
            ));
        }
        if out.domain_verdict != DomainVerdict::Pass {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_REQUIRED_CASE_FAILED,
            ));
        }
        if !out.execution_error.is_explicit_null() || !out.complete {
            return Ok(LookupResult::miss(
                key_digest,
                false,
                REASON_INCOMPLETE_EXECUTION,
            ));
        }

        Ok(LookupResult {
            hit: true,
            cold_build: false,
            outcome: Some(out),
            signer: Some(signer),
            key_digest,
            miss_reason: String::new(),
        })
    }

    fn validate_partition(
        &self,
        tier: IsolationTier,
        trust_domain: &str,
        ci_mode: bool,
        no_cache: bool,
    ) -> Result<PathBuf, OathError> {
        if !is_safe_single_segment(trust_domain) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!("invalid cache trust_domain {trust_domain:?}"),
                false,
            ));
        }
        self.check_no_symlink_components(tier, trust_domain)?;
        let expected_part = self
            .resolved_base
            .join(format!("tier{}", tier as i32))
            .join(trust_domain);
        if fs::symlink_metadata(&expected_part).is_ok() {
            let resolved_part = fs::canonicalize(&expected_part).map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "cannot resolve cache partition {}: {e}",
                        expected_part.display()
                    ),
                    false,
                )
            })?;
            if clean_path(&resolved_part) != expected_part {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!(
                        "cache partition {} resolved outside expected path {} (got {})",
                        expected_part.display(),
                        expected_part.display(),
                        resolved_part.display()
                    ),
                    false,
                ));
            }
        }
        let expected_str = expected_part.to_string_lossy();
        validate_cache_config(tier, trust_domain, &expected_str, ci_mode, no_cache)?;
        self.registry
            .register(tier, trust_domain, &expected_str, ci_mode, no_cache)?;
        Ok(expected_part)
    }

    fn check_no_symlink_components(
        &self,
        tier: IsolationTier,
        trust_domain: &str,
    ) -> Result<(), OathError> {
        let tier_dir = self.resolved_base.join(format!("tier{}", tier as i32));
        let part_dir = tier_dir.join(trust_domain);
        for p in [&self.base_dir, &self.resolved_base, &tier_dir, &part_dir] {
            match fs::symlink_metadata(p) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_CACHE_ISOLATION_VIOLATION,
                            format!("cache path component {} must not be a symlink", p.display()),
                            false,
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_CACHE_ISOLATION_VIOLATION,
                            format!("cache path component {} is not a directory", p.display()),
                            false,
                        ));
                    }
                    let perm = meta.permissions().mode() & 0o777;
                    if perm & 0o022 != 0 {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_CACHE_ISOLATION_VIOLATION,
                            format!(
                                "cache path component {} has insecure writable permissions {perm:04o}",
                                p.display()
                            ),
                            false,
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!("cannot lstat cache path component {}: {e}", p.display()),
                        false,
                    ));
                }
            }
        }
        Ok(())
    }

    fn verify_cached_envelope(
        &self,
        env: Option<&DSSEEnvelope>,
        key: &ResultCacheKey,
        opts: &LookupOptions,
    ) -> Result<(VerifierOutcome, SignerIdentity), OathError> {
        let Some(env) = env else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "nil DSSE envelope",
                false,
            ));
        };
        let role_refs: Vec<&str> = if opts.required_roles.is_empty() {
            vec!["verifier"]
        } else {
            for r in &opts.required_roles {
                if !is_allowed_verifier_role(r) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!(
                            "role {r:?} is not permitted to sign cached verifier outcomes"
                        ),
                        false,
                    ));
                }
            }
            opts.required_roles.iter().map(String::as_str).collect()
        };
        let now = opts.now.unwrap_or_else(Utc::now);

        let (stmt, signers) = verify_envelope_quorum(
            env,
            SSHSIG_NAMESPACE_VERIFIER,
            &opts.allowed_signers,
            &role_refs,
            1,
            now,
        )?;
        // NEVER cache or return AdmissionReceipt / GateEvaluation / Waiver / SpecChange.
        if stmt.predicate_type != PREDICATE_TYPE_VERIFIER_OUTCOME {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "result cache accepts only {PREDICATE_TYPE_VERIFIER_OUTCOME:?}, got {:?}",
                    stmt.predicate_type
                ),
                false,
            ));
        }

        let out = validate_verifier_outcome(
            stmt.predicate.get().as_bytes(),
            &opts.expected_salt,
            &opts.expected_observable_digest,
        )?;

        let subject_matched = stmt.subject.iter().any(|subj| {
            subj.digest
                .get("sha256")
                .is_some_and(|d| d == &out.manifest_digest)
        });
        if !subject_matched {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "in-toto statement subject sha256 does not match outcome manifest_digest",
                false,
            ));
        }

        check_outcome_matches_key(&out, key, opts)?;

        let signer = signers.into_iter().next().ok_or_else(|| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "verified envelope returned empty signer list",
                false,
            )
        })?;
        Ok((out, signer))
    }

    fn ensure_entry_path_safe(
        &self,
        tier: IsolationTier,
        trust_domain: &str,
        part_dir: &Path,
        entry_path: &Path,
    ) -> Result<(), OathError> {
        self.check_no_symlink_components(tier, trust_domain)?;
        let expected_part = self
            .resolved_base
            .join(format!("tier{}", tier as i32))
            .join(trust_domain);
        let resolved_part = fs::canonicalize(part_dir).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "cannot resolve partition directory {}: {e}",
                    part_dir.display()
                ),
                false,
            )
        })?;
        if clean_path(&resolved_part) != expected_part {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "partition directory {} escaped expected path {}",
                    resolved_part.display(),
                    expected_part.display()
                ),
                false,
            ));
        }
        if entry_path.parent().map(clean_path).as_deref() != Some(expected_part.as_path()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                format!(
                    "cache entry {} is not directly inside partition {}",
                    entry_path.display(),
                    expected_part.display()
                ),
                false,
            ));
        }
        match fs::symlink_metadata(entry_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!("cache entry {} must not be a symlink", entry_path.display()),
                        false,
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cache entry {} must be a regular file",
                            entry_path.display()
                        ),
                        false,
                    ));
                }
                let resolved_entry = fs::canonicalize(entry_path).map_err(|e| {
                    OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cannot resolve cache entry {}: {e}",
                            entry_path.display()
                        ),
                        false,
                    )
                })?;
                let expected_entry = match entry_path.file_name() {
                    Some(name) => expected_part.join(name),
                    None => {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_CACHE_ISOLATION_VIOLATION,
                            "cache entry path has no file name",
                            false,
                        ));
                    }
                };
                if clean_path(&resolved_entry) != expected_entry {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cache entry {} escapes partition directory {}",
                            entry_path.display(),
                            expected_part.display()
                        ),
                        false,
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_CACHE_ISOLATION_VIOLATION,
                    format!("cannot lstat cache entry {}: {e}", entry_path.display()),
                    false,
                ));
            }
        }
        Ok(())
    }
}

fn check_outcome_matches_key(
    out: &VerifierOutcome,
    key: &ResultCacheKey,
    opts: &LookupOptions,
) -> Result<(), OathError> {
    if out.salt != key.salt {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SALT_MISMATCH,
            "outcome salt does not match cache key",
            false,
        ));
    }
    let expected_binding = key.compute_observable_binding_digest().map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "compute cache key binding digest",
            false,
        )
    })?;
    if key.observable_inputs_digest != expected_binding
        || out.observable_inputs_digest != expected_binding
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "observable_inputs_digest does not cryptographically commit to canonical cache key fields",
            false,
        ));
    }
    if out.project_id != key.project_id
        || out.trust_domain != key.trust_domain
        || out.actual_isolation_tier != key.actual_tier
        || out.subject_kind != key.subject_kind
        || out.manifest_digest != key.manifest_digest
        || out.observable_inputs_digest != key.observable_inputs_digest
        || out.obligation_revision != key.obligation_revision
        || out.purpose != key.purpose
        || out.dependency_manifest_digest != key.dependency_manifest_digest
        || out.policy_digest != key.applicable_policy_digest
        || out.spec_identity != key.applicable_spec_identity
        || out.verifier_id != key.verifier_id
        || out.verifier_binary_digest != key.verifier_binary_digest
        || out.checker_digest != key.checker_digest
        || out.invocation_digest != key.invocation_digest
        || out.environment_digest != key.environment_digest
        || out.platform != key.platform
        || out.profile != key.profile
        || out.bounds != key.bounds
        || out.seed != key.seed
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "signed verifier outcome fields do not match canonical cache key",
            false,
        ));
    }
    // Unconditionally enforce exact TrustEpoch match between outcome and cache key.
    if out.trust_epoch != key.trust_epoch
        || (opts.expected_trust_epoch.0 != 0 && out.trust_epoch != opts.expected_trust_epoch)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "signed verifier outcome trust_epoch does not match cache key/expected trust_epoch",
            false,
        ));
    }
    match out.subject_kind {
        SubjectKind::Implementation => {
            if out
                .implementation
                .as_ref()
                .is_none_or(|imp| imp.tested_object_digest != key.checked_subject_digest)
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    "cache key checked_subject_digest does not match implementation tested_object_digest",
                    false,
                ));
            }
        }
        SubjectKind::Design => {
            if out
                .design
                .as_ref()
                .is_none_or(|des| des.target_digest != key.checked_subject_digest)
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    "cache key checked_subject_digest does not match design target_digest",
                    false,
                ));
            }
        }
    }
    if !replay_satisfies(&key.replay_requirements, &out.replay_status) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            format!(
                "outcome replay_status {:?} does not satisfy cache key replay_requirements {:?}",
                out.replay_status, key.replay_requirements
            ),
            false,
        ));
    }
    // None AllowedAssumptions means ZERO allowed assumptions.
    let allowed = key.allowed_assumptions.as_deref().unwrap_or(&[]);
    if let Some(observed) = &out.observed_assumptions {
        for a in observed {
            if !allowed.iter().any(|x| x == a) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "observed assumption {a:?} not permitted by cache key allowed_assumptions"
                    ),
                    false,
                ));
            }
        }
    }
    // ObservedAxioms must be a subset of PermittedAxioms.
    if let Some(observed_ax) = &out.observed_axioms {
        let permitted_ax = out.permitted_axioms.as_deref().unwrap_or(&[]);
        for ax in observed_ax {
            if !permitted_ax.iter().any(|x| x == ax) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    format!(
                        "observed axiom {ax:?} not permitted by outcome permitted_axioms"
                    ),
                    false,
                ));
            }
        }
    }
    if (opts.required_tier >= IsolationTier::Tier2 || key.actual_tier >= IsolationTier::Tier2)
        && (!out.independent_observer || out.oracle_independence == "candidate_self")
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_MISSING_INDEPENDENT_OBSERVER,
            "Tier 2+ outcome requires independent_observer=true and oracle_independence != candidate_self",
            false,
        ));
    }
    let _ = REASON_SUBJECT_KIND_MISMATCH;
    Ok(())
}

fn replay_satisfies(req: &str, actual: &str) -> bool {
    match req {
        "replayed" | "required" => actual == "replayed",
        "none" | "not_applicable" => actual == "not_applicable" || actual == "replayed",
        "unreplayed" => actual == "unreplayed" || actual == "replayed",
        other => actual == other,
    }
}

fn is_safe_single_segment(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed != s || s == "." || s == ".." {
        return false;
    }
    if s.contains('/') || s.contains('\\') || s.as_bytes().contains(&0) || s.contains("..") {
        return false;
    }
    true
}

fn resolve_base_dir(clean_base: &Path) -> Result<PathBuf, OathError> {
    let mut cur = clean_base.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match fs::canonicalize(&cur) {
            Ok(mut resolved) => {
                for comp in tail.into_iter().rev() {
                    resolved.push(comp);
                }
                return Ok(clean_path(&resolved));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cache baseDir {} contains dangling symlink {}",
                            clean_base.display(),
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
                            "cannot resolve ancestor for cache baseDir {}",
                            clean_base.display()
                        ),
                        false,
                    ));
                };
                if parent == cur {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_CACHE_ISOLATION_VIOLATION,
                        format!(
                            "cannot resolve ancestor for cache baseDir {}",
                            clean_base.display()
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
                    format!(
                        "cannot resolve cache baseDir {}: {e}",
                        clean_base.display()
                    ),
                    false,
                ));
            }
        }
    }
}

fn is_local_cache_dir(clean_dir: &Path) -> bool {
    let lower = clean_dir.to_string_lossy().to_ascii_lowercase();
    if lower.contains("/.cache")
        || lower.contains("/appdata/local")
        || lower.contains("/go/pkg/mod")
        || lower.contains("/library/caches")
        || lower.starts_with("/home/")
        || lower.starts_with("/users/")
        || lower.starts_with("/root/.")
    {
        return true;
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        let u = clean_path(Path::new(&xdg))
            .to_string_lossy()
            .to_ascii_lowercase();
        if lower == u || lower.starts_with(&format!("{u}/")) {
            return true;
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        let u = clean_path(Path::new(&home))
            .join(".cache")
            .to_string_lossy()
            .to_ascii_lowercase();
        if lower == u || lower.starts_with(&format!("{u}/")) {
            return true;
        }
    }
    false
}

fn create_dir_all_private(dir: &Path) -> Result<(), OathError> {
    if dir.exists() {
        return Ok(());
    }
    let mut to_create = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        to_create.push(cur);
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    for d in to_create.into_iter().rev() {
        match fs::create_dir(d) {
            Ok(()) => {
                fs::set_permissions(d, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("chmod cache partition directory {}: {e}", d.display()),
                        true,
                    )
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create cache partition directory {}: {e}", d.display()),
                    true,
                ));
            }
        }
    }
    Ok(())
}

enum LockError {
    Symlink(String),
    Io(std::io::Error),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LockError::Symlink(s) => f.write_str(s),
            LockError::Io(e) => write!(f, "{e}"),
        }
    }
}

fn is_isolation_lock_err(err: &LockError) -> bool {
    match err {
        LockError::Symlink(_) => true,
        LockError::Io(e) => e.raw_os_error() == Some(libc::ELOOP),
    }
}

struct FlockGuard {
    file: File,
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        // SAFETY: self.file owns a valid open file descriptor.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn lock_partition(lock_path: &Path, exclusive: bool) -> Result<FlockGuard, LockError> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LockError::Symlink(
                    "cache lock file must not be a symlink".to_string(),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(LockError::Symlink(format!(
                    "cache lock path {} is not a regular file",
                    lock_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(LockError::Io(e)),
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                LockError::Symlink("cache lock file must not be a symlink".to_string())
            } else {
                LockError::Io(e)
            }
        })?;
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: file owns a valid open file descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), mode) } != 0 {
        return Err(LockError::Io(std::io::Error::last_os_error()));
    }
    Ok(FlockGuard { file })
}

enum ReadFileError {
    NotFound,
    Symlink,
    TooLarge,
    Io,
}

fn read_file_bounded_no_follow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ReadFileError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ReadFileError::NotFound
            } else if e.raw_os_error() == Some(libc::ELOOP) {
                ReadFileError::Symlink
            } else {
                ReadFileError::Io
            }
        })?;
    let meta = file.metadata().map_err(|_| ReadFileError::Io)?;
    if !meta.file_type().is_file() || meta.file_type().is_fifo() {
        return Err(ReadFileError::Symlink);
    }
    if meta.len() > max_bytes {
        return Err(ReadFileError::TooLarge);
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ReadFileError::Io)?;
    if buf.len() as u64 > max_bytes {
        return Err(ReadFileError::TooLarge);
    }
    Ok(buf)
}

fn write_file_atomic(path: &Path, data: &[u8], perm: u32) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no parent dir"))?;
    let mut tmp = NamedTempFile::new_in(dir)?;
    use std::io::Write;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(perm))?;
    tmp.persist(path).map_err(|e| e.error)?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn extract_reason(err: &OathError) -> &'static str {
    match err {
        OathError::Gate { reason_code, .. } => reason_code,
        _ => REASON_INVALID_SIGNATURE_OR_SCHEMA,
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the lowercase hex SHA-256 digest of `raw` bytes.
pub fn compute_sha256_hex(raw: &[u8]) -> String {
    sha256_hex(raw)
}

fn clean_path(path: &Path) -> PathBuf {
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use oath_core::types::{
        CaseOutcomeStatus, ImplOutcomePayload, InTotoStatement, InTotoSubject, IsolationProperties,
        NullableError, ObservedCase, SourceManifest, IN_TOTO_STATEMENT_TYPE_V1,
        PREDICATE_TYPE_ADMISSION, SCHEMA_VERSION_SOURCE_MANIFEST, SCHEMA_VERSION_VERIFIER_OUTCOME,
        SSHSIG_NAMESPACE_ADMISSION,
    };
    use oath_evidence::dsse::sign_statement;
    use oath_evidence::keys::{generate_ed25519_keypair, parse_openssh_public_key};
    use serde_json::value::RawValue;
    use std::os::unix::fs::symlink;
    use std::sync::Arc;
    use std::thread;
    use tempfile::TempDir;

    fn bind_key_and_outcome(key: &mut ResultCacheKey, out: Option<&mut VerifierOutcome>) {
        let binding = key.compute_observable_binding_digest().unwrap();
        key.observable_inputs_digest = binding.clone();
        if let Some(o) = out {
            o.observable_inputs_digest = binding;
        }
    }

    fn make_key_and_outcome(
        salt: &str,
        trust_domain: &str,
        tier: IsolationTier,
    ) -> (ResultCacheKey, VerifierOutcome) {
        let md = compute_sha256_hex(format!("manifest-{trust_domain}").as_bytes());
        let pol_digest = compute_sha256_hex(b"policy");
        let checked_subj = compute_sha256_hex(b"tested-obj");
        let mut extra = BTreeMap::new();
        extra.insert("mode".to_string(), "strict".to_string());
        let mut key = ResultCacheKey {
            schema: RESULT_CACHE_KEY_SCHEMA.to_string(),
            salt: salt.to_string(),
            project_id: "proj-oath".to_string(),
            trust_domain: trust_domain.to_string(),
            trust_epoch: Counter(1),
            actual_tier: tier,
            subject_kind: SubjectKind::Implementation,
            manifest_digest: md.clone(),
            observable_inputs_digest: String::new(),
            checked_subject_digest: checked_subj.clone(),
            obligation_revision: "rev-1".to_string(),
            purpose: "ci-gate".to_string(),
            group_scope_digest: compute_sha256_hex(b"group-scope"),
            dependency_manifest_digest: compute_sha256_hex(b"deps"),
            applicable_policy_digest: pol_digest.clone(),
            applicable_spec_identity: "spec-v1".to_string(),
            required_inventory_scope_digest: compute_sha256_hex(b"inv-scope"),
            discovery_rule_digest: compute_sha256_hex(b"disc-rule"),
            verifier_id: "verifier-go".to_string(),
            verifier_binary_digest: compute_sha256_hex(b"vbin"),
            checker_digest: compute_sha256_hex(b"checker"),
            invocation_digest: compute_sha256_hex(b"invoc"),
            environment_digest: compute_sha256_hex(b"env"),
            platform: "linux/amd64".to_string(),
            profile: "go-default".to_string(),
            isolation_requirements: "tier2-verified".to_string(),
            replay_requirements: "not_applicable".to_string(),
            allowed_assumptions: Some(vec!["linux-kernel".to_string()]),
            bounds: Counter(100),
            seed: "seed-42".to_string(),
            extra_inputs: extra,
        };
        let mut out = VerifierOutcome {
            schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
            project_id: key.project_id.clone(),
            subject_kind: key.subject_kind,
            manifest_digest: md.clone(),
            purpose: key.purpose.clone(),
            group: "group-a".to_string(),
            obligation_revision: key.obligation_revision.clone(),
            dependency_manifest_digest: key.dependency_manifest_digest.clone(),
            policy_digest: pol_digest,
            spec_identity: key.applicable_spec_identity.clone(),
            trust_epoch: key.trust_epoch,
            salt: key.salt.clone(),
            observable_inputs_digest: String::new(),
            run_id: "run-1".to_string(),
            shard_id: "shard-0".to_string(),
            verifier_id: key.verifier_id.clone(),
            verifier_binary_digest: key.verifier_binary_digest.clone(),
            checker_id: "gotest".to_string(),
            checker_digest: key.checker_digest.clone(),
            invocation_digest: key.invocation_digest.clone(),
            environment_digest: key.environment_digest.clone(),
            platform: key.platform.clone(),
            profile: key.profile.clone(),
            actual_isolation_tier: tier,
            actual_isolation_props: IsolationProperties {
                ephemeral_sandbox: true,
                read_only_inputs: true,
                private_writable_outputs: true,
                clean_home_tmp: true,
                network_denied: true,
                resource_limits_enforced: true,
                external_supervisor: true,
                held_out_controller: tier == IsolationTier::Tier3,
            },
            trust_domain: key.trust_domain.clone(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: String::new(),
            toolchain_constraint: String::new(),
            proof_format: String::new(),
            oracle_independence: "protected_blackbox".to_string(),
            independent_observer: true,
            complete: true,
            bounds: key.bounds,
            seed: key.seed.clone(),
            replay_status: "not_applicable".to_string(),
            observed_assumptions: Some(vec!["linux-kernel".to_string()]),
            permitted_assumptions: None,
            observed_axioms: None,
            permitted_axioms: None,
            domain_verdict: DomainVerdict::Pass,
            execution_error: NullableError::null(),
            design: None,
            implementation: Some(ImplOutcomePayload {
                producing_commit: "a".repeat(40),
                candidate_tree: "b".repeat(40),
                source_manifest: SourceManifest {
                    schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
                    commit_oid: String::new(),
                    tree_oid: "b".repeat(40),
                    entries: Vec::new(),
                    digest: md,
                },
                tested_object_digest: checked_subj,
                build_provenance_digest: String::new(),
                effective_config_digest: compute_sha256_hex(b"eff-cfg"),
                observable_git_inputs: None,
                expected_scope: Some(vec!["pkg/a".to_string()]),
                observed_cases: Some(vec![ObservedCase {
                    id: "TestA".to_string(),
                    package: "pkg/a".to_string(),
                    test: "TestA".to_string(),
                    leaf: "TestA".to_string(),
                    purpose: "ci-gate".to_string(),
                    status: CaseOutcomeStatus::Pass,
                    duration_ms: Counter(0),
                    terminal_count: Counter(1),
                    platform: "linux/amd64".to_string(),
                    independent: true,
                    event_id: String::new(),
                    diagnostic: String::new(),
                }]),
                case_claim_links: None,
            }),
        };
        bind_key_and_outcome(&mut key, Some(&mut out));
        (key, out)
    }

    macro_rules! new_test_signer {
        ($principal:expr, $role:expr, $revoked:expr, $va:expr, $vb:expr) => {{
            let (_, priv_key, pub_line) = generate_ed25519_keypair();
            let (_, key_id) = parse_openssh_public_key(&pub_line).unwrap();
            let signer = SignerIdentity {
                principal: $principal.to_string(),
                role: $role.to_string(),
                public_key: pub_line,
                key_id,
                revoked: $revoked,
                namespaces: vec![SSHSIG_NAMESPACE_VERIFIER.to_string()],
                valid_after: $va,
                valid_before: $vb,
            };
            (priv_key, signer)
        }};
    }

    macro_rules! sign_outcome {
        ($out:expr, $priv:expr, $signer:expr) => {{
            let pred = serde_json::value::to_raw_value($out).unwrap();
            let mut digest = BTreeMap::new();
            digest.insert("sha256".to_string(), $out.manifest_digest.clone());
            let stmt = InTotoStatement {
                statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
                subject: vec![InTotoSubject {
                    name: $out.project_id.clone(),
                    digest,
                }],
                predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
                predicate: pred,
            };
            sign_statement(&stmt, SSHSIG_NAMESPACE_VERIFIER, &$signer.key_id, $priv).unwrap()
        }};
    }

    fn make_opts(
        signer: &SignerIdentity,
        key: &ResultCacheKey,
        req_tier: IsolationTier,
        now: DateTime<Utc>,
    ) -> LookupOptions {
        LookupOptions {
            allowed_signers: vec![signer.clone()],
            expected_salt: key.salt.clone(),
            expected_observable_digest: key.observable_inputs_digest.clone(),
            expected_policy_digest: key.applicable_policy_digest.clone(),
            expected_spec_identity: key.applicable_spec_identity.clone(),
            expected_manifest_digest: key.manifest_digest.clone(),
            expected_trust_epoch: key.trust_epoch,
            required_tier: req_tier,
            now: Some(now),
            ..LookupOptions::default()
        }
    }

    fn new_cache(dir: &Path) -> ResultCache {
        ResultCache::new(dir, true, true).unwrap()
    }

    #[test]
    fn hit_miss_and_kill_switch() {
        let tmp = TempDir::new().unwrap();
        let c = new_cache(&tmp.path().join("oath-cache"));
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (priv_key, signer) = new_test_signer!("ci-verifier", "verifier", false, None, None);
        let (key, out) = make_key_and_outcome("salt-1", "protected-ci", IsolationTier::Tier2);
        let env = sign_outcome!(&out, &priv_key, &signer);
        let opts = make_opts(&signer, &key, IsolationTier::Tier2, now);

        let res = c.lookup(&key, &opts).unwrap();
        assert!(!res.hit);

        c.store(&key, Some(&env), &opts).unwrap();

        let res = c.lookup(&key, &opts).unwrap();
        assert!(res.hit);
        assert_eq!(res.signer.unwrap().principal, "ci-verifier");

        // Bypass flags
        for mode in 0..3 {
            let mut o = opts.clone();
            match mode {
                0 => o.no_cache = true,
                1 => o.fresh_required = true,
                _ => o.unbounded_inputs = true,
            }
            let got = c.lookup(&key, &o).unwrap();
            assert!(!got.hit && got.cold_build);
        }

        // Missing live CI expectations fail closed
        for mode in 0..4 {
            let mut o = opts.clone();
            match mode {
                0 => o.expected_policy_digest.clear(),
                1 => o.expected_spec_identity.clear(),
                2 => o.expected_manifest_digest.clear(),
                _ => o.expected_trust_epoch = Counter(0),
            }
            let got = c.lookup(&key, &o).unwrap();
            assert!(!got.hit);
        }

        // Kill-switch
        c.disable();
        assert!(!c.enabled());
        let res = c.lookup(&key, &opts).unwrap();
        assert!(!res.hit && res.cold_build && res.miss_reason == "cache_disabled");
        c.enable();
        assert!(c.lookup(&key, &opts).unwrap().hit);
    }

    #[test]
    fn all_key_fields_contribute_to_digest() {
        let (base, _) = make_key_and_outcome("salt-1", "domain-a", IsolationTier::Tier2);
        let base_digest = base.digest().unwrap();

        type KeyMutation = (&'static str, fn(&mut ResultCacheKey));
        let mutations: Vec<KeyMutation> = vec![
            ("salt", |k| k.salt = "salt-2".into()),
            ("project_id", |k| k.project_id = "proj-2".into()),
            ("trust_domain", |k| k.trust_domain = "domain-b".into()),
            ("trust_epoch", |k| k.trust_epoch = Counter(2)),
            ("actual_tier", |k| k.actual_tier = IsolationTier::Tier1),
            ("subject_kind", |k| k.subject_kind = SubjectKind::Design),
            ("manifest_digest", |k| {
                k.manifest_digest = compute_sha256_hex(b"other")
            }),
            ("observable_inputs_digest", |k| {
                k.observable_inputs_digest = "other-obs".into()
            }),
            ("checked_subject_digest", |k| {
                k.checked_subject_digest = "other-cs".into()
            }),
            ("obligation_revision", |k| k.obligation_revision = "rev-2".into()),
            ("purpose", |k| k.purpose = "other-purpose".into()),
            ("group_scope_digest", |k| k.group_scope_digest = "other-gs".into()),
            ("dependency_manifest_digest", |k| {
                k.dependency_manifest_digest = "other-dm".into()
            }),
            ("applicable_policy_digest", |k| {
                k.applicable_policy_digest = "other-pol".into()
            }),
            ("applicable_spec_identity", |k| {
                k.applicable_spec_identity = "spec-v2".into()
            }),
            ("required_inventory_scope_digest", |k| {
                k.required_inventory_scope_digest = "other-inv".into()
            }),
            ("discovery_rule_digest", |k| {
                k.discovery_rule_digest = "other-disc".into()
            }),
            ("verifier_id", |k| k.verifier_id = "verifier-2".into()),
            ("verifier_binary_digest", |k| {
                k.verifier_binary_digest = "other-vbin".into()
            }),
            ("checker_digest", |k| k.checker_digest = "other-chk".into()),
            ("invocation_digest", |k| k.invocation_digest = "other-invoc".into()),
            ("environment_digest", |k| k.environment_digest = "other-env".into()),
            ("platform", |k| k.platform = "darwin/arm64".into()),
            ("profile", |k| k.profile = "strict".into()),
            ("isolation_requirements", |k| {
                k.isolation_requirements = "tier3".into()
            }),
            ("replay_requirements", |k| {
                k.replay_requirements = "required".into()
            }),
            ("allowed_assumptions", |k| {
                k.allowed_assumptions = Some(vec!["a".into(), "b".into()])
            }),
            ("bounds", |k| k.bounds = Counter(200)),
            ("seed", |k| k.seed = "seed-99".into()),
            ("extra_inputs", |k| {
                k.extra_inputs.insert("mode".into(), "loose".into());
            }),
        ];

        for (name, mut_fn) in mutations {
            let mut k = base.clone();
            mut_fn(&mut k);
            let got = k.digest().unwrap();
            assert_ne!(
                got, base_digest,
                "mutation of {name} failed to change ResultCacheKey digest"
            );
        }
    }

    #[test]
    fn bound_fields_and_fail_closed_assumptions() {
        let tmp = TempDir::new().unwrap();
        let c = new_cache(&tmp.path().join("oath-cache"));
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (priv_key, signer) = new_test_signer!("ci-verifier", "verifier", false, None, None);

        // 1. None allowed_assumptions enforces ZERO allowed assumptions.
        let (mut k, mut o) = make_key_and_outcome("salt-nil-a", "dom-nil-a", IsolationTier::Tier2);
        k.allowed_assumptions = None;
        o.observed_assumptions = Some(vec!["unproved_axiom".into()]);
        bind_key_and_outcome(&mut k, Some(&mut o));
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier2, now)
            )
            .is_err());

        // 2. checked_subject_digest mismatch rejected.
        let (mut k, mut o) = make_key_and_outcome("salt-subj", "dom-subj", IsolationTier::Tier2);
        k.checked_subject_digest = compute_sha256_hex(b"expected-other");
        bind_key_and_outcome(&mut k, Some(&mut o));
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier2, now)
            )
            .is_err());

        // 3. replay_requirements="replayed" rejects replay_status="unreplayed".
        let (mut k, mut o) = make_key_and_outcome("salt-rep", "dom-rep", IsolationTier::Tier2);
        k.replay_requirements = "replayed".into();
        o.replay_status = "unreplayed".into();
        bind_key_and_outcome(&mut k, Some(&mut o));
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier2, now)
            )
            .is_err());

        // 4. observed_axioms must be subset of permitted_axioms.
        let (mut k, mut o) = make_key_and_outcome("salt-ax", "dom-ax", IsolationTier::Tier2);
        o.observed_axioms = Some(vec!["EvilAxiom".into()]);
        o.permitted_axioms = Some(vec!["propext".into()]);
        bind_key_and_outcome(&mut k, Some(&mut o));
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier2, now)
            )
            .is_err());

        // 5. Tier 2+ requires independent_observer and non-candidate_self.
        let (mut k, mut o) = make_key_and_outcome("salt-obs", "dom-obs", IsolationTier::Tier2);
        o.independent_observer = false;
        o.oracle_independence = "candidate_self".into();
        bind_key_and_outcome(&mut k, Some(&mut o));
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier2, now)
            )
            .is_err());

        // 6. trust_epoch mismatch invalidates lookup.
        let (k, o) = make_key_and_outcome("salt-ep", "dom-ep", IsolationTier::Tier2);
        let mut opts = make_opts(&signer, &k, IsolationTier::Tier2, now);
        c.store(&k, Some(&sign_outcome!(&o, &priv_key, &signer)), &opts)
            .unwrap();
        opts.expected_trust_epoch = Counter(2);
        assert!(!c.lookup(&k, &opts).unwrap().hit);

        // 7. Entry-wrapper substitution rejected.
        let (k_a, o_a) = make_key_and_outcome("salt-sub", "dom-sub", IsolationTier::Tier2);
        let env_a = sign_outcome!(&o_a, &priv_key, &signer);
        let mut k_b = k_a.clone();
        k_b.group_scope_digest = compute_sha256_hex(b"other-scope");
        k_b.extra_inputs.insert("mode".into(), "evil".into());
        let opts_b = make_opts(&signer, &k_b, IsolationTier::Tier2, now);
        assert!(c.store(&k_b, Some(&env_a), &opts_b).is_err());

        // 8. Incomplete outcome or unverified Tier 2 properties rejected on store.
        let (mut k, mut o) = make_key_and_outcome("salt-inc", "dom-inc", IsolationTier::Tier2);
        o.complete = false;
        bind_key_and_outcome(&mut k, Some(&mut o));
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier2, now)
            )
            .is_err());

        let (mut k, mut o) = make_key_and_outcome("salt-unv2", "dom-unv2", IsolationTier::Tier2);
        o.actual_isolation_props.network_denied = false;
        bind_key_and_outcome(&mut k, Some(&mut o));
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier2, now)
            )
            .is_err());

        // 9. Tier 3 symmetry on store when required_tier == Tier3.
        let (k, o) = make_key_and_outcome("salt-t3sym", "dom-t3sym", IsolationTier::Tier2);
        assert!(c
            .store(
                &k,
                Some(&sign_outcome!(&o, &priv_key, &signer)),
                &make_opts(&signer, &k, IsolationTier::Tier3, now)
            )
            .is_err());
    }

    #[test]
    fn rejects_admission_receipt_revoked_expired_salt_leak_and_oversized() {
        let tmp = TempDir::new().unwrap();
        let c = new_cache(&tmp.path().join("oath-cache"));
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let (priv_key, signer) = new_test_signer!("ci-verifier", "verifier", false, None, None);
        let (key, out) = make_key_and_outcome("salt-A", "domain-a", IsolationTier::Tier2);
        let env = sign_outcome!(&out, &priv_key, &signer);
        let opts = make_opts(&signer, &key, IsolationTier::Tier2, now);

        // Reject AdmissionReceipt
        let (_, adm_priv, adm_pub) = generate_ed25519_keypair();
        let (_, adm_key_id) = parse_openssh_public_key(&adm_pub).unwrap();
        let mut adm_subj_digest = BTreeMap::new();
        adm_subj_digest.insert("sha256".to_string(), key.manifest_digest.clone());
        let adm_stmt = InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: "proj-oath".into(),
                digest: adm_subj_digest,
            }],
            predicate_type: PREDICATE_TYPE_ADMISSION.to_string(),
            predicate: RawValue::from_string(r#"{"status":"eligible"}"#.into()).unwrap(),
        };
        let adm_env =
            sign_statement(&adm_stmt, SSHSIG_NAMESPACE_ADMISSION, &adm_key_id, &adm_priv).unwrap();
        assert!(c.store(&key, Some(&adm_env), &opts).is_err());

        c.store(&key, Some(&env), &opts).unwrap();

        // Salt change misses
        let mut salt_opts = opts.clone();
        salt_opts.expected_salt = "salt-B".into();
        let res = c.lookup(&key, &salt_opts).unwrap();
        assert!(!res.hit && res.miss_reason == REASON_SALT_MISMATCH);

        // Revoked signer misses
        let mut rev_signer = signer.clone();
        rev_signer.revoked = true;
        let mut rev_opts = opts.clone();
        rev_opts.allowed_signers = vec![rev_signer];
        assert!(!c.lookup(&key, &rev_opts).unwrap().hit);

        // Expired signer window misses
        let mut exp_signer = signer.clone();
        exp_signer.valid_before = Some(now - Duration::minutes(1));
        let mut exp_opts = opts.clone();
        exp_opts.allowed_signers = vec![exp_signer];
        assert!(!c.lookup(&key, &exp_opts).unwrap().hit);

        // Tier downgrade misses
        let (t1_key, t1_out) = make_key_and_outcome("salt-t1", "domain-t1", IsolationTier::Tier1);
        let t1_env = sign_outcome!(&t1_out, &priv_key, &signer);
        let mut t1_opts = make_opts(&signer, &t1_key, IsolationTier::Tier1, now);
        c.store(&t1_key, Some(&t1_env), &t1_opts).unwrap();
        t1_opts.required_tier = IsolationTier::Tier2;
        let res = c.lookup(&t1_key, &t1_opts).unwrap();
        assert!(!res.hit && res.miss_reason == REASON_UNVERIFIED_ISOLATION);

        // Signed failing outcome injected directly on disk MUST be rejected
        let (fail_key, mut fail_out) =
            make_key_and_outcome("salt-fail", "domain-fail", IsolationTier::Tier2);
        fail_out.domain_verdict = DomainVerdict::Fail;
        let fail_env = sign_outcome!(&fail_out, &priv_key, &signer);
        let fail_digest = fail_key.digest().unwrap();
        let part_dir = c.partition_dir(fail_key.actual_tier, &fail_key.trust_domain);
        create_dir_all_private(&part_dir).unwrap();
        let raw_fail = serde_json::to_vec(&CacheEntry {
            schema_version: RESULT_CACHE_ENTRY_SCHEMA.to_string(),
            key_digest: fail_digest.clone(),
            key: fail_key.normalized_copy(),
            envelope: fail_env,
            stored_at: now,
        })
        .unwrap();
        fs::write(part_dir.join(format!("{fail_digest}.json")), raw_fail).unwrap();
        let res = c
            .lookup(&fail_key, &make_opts(&signer, &fail_key, IsolationTier::Tier2, now))
            .unwrap();
        assert!(!res.hit && res.miss_reason == REASON_REQUIRED_CASE_FAILED);

        // Oversized (>16 MiB) cache entry MUST miss safely
        let (big_key, _) = make_key_and_outcome("salt-big", "domain-big", IsolationTier::Tier2);
        let big_digest = big_key.digest().unwrap();
        let big_part = c.partition_dir(big_key.actual_tier, &big_key.trust_domain);
        create_dir_all_private(&big_part).unwrap();
        let f = File::create(big_part.join(format!("{big_digest}.json"))).unwrap();
        f.set_len(MAX_CACHE_ENTRY_BYTES + 1024).unwrap();
        let res = c
            .lookup(&big_key, &make_opts(&signer, &big_key, IsolationTier::Tier2, now))
            .unwrap();
        assert!(!res.hit);
    }

    #[test]
    fn physical_isolation_tier3_symlinks_and_ci_paths() {
        let tmp = TempDir::new().unwrap();

        // 1. Local user cache path rejected in CI mode.
        assert!(ResultCache::new("/home/alice/.cache/oath", true, true).is_err());

        // 2. Group/world-writable base dir rejected.
        let writable = tmp.path().join("writable");
        fs::create_dir_all(&writable).unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ResultCache::new(&writable, true, true).is_err());

        // 2b. Symlink baseDir rejected.
        let real_base = tmp.path().join("real-base");
        fs::create_dir_all(&real_base).unwrap();
        fs::set_permissions(&real_base, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_base = tmp.path().join("sym-base");
        symlink(&real_base, &sym_base).unwrap();
        assert!(ResultCache::new(&sym_base, true, true).is_err());

        // 3. Tier 3 preserves cold starts.
        let base_dir = tmp.path().join("clean-cache");
        let c = new_cache(&base_dir);
        let (priv_key, signer) = new_test_signer!("ci-verifier", "verifier", false, None, None);
        let now = Utc::now();
        let (t3_key, t3_out) = make_key_and_outcome("salt-t3", "held-out", IsolationTier::Tier3);
        let t3_env = sign_outcome!(&t3_out, &priv_key, &signer);
        let t3_opts = make_opts(&signer, &t3_key, IsolationTier::Tier3, now);
        let err = c.store(&t3_key, Some(&t3_env), &t3_opts).unwrap_err();
        assert!(matches!(
            err,
            OathError::Gate {
                reason_code: REASON_CACHE_ISOLATION_VIOLATION,
                ..
            }
        ));
        let res = c.lookup(&t3_key, &t3_opts).unwrap();
        assert!(!res.hit && res.cold_build && res.miss_reason == "tier3_cold_start");

        // 4. Symlinked entry escaping partition dir MUST be rejected.
        let (t2_key, t2_out) = make_key_and_outcome("salt-sym", "domain-sym", IsolationTier::Tier2);
        let t2_env = sign_outcome!(&t2_out, &priv_key, &signer);
        let t2_opts = make_opts(&signer, &t2_key, IsolationTier::Tier2, now);
        c.store(&t2_key, Some(&t2_env), &t2_opts).unwrap();
        let outside = tmp.path().join("escape.json");
        fs::write(&outside, b"{}").unwrap();
        let part_dir = c.partition_dir(t2_key.actual_tier, &t2_key.trust_domain);
        let digest = t2_key.digest().unwrap();
        let entry_path = part_dir.join(format!("{digest}.json"));
        fs::remove_file(&entry_path).unwrap();
        symlink(&outside, &entry_path).unwrap();
        let err = c.lookup(&t2_key, &t2_opts).unwrap_err();
        assert!(err.to_string().contains(REASON_CACHE_ISOLATION_VIOLATION));

        // 5. Symlinked .cache.lock MUST be rejected.
        let (lock_key, lock_out) =
            make_key_and_outcome("salt-sym-lock", "domain-sym-lock", IsolationTier::Tier2);
        let lock_part = c.partition_dir(lock_key.actual_tier, &lock_key.trust_domain);
        create_dir_all_private(&lock_part).unwrap();
        symlink(&outside, lock_part.join(".cache.lock")).unwrap();
        let lock_opts = make_opts(&signer, &lock_key, IsolationTier::Tier2, now);
        assert!(c
            .store(
                &lock_key,
                Some(&sign_outcome!(&lock_out, &priv_key, &signer)),
                &lock_opts
            )
            .is_err());
        assert!(c.lookup(&lock_key, &lock_opts).is_err());

        // 6. Symlinked trust_domain partition directory escaping base_dir MUST be rejected.
        let ext_part = tmp.path().join("external/tier2/domain-esc");
        fs::create_dir_all(&ext_part).unwrap();
        fs::set_permissions(&ext_part, fs::Permissions::from_mode(0o700)).unwrap();
        let tier2_dir = base_dir.join("tier2");
        create_dir_all_private(&tier2_dir).unwrap();
        symlink(&ext_part, tier2_dir.join("domain-esc")).unwrap();
        let (esc_key, esc_out) =
            make_key_and_outcome("salt-esc", "domain-esc", IsolationTier::Tier2);
        let esc_opts = make_opts(&signer, &esc_key, IsolationTier::Tier2, now);
        assert!(c
            .store(
                &esc_key,
                Some(&sign_outcome!(&esc_out, &priv_key, &signer)),
                &esc_opts
            )
            .is_err());
        assert!(c.lookup(&esc_key, &esc_opts).is_err());

        // 7. Symlinked tier1 dir MUST be rejected.
        let tier1_ext = tmp.path().join("external-tier1");
        fs::create_dir_all(&tier1_ext).unwrap();
        fs::set_permissions(&tier1_ext, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&tier1_ext, base_dir.join("tier1")).unwrap();
        let (t1_key, t1_out) =
            make_key_and_outcome("salt-t1esc", "domain-t1esc", IsolationTier::Tier1);
        let t1_opts = make_opts(&signer, &t1_key, IsolationTier::Tier1, now);
        assert!(c
            .store(
                &t1_key,
                Some(&sign_outcome!(&t1_out, &priv_key, &signer)),
                &t1_opts
            )
            .is_err());
    }

    #[test]
    fn concurrent_access() {
        let tmp = TempDir::new().unwrap();
        let c = Arc::new(new_cache(&tmp.path().join("race-cache")));
        let (priv_key, signer) = new_test_signer!("ci-verifier", "verifier", false, None, None);
        let (key, out) = make_key_and_outcome("salt-race", "domain-race", IsolationTier::Tier2);
        let env = Arc::new(sign_outcome!(&out, &priv_key, &signer));
        let opts = Arc::new(make_opts(&signer, &key, IsolationTier::Tier2, Utc::now()));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let c1 = Arc::clone(&c);
            let k1 = key.clone();
            let e1 = Arc::clone(&env);
            let o1 = Arc::clone(&opts);
            handles.push(thread::spawn(move || {
                let _ = c1.store(&k1, Some(&e1), &o1);
            }));
            let c2 = Arc::clone(&c);
            let k2 = key.clone();
            let o2 = Arc::clone(&opts);
            handles.push(thread::spawn(move || {
                let _ = c2.lookup(&k2, &o2);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }
}
