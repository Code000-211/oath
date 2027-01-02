//! Tier-2 isolated execution launcher backed by bubblewrap (`bwrap`) and an
//! out-of-sandbox DSSE outcome attestor.
//!
//! Exact behavioral and wire-format port of `internal/sandbox/sandbox.go`.
//!
//! Security properties enforced (docs/SPEC.md §2, §5, R27, R36, R45, R46, R62):
//! - Only pinned system bwrap paths (`/usr/bin/bwrap`, `/bin/bwrap`) are accepted;
//!   ambient untrusted PATH is never consulted for the sandbox binary.
//! - Minimal explicit mount namespace (NO `--ro-bind / /`): host directories
//!   containing signing keys, tokens, or secrets are absent inside the sandbox.
//! - Source checkouts are materialized fresh via `GitSession::materialize_isolated_checkout`
//!   and mounted strictly read-only (`--ro-bind <srcDir> /work`).
//! - Private writable ephemeral `/home`, `/tmp`, and `/cache` directories are
//!   created per invocation and destroyed on return.
//! - Network, IPC, PID, and UTS namespaces are unshared (`--unshare-net`, etc.).
//! - Environment is cleared via `--clearenv` and populated strictly through
//!   `oath_runner::env::build_minimal_env` plus sandbox-managed
//!   `HOME`/`TMPDIR`/`GOCACHE`/`GOPATH`/`GOTOOLCHAIN`/`PATH`.
//! - Resource limits (`RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_AS`,
//!   `RLIMIT_NPROC`) are enforced inside the isolated child before exec.
//! - Signing keys NEVER enter the sandbox config, environment, or mount tree;
//!   DSSE signing occurs strictly outside the sandbox after validation.

use ed25519_dalek::SigningKey;
use git_core::{GitSession, Oid};
use oath_core::jcs::{canonical_json_and_sha256, canonicalize_json, sha256_hex};
use oath_core::manifest::build_source_manifest;
use oath_core::types::{
    CaseOutcomeStatus, Counter, DSSEEnvelope, DomainVerdict, GateStatus, ImplOutcomePayload,
    InTotoStatement, InTotoSubject, IsolationProperties, IsolationTier, NullableError, OathError,
    PlatformRule, RunResult, SubjectKind, VerifierOutcome, IN_TOTO_STATEMENT_TYPE_V1,
    PREDICATE_TYPE_VERIFIER_OUTCOME, REASON_INCOMPLETE_EXECUTION, REASON_INFRA_FAULT,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_POLICY_VIOLATION, REASON_SALT_MISMATCH,
    REASON_STREAM_TRUNCATED, REASON_UNVERIFIED_ISOLATION, SCHEMA_VERSION_VERIFIER_OUTCOME,
    SSHSIG_NAMESPACE_VERIFIER,
};
use oath_evidence::dsse::sign_statement;
use oath_evidence::validate::validate_verifier_outcome;
use oath_runner::adapter::gotest::{Adapter as GoTestAdapterImpl, GoTestAdapter, GoTestParseOptions};
use oath_runner::adapter::is_case_platform_exempt;
use oath_runner::env::{build_minimal_env, is_blocked_env_var};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const DEFAULT_MAX_STDERR_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const DEFAULT_CPU_SECONDS: i64 = 300;
const DEFAULT_MAX_FILE_SIZE_BYTES: i64 = 256 * 1024 * 1024; // 256 MiB
const DEFAULT_MAX_OPEN_FILES: i64 = 1024;
const DEFAULT_MEMORY_BYTES: i64 = 8 * 1024 * 1024 * 1024; // 8 GiB virtual address space (RLIMIT_AS)
const DEFAULT_MAX_PROCS: i64 = 4096; // RLIMIT_NPROC
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_SANDBOX_PATH: &str = "/usr/local/go/bin:/usr/bin:/bin";
const RO_INPUTS_PREFIX: &str = "/ro-inputs/";

const PINNED_BWRAP_PATHS: &[&str] = &["/usr/bin/bwrap", "/bin/bwrap"];
const PINNED_GO_PATHS: &[&str] = &["/usr/local/go/bin/go", "/usr/bin/go"];

/// Kernel rlimits applied inside the sandbox before exec.
///
/// Field names serialize in Go's exact default struct casing so `InvocationDigest`
/// matches `internal/sandbox/sandbox.go` byte-for-byte.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    #[serde(rename = "CPUSeconds")]
    pub cpu_seconds: i64,
    #[serde(rename = "MaxFileSizeBytes")]
    pub max_file_size_bytes: i64,
    #[serde(rename = "MaxOpenFiles")]
    pub max_open_files: i64,
    #[serde(rename = "MemoryBytes")]
    pub memory_bytes: i64,
    #[serde(rename = "MaxProcs")]
    pub max_procs: i64,
}

impl ResourceLimits {
    /// Returns concrete non-zero default limits for all Tier-2 resource controls.
    pub fn default_limits() -> Self {
        Self {
            cpu_seconds: DEFAULT_CPU_SECONDS,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            max_open_files: DEFAULT_MAX_OPEN_FILES,
            memory_bytes: DEFAULT_MEMORY_BYTES,
            max_procs: DEFAULT_MAX_PROCS,
        }
    }

    pub(crate) fn normalized(self) -> Self {
        Self {
            cpu_seconds: if self.cpu_seconds <= 0 {
                DEFAULT_CPU_SECONDS
            } else {
                self.cpu_seconds
            },
            max_file_size_bytes: if self.max_file_size_bytes <= 0 {
                DEFAULT_MAX_FILE_SIZE_BYTES
            } else {
                self.max_file_size_bytes
            },
            max_open_files: if self.max_open_files <= 0 {
                DEFAULT_MAX_OPEN_FILES
            } else {
                self.max_open_files
            },
            memory_bytes: if self.memory_bytes <= 0 {
                DEFAULT_MEMORY_BYTES
            } else {
                self.memory_bytes
            },
            max_procs: if self.max_procs <= 0 {
                DEFAULT_MAX_PROCS
            } else {
                self.max_procs
            },
        }
    }

    fn shell_prefix(self) -> String {
        let n = self.normalized();
        let blocks = (n.max_file_size_bytes + 511) / 512;
        let mem_kb = (n.memory_bytes + 1023) / 1024;
        format!(
            "ulimit -t {} && ulimit -f {} && ulimit -n {} && ulimit -v {} && if (ulimit -u >/dev/null 2>&1); then ulimit -u {}; else ulimit -p {}; fi && exec \"$@\"",
            n.cpu_seconds, blocks, n.max_open_files, mem_kb, n.max_procs, n.max_procs
        )
    }
}

/// Returns concrete non-zero default limits for all Tier-2 resource controls.
pub fn default_resource_limits() -> ResourceLimits {
    ResourceLimits::default_limits()
}

/// Configures one isolated Tier-2 Go test execution.
///
/// Intentionally contains NO signing key or credential fields.
#[derive(Debug, Clone, Default)]
pub struct RunConfig {
    pub project_id: String,
    pub run_id: String,
    pub shard_id: String,
    /// Preferred: materialized fresh via `GitSession::materialize_isolated_checkout`.
    pub repo_dir: PathBuf,
    /// Required when `repo_dir` is non-empty (40- or 64-char lowercase hex commit OID).
    pub commit_oid: String,
    /// Fallback pre-materialized directory when `repo_dir` is empty.
    pub source_dir: PathBuf,
    pub packages: Vec<String>,
    pub go_test_args: Vec<String>,
    pub allowed_env: BTreeMap<String, String>,
    /// Optional hostDir -> sandboxDest (mounted strictly `--ro-bind` under `/ro-inputs/<name>`).
    pub read_only_mounts: BTreeMap<String, String>,
    pub platform: String,
    pub profile: String,
    pub purpose: String,
    pub group: String,
    pub trust_domain: String,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    /// Authorized package/partition search scope (R33).
    pub expected_packages: Vec<String>,
    /// Inherited required case IDs.
    pub expected_scope: Vec<String>,
    pub pre_declared_platforms: BTreeMap<String, PlatformRule>,
    /// `caseID -> [claimID]` (R32).
    pub claim_mappings: BTreeMap<String, Vec<String>>,
}

/// Configures an end-to-end sandboxed verification run plus out-of-sandbox DSSE
/// attestation of the resulting `VerifierOutcome`.
pub struct AttestConfig<'a> {
    pub run: RunConfig,
    /// Optional trusted memoized `GitSession` bound to `run.repo_dir`.
    pub git: Option<&'a GitSession>,
    pub allow_submodules: bool,
    pub allow_lfs: bool,
    pub obligation_revision: String,
    pub dependency_manifest_digest: String,
    pub policy_digest: String,
    pub spec_identity: String,
    pub trust_epoch: Counter,
    pub salt: String,
    pub verifier_id: String,
    pub checker_id: String,
    pub oracle_independence: String,
    pub effective_config_digest: String,
    pub bounds: Counter,
    pub replay_status: String,
    pub key_id: String,
    /// NEVER enters sandbox env or mounts!
    pub signing_key: SigningKey,
}

/// Expected invocation, checker, and verifier binary digests computed without
/// launching `bwrap` (used by verified outcome reuse, R62 / P3-P0-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedInvocationDigests {
    pub invocation_digest: String,
    pub checker_digest: String,
    pub verifier_binary_digest: String,
}

/// Executes Go tests inside an ephemeral bubblewrap sandbox supervised from outside.
pub struct Tier2Launcher {
    pub bwrap_path: String,
    pub go_bin: String,
    pub go_root: String,
    pub adapter: Arc<dyn GoTestAdapter>,
    pub limits: ResourceLimits,
}

impl Tier2Launcher {
    /// Probes pinned system `bwrap` and Go binaries and constructs a `Tier2Launcher`
    /// configured with verified isolation support.
    pub fn new() -> Result<(Self, IsolationProperties), OathError> {
        let (props, bwrap_path) = probe_tier2()?;
        let (go_bin, go_root) = resolve_pinned_go()?;
        Ok((
            Self {
                bwrap_path,
                go_bin,
                go_root,
                adapter: Arc::new(GoTestAdapterImpl::new()),
                limits: ResourceLimits::default_limits(),
            },
            props,
        ))
    }

    /// Executes `go test -json -count=1` inside an ephemeral `bwrap` sandbox over a
    /// fresh materialized Git checkout and parses stdout via the external adapter.
    pub fn run_sandboxed(
        &self,
        cfg: &RunConfig,
    ) -> Result<(RunResult, IsolationProperties), OathError> {
        if self.bwrap_path.is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_UNVERIFIED_ISOLATION,
                "Tier2Launcher missing verified bwrap_path",
                false,
            ));
        }
        let (pinned_go_bin, pinned_go_root) = resolve_pinned_go()?;
        let go_bin = if !self.go_bin.is_empty() {
            let resolved = fs::canonicalize(&self.go_bin).map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "configured go_bin {:?} does not match pinned Go binary {:?}: {e}",
                        self.go_bin, pinned_go_bin
                    ),
                    false,
                )
            })?;
            let resolved_str = resolved.to_string_lossy().into_owned();
            if resolved_str != pinned_go_bin {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "configured go_bin {:?} does not match pinned Go binary {:?}",
                        self.go_bin, pinned_go_bin
                    ),
                    false,
                ));
            }
            resolved_str
        } else {
            pinned_go_bin
        };

        if !self.go_root.is_empty()
            && clean_path_str(&self.go_root) != clean_path_str(&pinned_go_root)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "configured go_root {:?} does not match pinned Go root {:?}",
                    self.go_root, pinned_go_root
                ),
                false,
            ));
        }
        let go_root = pinned_go_root;

        // Enforce immutable commit OID whenever repo_dir is provided (P0-03).
        if !cfg.repo_dir.as_os_str().is_empty() && !is_valid_commit_oid(&cfg.commit_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "commit_oid {:?} must be an immutable 40- or 64-character lowercase hex Git commit OID",
                    cfg.commit_oid
                ),
                false,
            ));
        }

        // Strictly allowlist go_test_args before touching the sandbox (P0-02).
        let go_args = build_protected_go_test_args(&cfg.go_test_args, &cfg.packages)?;

        // Canonicalize, restrict, sort, and digest read_only_mounts (P0-01, P2-01).
        let ro_mounts = canonicalize_and_hash_read_only_mounts(&cfg.read_only_mounts)?;

        // Reject flag injection via positional package arguments.
        for pkg in &cfg.packages {
            if pkg.starts_with('-') {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("package argument {pkg:?} must not start with '-'"),
                    false,
                ));
            }
        }

        // Validate caller-supplied allowed_env strictly through build_minimal_env FIRST,
        // and reject dangerous loader/compiler/runner/Git overrides even if caller supplied them.
        for k in cfg.allowed_env.keys() {
            if k != "PATH" && k != "GOTOOLCHAIN" && is_blocked_env_var(k) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("blocked environment override {k:?} rejected inside sandbox"),
                    false,
                ));
            }
        }
        let (base_env_entries, _) = build_minimal_env(&cfg.allowed_env, &BTreeMap::new())?;

        // Verify isolation properties genuinely match what we are about to enforce.
        let (props, probed_bwrap) = probe_tier2_with_limits(self.limits)?;
        if probed_bwrap != self.bwrap_path {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_UNVERIFIED_ISOLATION,
                format!(
                    "configured bwrap {:?} differs from verified pinned path {:?}",
                    self.bwrap_path, probed_bwrap
                ),
                false,
            ));
        }

        // Create ephemeral workspace root holding private /home, /tmp, /cache, and fresh checkout.
        let ephemeral = tempfile::Builder::new()
            .prefix("oath-tier2-")
            .tempdir()
            .map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create ephemeral sandbox dir: {e}"),
                    false,
                )
            })?;

        let priv_home = ephemeral.path().join("home");
        let priv_tmp = ephemeral.path().join("tmp");
        let priv_cache = ephemeral.path().join("cache");
        for d in [&priv_home, &priv_tmp, &priv_cache] {
            fs::create_dir_all(d).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("sandbox: create private dir {}: {e}", d.display()),
                    false,
                )
            })?;
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
        }

        let src_dir = if !cfg.repo_dir.as_os_str().is_empty() && !cfg.commit_oid.is_empty() {
            let src = ephemeral.path().join("src");
            let session = GitSession::open(&cfg.repo_dir)?;
            let oid = Oid::from_hex_for_kind(&cfg.commit_oid, session.hash_kind()).map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("sandbox: invalid commit OID {:?}: {e}", cfg.commit_oid),
                    false,
                )
            })?;
            session.materialize_isolated_checkout(oid, &src)?;
            src
        } else if !cfg.source_dir.as_os_str().is_empty() {
            let resolved = fs::canonicalize(&cfg.source_dir).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("sandbox: resolve source_dir: {e}"),
                    false,
                )
            })?;
            let meta = fs::metadata(&resolved).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("sandbox: stat source_dir {}: {e}", resolved.display()),
                    false,
                )
            })?;
            if !meta.is_dir() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("sandbox: source_dir {:?} is not a directory", resolved),
                    false,
                ));
            }
            resolved
        } else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "sandbox: either (repo_dir, commit_oid) or source_dir is required",
                false,
            ));
        };

        // Build sandbox-internal env: start from validated base_env_entries, then strictly
        // override HOME/TMPDIR/GOCACHE/GOPATH/GOTOOLCHAIN/PATH to sandbox-internal paths.
        let mut env_map = BTreeMap::new();
        for kv in &base_env_entries {
            if let Some((k, v)) = kv.split_once('=') {
                env_map.insert(k.to_string(), v.to_string());
            }
        }
        let go_bin_dir = Path::new(&go_bin)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let sandbox_path = format!("{go_bin_dir}:/usr/local/go/bin:/usr/bin:/bin");
        env_map.insert("PATH".to_string(), sandbox_path);
        env_map.insert("HOME".to_string(), "/home".to_string());
        env_map.insert("TMPDIR".to_string(), "/tmp".to_string());
        env_map.insert("GOCACHE".to_string(), "/cache".to_string());
        env_map.insert("GOPATH".to_string(), "/home/go".to_string());
        env_map.insert("GOTOOLCHAIN".to_string(), "local".to_string());

        let env_digest = hash_env_map(&env_map);

        // Construct bwrap arguments.
        let mut bwrap_args = base_minimal_root_args(&go_root);
        bwrap_args.extend([
            "--ro-bind".to_string(),
            src_dir.to_string_lossy().into_owned(),
            "/work".to_string(),
            "--bind".to_string(),
            priv_home.to_string_lossy().into_owned(),
            "/home".to_string(),
            "--bind".to_string(),
            priv_tmp.to_string_lossy().into_owned(),
            "/tmp".to_string(),
            "--bind".to_string(),
            priv_cache.to_string_lossy().into_owned(),
            "/cache".to_string(),
            "--chdir".to_string(),
            "/work".to_string(),
        ]);

        // Mount explicitly approved read-only host inputs in deterministic order
        // strictly under /ro-inputs/<name> (P0-01, P2-01).
        for m in &ro_mounts {
            bwrap_args.push("--ro-bind".to_string());
            bwrap_args.push(m.host_path.clone());
            bwrap_args.push(m.dest.clone());
        }

        for (k, v) in &env_map {
            bwrap_args.push("--setenv".to_string());
            bwrap_args.push(k.clone());
            bwrap_args.push(v.clone());
        }

        bwrap_args.extend([
            "/bin/sh".to_string(),
            "-c".to_string(),
            self.limits.shell_prefix(),
            "--".to_string(),
            go_bin.clone(),
        ]);
        bwrap_args.extend(go_args.clone());

        let command_digest = sha256_file(&go_bin).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sandbox: hash go binary: {e}"),
                false,
            )
        })?;
        let mount_digests = mount_digest_slice(&ro_mounts);
        let (_, inv_digest) = canonical_json_and_sha256(&InvocationDigestPayload {
            bwrap_path: &self.bwrap_path,
            go_bin: &go_bin,
            args: &go_args,
            limits: self.limits.normalized(),
            platform: &cfg.platform,
            profile: &cfg.profile,
            purpose: &cfg.purpose,
            group: &cfg.group,
            read_only_mounts: mount_digests,
        })?;

        let mut res = RunResult {
            run_id: cfg.run_id.clone(),
            exit_code: 0,
            timed_out: false,
            stream_truncated: false,
            stream_closed_cleanly: false,
            infra_fault: false,
            infra_fault_reason: String::new(),
            environment_digest: env_digest,
            invocation_digest: inv_digest,
            command_digest,
            raw_stdout: Vec::new(),
            raw_stderr: Vec::new(),
            observed_cases: Vec::new(),
            case_claim_links: Vec::new(),
            unmapped_claims: Vec::new(),
            execution_error: NullableError::some(REASON_INCOMPLETE_EXECUTION),
            domain_verdict: DomainVerdict::Unknown,
        };

        let timeout = if cfg.timeout.is_zero() {
            DEFAULT_TIMEOUT
        } else {
            cfg.timeout
        };
        let max_out = if cfg.max_output_bytes == 0 {
            DEFAULT_MAX_OUTPUT_BYTES
        } else {
            cfg.max_output_bytes
        };
        let max_err = if cfg.max_output_bytes > 0 && cfg.max_output_bytes < DEFAULT_MAX_STDERR_BYTES
        {
            cfg.max_output_bytes
        } else {
            DEFAULT_MAX_STDERR_BYTES
        };

        let mut cmd = Command::new(&self.bwrap_path);
        cmd.args(&bwrap_args).env_clear();

        let output = match run_command_bounded(&mut cmd, timeout, max_out, max_err) {
            Ok(out) => out,
            Err(e) => {
                res.exit_code = -1;
                res.infra_fault = true;
                res.infra_fault_reason = e.to_string();
                res.stream_closed_cleanly = false;
                res.execution_error = NullableError::some(REASON_INFRA_FAULT);
                res.domain_verdict = DomainVerdict::Unknown;
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("sandbox: spawn bwrap failed: {e}"),
                    true,
                ));
            }
        };

        res.raw_stdout = output.stdout;
        res.raw_stderr = output.stderr;
        res.stream_truncated = output.stdout_truncated;

        if output.timed_out {
            res.timed_out = true;
            res.stream_closed_cleanly = false;
            res.exit_code = -1;
            res.execution_error = NullableError::some("timeout");
            res.domain_verdict = DomainVerdict::Timeout;
            return Ok((res, props));
        }

        if let Some(status) = output.status {
            res.exit_code = status.code().unwrap_or(-1);
        }

        if res.stream_truncated {
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_STREAM_TRUNCATED);
            res.domain_verdict = DomainVerdict::Unknown;
            return Ok((res, props));
        }

        res.stream_closed_cleanly = true;
        let opts = GoTestParseOptions {
            platform: cfg.platform.clone(),
            purpose: cfg.purpose.clone(),
            independent_observer: true,
            expected_packages: cfg.expected_packages.clone(),
            expected_cases: cfg.expected_scope.clone(),
            pre_declared_platforms: cfg.pre_declared_platforms.clone(),
            claim_mappings: cfg.claim_mappings.clone(),
        };

        let mut cursor = Cursor::new(&res.raw_stdout);
        let parse_res = match self.adapter.parse_stream(&mut cursor, &opts) {
            Ok(parsed) => parsed,
            Err(_) => {
                res.stream_closed_cleanly = false;
                res.execution_error = NullableError::some(REASON_INCOMPLETE_EXECUTION);
                res.domain_verdict = DomainVerdict::Unknown;
                return Ok((res, props));
            }
        };

        res.observed_cases = parse_res.observed_cases;
        res.case_claim_links = parse_res.case_claim_links;
        res.unmapped_claims = parse_res.unmapped_claims;

        if !parse_res.stream_valid {
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_INCOMPLETE_EXECUTION);
            res.domain_verdict = DomainVerdict::Unknown;
            return Ok((res, props));
        }

        res.execution_error = NullableError::null();
        if !parse_res.build_failed_pkgs.is_empty()
            || !parse_res.early_exit_pkgs.is_empty()
            || parse_res.zero_case_suite
            || !parse_res.duplicate_cases.is_empty()
            || !parse_res.missing_cases.is_empty()
            || !res.unmapped_claims.is_empty()
        {
            res.domain_verdict = DomainVerdict::Fail;
            return Ok((res, props));
        }
        for link in &res.case_claim_links {
            if !link.satisfied {
                res.domain_verdict = DomainVerdict::Fail;
                return Ok((res, props));
            }
        }
        for obs in &res.observed_cases {
            match obs.status {
                CaseOutcomeStatus::Pass => continue,
                CaseOutcomeStatus::Skip => {
                    if is_case_platform_exempt(&obs.id, &cfg.platform, &cfg.pre_declared_platforms)
                    {
                        continue;
                    }
                    res.domain_verdict = DomainVerdict::Fail;
                    return Ok((res, props));
                }
                _ => {
                    res.domain_verdict = DomainVerdict::Fail;
                    return Ok((res, props));
                }
            }
        }
        if res.exit_code != 0 {
            res.domain_verdict = DomainVerdict::Fail;
            return Ok((res, props));
        }
        res.domain_verdict = DomainVerdict::Pass;
        Ok((res, props))
    }

    /// Executes the isolated Tier-2 run over a Git commit, constructs a complete
    /// `VerifierOutcome`, validates it via `oath_evidence::validate_verifier_outcome`,
    /// and signs the in-toto Statement v1 DSSE envelope OUTSIDE the sandbox.
    pub fn attest_run(
        &self,
        cfg: &AttestConfig<'_>,
    ) -> Result<(VerifierOutcome, DSSEEnvelope), OathError> {
        if cfg.run.repo_dir.as_os_str().is_empty() || cfg.run.commit_oid.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "sandbox: attest_run requires run.repo_dir and run.commit_oid",
                false,
            ));
        }
        if !is_valid_commit_oid(&cfg.run.commit_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "attest_run commit_oid {:?} must be an immutable 40- or 64-character lowercase hex Git commit OID",
                    cfg.run.commit_oid
                ),
                false,
            ));
        }
        if cfg.salt.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SALT_MISMATCH,
                "attest_run requires non-empty salt",
                false,
            ));
        }
        if cfg.policy_digest.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "attest_run requires non-empty policy_digest",
                false,
            ));
        }
        if cfg.spec_identity.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "attest_run requires non-empty spec_identity",
                false,
            ));
        }

        let ro_mounts = canonicalize_and_hash_read_only_mounts(&cfg.run.read_only_mounts)?;

        let abs_run_repo = if cfg.run.repo_dir.is_absolute() {
            cfg.run.repo_dir.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&cfg.run.repo_dir))
                .unwrap_or_else(|_| cfg.run.repo_dir.clone())
        };

        let owned_session;
        let session = match cfg.git {
            Some(g) if g.repo_root() == abs_run_repo => g,
            _ => {
                owned_session = GitSession::open(&cfg.run.repo_dir)?;
                &owned_session
            }
        };

        let oid =
            Oid::from_hex_for_kind(&cfg.run.commit_oid, session.hash_kind()).map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("sandbox: invalid commit OID {:?}: {e}", cfg.run.commit_oid),
                    false,
                )
            })?;
        let commit_snap = session.open_commit(oid)?;
        let built =
            build_source_manifest(session, &commit_snap, cfg.allow_submodules, cfg.allow_lfs)?;
        let manifest = built.manifest;

        let (run_res, props) = self.run_sandboxed(&cfg.run)?;

        let platform = if cfg.run.platform.is_empty() {
            default_platform()
        } else {
            cfg.run.platform.clone()
        };
        let profile = if cfg.run.profile.is_empty() {
            "go-core".to_string()
        } else {
            cfg.run.profile.clone()
        };
        let purpose = if cfg.run.purpose.is_empty() {
            "contract".to_string()
        } else {
            cfg.run.purpose.clone()
        };
        let group = if cfg.run.group.is_empty() {
            "grp-main".to_string()
        } else {
            cfg.run.group.clone()
        };
        let shard_id = if cfg.run.shard_id.is_empty() {
            "shard-0".to_string()
        } else {
            cfg.run.shard_id.clone()
        };
        let trust_domain = if cfg.run.trust_domain.is_empty() {
            "ci-tier2".to_string()
        } else {
            cfg.run.trust_domain.clone()
        };
        let verifier_id = if cfg.verifier_id.is_empty() {
            "gotest-tier2".to_string()
        } else {
            cfg.verifier_id.clone()
        };
        let checker_id = if cfg.checker_id.is_empty() {
            "gotest".to_string()
        } else {
            cfg.checker_id.clone()
        };
        let oracle_ind = if cfg.oracle_independence.is_empty() {
            "protected_blackbox".to_string()
        } else {
            cfg.oracle_independence.clone()
        };
        let replay_status = if cfg.replay_status.is_empty() {
            "not_applicable".to_string()
        } else {
            cfg.replay_status.clone()
        };
        let obl_rev = if cfg.obligation_revision.is_empty() {
            "rev-1".to_string()
        } else {
            cfg.obligation_revision.clone()
        };
        let bounds = if cfg.bounds.0 == 0 {
            Counter(1)
        } else {
            cfg.bounds
        };

        let mut verifier_bin_digest = run_res.command_digest.clone();
        if let Ok(exe) = std::env::current_exe()
            && let Ok(d) = sha256_file(&exe)
        {
            verifier_bin_digest = d;
        }
        let bwrap_digest = sha256_file(&self.bwrap_path).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sandbox: hash bwrap binary: {e}"),
                false,
            )
        })?;
        let checker_digest = sha256_hex(
            format!("gotest-adapter-v1|{bwrap_digest}|{}", run_res.command_digest).as_bytes(),
        );

        let dep_digest = if cfg.dependency_manifest_digest.is_empty() {
            sha256_hex(format!("deps|{}", manifest.digest).as_bytes())
        } else {
            cfg.dependency_manifest_digest.clone()
        };
        let policy_digest = cfg.policy_digest.trim().to_string();
        let spec_identity = cfg.spec_identity.trim().to_string();
        let eff_cfg_digest = if cfg.effective_config_digest.is_empty() {
            sha256_hex(
                format!("{}|{}", run_res.environment_digest, run_res.invocation_digest).as_bytes(),
            )
        } else {
            cfg.effective_config_digest.clone()
        };

        let (_, obs_inputs_digest) = canonical_json_and_sha256(&ObservableInputsPayload {
            manifest_digest: &manifest.digest,
            commit_oid: &cfg.run.commit_oid,
            tree_oid: &manifest.tree_oid,
            salt: &cfg.salt,
            environment_digest: &run_res.environment_digest,
            invocation_digest: &run_res.invocation_digest,
            platform: &platform,
            profile: &profile,
            purpose: &purpose,
            read_only_mounts: mount_digest_slice(&ro_mounts),
        })?;

        let actual_tier = if props.verified_tier2() {
            IsolationTier::Tier2
        } else {
            IsolationTier::Tier1
        };

        // Preserve pre-declared expected_scope explicitly as the union of authorized
        // search packages (expected_packages) and inherited required cases (expected_scope),
        // without ever backfilling from observed cases (P1-03, R33).
        let mut scope_set = BTreeSet::new();
        for pkg in &cfg.run.expected_packages {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() {
                scope_set.insert(trimmed.to_string());
            }
        }
        for sc in &cfg.run.expected_scope {
            let trimmed = sc.trim();
            if !trimmed.is_empty() {
                scope_set.insert(trimmed.to_string());
            }
        }
        let expected_scope = if scope_set.is_empty() {
            None
        } else {
            Some(scope_set.into_iter().collect())
        };

        let observed_cases = if run_res.observed_cases.is_empty() {
            None
        } else {
            Some(run_res.observed_cases)
        };
        let case_claim_links = if run_res.case_claim_links.is_empty() {
            None
        } else {
            Some(run_res.case_claim_links)
        };

        let outcome = VerifierOutcome {
            schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
            project_id: cfg.run.project_id.clone(),
            subject_kind: SubjectKind::Implementation,
            manifest_digest: manifest.digest.clone(),
            purpose,
            group,
            obligation_revision: obl_rev,
            dependency_manifest_digest: dep_digest,
            policy_digest,
            spec_identity,
            trust_epoch: cfg.trust_epoch,
            salt: cfg.salt.clone(),
            observable_inputs_digest: obs_inputs_digest.clone(),
            run_id: cfg.run.run_id.clone(),
            shard_id,
            verifier_id,
            verifier_binary_digest: verifier_bin_digest,
            checker_id,
            checker_digest,
            invocation_digest: run_res.invocation_digest,
            environment_digest: run_res.environment_digest,
            platform,
            profile,
            actual_isolation_tier: actual_tier,
            actual_isolation_props: props.clone(),
            trust_domain,
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            toolchain_constraint: String::new(),
            proof_format: String::new(),
            oracle_independence: oracle_ind,
            independent_observer: props.external_supervisor,
            complete: run_res.stream_closed_cleanly
                && !run_res.stream_truncated
                && !run_res.timed_out,
            bounds,
            seed: String::new(),
            replay_status,
            observed_assumptions: None,
            permitted_assumptions: None,
            observed_axioms: None,
            permitted_axioms: None,
            domain_verdict: run_res.domain_verdict,
            execution_error: run_res.execution_error,
            design: None,
            implementation: Some(ImplOutcomePayload {
                producing_commit: cfg.run.commit_oid.clone(),
                candidate_tree: manifest.tree_oid.clone(),
                tested_object_digest: manifest.tree_oid.clone(),
                build_provenance_digest: String::new(),
                source_manifest: manifest.clone(),
                effective_config_digest: eff_cfg_digest,
                observable_git_inputs: Some(vec![
                    cfg.run.commit_oid.clone(),
                    manifest.tree_oid.clone(),
                ]),
                expected_scope,
                observed_cases,
                case_claim_links,
            }),
        };

        let raw_outcome = serde_json::to_vec(&outcome).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("sandbox: marshal VerifierOutcome: {e}"),
                false,
            )
        })?;
        let canon_outcome = canonicalize_json(&raw_outcome)?;
        let validated = validate_verifier_outcome(&canon_outcome, &cfg.salt, &obs_inputs_digest)
            .map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("sandbox: self-validate outcome: {e}"),
                    false,
                )
            })?;

        let canon_str = String::from_utf8(canon_outcome).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("sandbox: canonical outcome not UTF-8: {e}"),
                false,
            )
        })?;
        let predicate = serde_json::value::RawValue::from_string(canon_str).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("sandbox: build raw predicate: {e}"),
                false,
            )
        })?;

        let mut subject_digest = BTreeMap::new();
        subject_digest.insert("sha256".to_string(), manifest.digest);

        // Sign OUTSIDE the sandbox using the caller's Ed25519 key (never exposed to child).
        let stmt = InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: cfg.run.project_id.clone(),
                digest: subject_digest,
            }],
            predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
            predicate,
        };
        let env = sign_statement(
            &stmt,
            SSHSIG_NAMESPACE_VERIFIER,
            &cfg.key_id,
            &cfg.signing_key,
        )?;
        Ok((validated, env))
    }
}

/// Checks only pinned absolute paths (`/usr/bin/bwrap`, `/bin/bwrap`).
/// Never searches ambient PATH.
fn find_pinned_bwrap() -> Result<String, OathError> {
    for candidate in PINNED_BWRAP_PATHS {
        let Ok(meta) = fs::metadata(candidate) else {
            continue;
        };
        if meta.is_dir() || meta.permissions().mode() & 0o111 == 0 {
            continue;
        }
        let Ok(resolved) = fs::canonicalize(candidate) else {
            continue;
        };
        let resolved_str = resolved.to_string_lossy();
        if resolved_str != "/usr/bin/bwrap" && resolved_str != "/bin/bwrap" {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_UNVERIFIED_ISOLATION,
                format!(
                    "pinned bwrap path {candidate:?} resolved to unexpected target {:?}",
                    resolved_str
                ),
                false,
            ));
        }
        return Ok(resolved_str.into_owned());
    }
    Err(OathError::gate(
        GateStatus::Inconclusive,
        REASON_UNVERIFIED_ISOLATION,
        "bubblewrap (bwrap) not found at pinned paths /usr/bin/bwrap or /bin/bwrap",
        false,
    ))
}

fn resolve_pinned_go() -> Result<(String, String), OathError> {
    for candidate in PINNED_GO_PATHS {
        let Ok(meta) = fs::metadata(candidate) else {
            continue;
        };
        if meta.is_dir() || meta.permissions().mode() & 0o111 == 0 {
            continue;
        }
        let Ok(resolved) = fs::canonicalize(candidate) else {
            continue;
        };
        let go_root = resolved
            .parent()
            .and_then(Path::parent)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        return Ok((resolved.to_string_lossy().into_owned(), go_root));
    }
    Err(OathError::gate(
        GateStatus::Inconclusive,
        REASON_INFRA_FAULT,
        "go binary not found at pinned paths /usr/local/go/bin/go or /usr/bin/go",
        false,
    ))
}

/// Builds bwrap mount arguments for a minimal explicit rootfs.
/// Host `/tmp`, `/root`, `/home`, `/var`, and arbitrary secrets are NEVER bound inside.
fn base_minimal_root_args(go_root: &str) -> Vec<String> {
    let mut args: Vec<String> = [
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    for sys_path in ["/lib", "/lib64", "/bin"] {
        let Ok(meta) = fs::symlink_metadata(sys_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(sys_path) {
                let t = target.to_string_lossy();
                if !t.is_empty() {
                    args.push("--symlink".to_string());
                    args.push(t.into_owned());
                    args.push(sys_path.to_string());
                }
            }
        } else if meta.is_dir() {
            args.push("--ro-bind".to_string());
            args.push(sys_path.to_string());
            args.push(sys_path.to_string());
        }
    }

    if !go_root.is_empty() {
        let clean = clean_path_str(go_root);
        let with_sep = format!("{clean}/");
        if !with_sep.starts_with("/usr/")
            && let Ok(meta) = fs::metadata(go_root)
            && meta.is_dir()
        {
            args.push("--ro-bind".to_string());
            args.push(go_root.to_string());
            args.push(go_root.to_string());
        }
    }

    // Minimal /etc entries needed by glibc dynamic linker only (no passwd/shadow/ssh/secrets).
    if let Ok(meta) = fs::metadata("/etc/ld.so.cache")
        && !meta.is_dir()
    {
        args.push("--ro-bind".to_string());
        args.push("/etc/ld.so.cache".to_string());
        args.push("/etc/ld.so.cache".to_string());
    }

    args.extend([
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
    ]);
    args
}

/// Probes real kernel namespace isolation, read-only bind enforcement, private
/// writable mounts, network denial, and default rlimit enforcement using pinned `bwrap`.
pub fn probe_tier2() -> Result<(IsolationProperties, String), OathError> {
    probe_tier2_with_limits(ResourceLimits::default_limits())
}

/// Probes Tier-2 isolation properties and verifies that the exact configured
/// `ResourceLimits` hold inside the sandbox.
pub fn probe_tier2_with_limits(
    limits: ResourceLimits,
) -> Result<(IsolationProperties, String), OathError> {
    let mut props = IsolationProperties::default();
    let bwrap_path = find_pinned_bwrap()?;

    // Step 1: basic ephemeral namespace sandbox + minimal rootfs.
    let mut basic_args = base_minimal_root_args("");
    basic_args.extend([
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--dir".to_string(),
        "/home".to_string(),
        "--dir".to_string(),
        "/cache".to_string(),
        "--setenv".to_string(),
        "PATH".to_string(),
        DEFAULT_SANDBOX_PATH.to_string(),
        "--setenv".to_string(),
        "HOME".to_string(),
        "/home".to_string(),
        "--setenv".to_string(),
        "TMPDIR".to_string(),
        "/tmp".to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        "exit 0".to_string(),
    ]);
    let mut cmd = Command::new(&bwrap_path);
    cmd.args(&basic_args).env_clear();
    let basic_out = run_command_bounded(&mut cmd, PROBE_TIMEOUT, 64 * 1024, 64 * 1024).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_UNVERIFIED_ISOLATION,
            format!("bwrap basic namespace probe failed: {e}"),
            false,
        )
    })?;
    if !basic_out.success() {
        let mut combined = basic_out.stdout;
        combined.extend_from_slice(&basic_out.stderr);
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_UNVERIFIED_ISOLATION,
            format!(
                "bwrap basic namespace probe failed: {}",
                String::from_utf8_lossy(&combined).trim()
            ),
            false,
        ));
    }
    props.ephemeral_sandbox = true;
    props.external_supervisor = true;

    // Prepare temporary probe directories to verify ro-bind and private writable dirs.
    let probe_root = tempfile::Builder::new()
        .prefix("oath-bwrap-probe-")
        .tempdir()
        .map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create bwrap probe tempdir: {e}"),
                false,
            )
        })?;
    let ro_src = probe_root.path().join("ro");
    let priv_tmp = probe_root.path().join("tmp");
    let priv_home = probe_root.path().join("home");
    let priv_cache = probe_root.path().join("cache");
    for d in [&ro_src, &priv_tmp, &priv_home, &priv_cache] {
        fs::create_dir_all(d).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create probe dir {}: {e}", d.display()),
                false,
            )
        })?;
        let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
    }
    fs::write(ro_src.join("sentinel.txt"), b"ok").map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("write probe sentinel: {e}"),
            false,
        )
    })?;

    // Step 2: verify --ro-bind denies writes, private dirs accept writes, clean HOME/TMPDIR.
    let ro_script = r#"test -f /work/sentinel.txt || exit 11
if touch /work/should-fail 2>/dev/null; then exit 12; fi
if echo x > /work/sentinel.txt 2>/dev/null; then exit 13; fi
echo ok > /tmp/w && echo ok > /home/w && echo ok > /cache/w || exit 14
test "$HOME" = "/home" && test "$TMPDIR" = "/tmp" && test "$GOCACHE" = "/cache" || exit 15
exit 0"#;
    let mut ro_args = base_minimal_root_args("");
    ro_args.extend([
        "--ro-bind".to_string(),
        ro_src.to_string_lossy().into_owned(),
        "/work".to_string(),
        "--bind".to_string(),
        priv_tmp.to_string_lossy().into_owned(),
        "/tmp".to_string(),
        "--bind".to_string(),
        priv_home.to_string_lossy().into_owned(),
        "/home".to_string(),
        "--bind".to_string(),
        priv_cache.to_string_lossy().into_owned(),
        "/cache".to_string(),
        "--chdir".to_string(),
        "/work".to_string(),
        "--setenv".to_string(),
        "PATH".to_string(),
        DEFAULT_SANDBOX_PATH.to_string(),
        "--setenv".to_string(),
        "HOME".to_string(),
        "/home".to_string(),
        "--setenv".to_string(),
        "TMPDIR".to_string(),
        "/tmp".to_string(),
        "--setenv".to_string(),
        "GOCACHE".to_string(),
        "/cache".to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        ro_script.to_string(),
    ]);
    let mut ro_cmd = Command::new(&bwrap_path);
    ro_cmd.args(&ro_args).env_clear();
    if let Ok(ro_out) = run_command_bounded(&mut ro_cmd, PROBE_TIMEOUT, 64 * 1024, 64 * 1024)
        && ro_out.success()
        && !ro_src.join("should-fail").exists()
    {
        props.read_only_inputs = true;
        props.private_writable_outputs = true;
        props.clean_home_tmp = true;
    }

    // Step 3: verify network isolation (--unshare-net) in pure Rust:
    //   (a) sandbox /proc/self/ns/net inode differs from host /proc/self/ns/net
    //   (b) /proc/net/route has zero route entries (header only)
    //   (c) /proc/net/dev lists only loopback ("lo")
    let host_net_ns = fs::read_link("/proc/self/ns/net").ok();
    let net_script = r#"if [ ! -r /proc/net/route ] || [ ! -r /proc/net/dev ]; then exit 21; fi
echo "NS=$(readlink /proc/self/ns/net)"
echo "---ROUTE---"
cat /proc/net/route
echo "---DEV---"
cat /proc/net/dev"#;
    let mut net_args = base_minimal_root_args("");
    net_args.extend([
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--setenv".to_string(),
        "PATH".to_string(),
        DEFAULT_SANDBOX_PATH.to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        net_script.to_string(),
    ]);
    let mut net_cmd = Command::new(&bwrap_path);
    net_cmd.args(&net_args).env_clear();
    if let Ok(net_out) = run_command_bounded(&mut net_cmd, PROBE_TIMEOUT, 64 * 1024, 64 * 1024)
        && net_out.success()
    {
        let text = String::from_utf8_lossy(&net_out.stdout);
        let host_ns_str = host_net_ns
            .as_ref()
            .map(|p| p.to_string_lossy())
            .unwrap_or_default();
        if verify_net_isolated(&text, &host_ns_str, host_net_ns.is_some()) {
            props.network_denied = true;
        }
    }

    // Step 4: verify ALL configured resource limits hold inside the sandbox.
    let n_lim = limits.normalized();
    let lim_script = n_lim.shell_prefix();
    let want_blocks = (n_lim.max_file_size_bytes + 511) / 512;
    let want_mem_kb = (n_lim.memory_bytes + 1023) / 1024;
    let check_limit_cmd = format!(
        r#"test "$(ulimit -t)" = "{}" && test "$(ulimit -f)" = "{}" && test "$(ulimit -n)" = "{}" && test "$(ulimit -v)" = "{}" && nproc_val="$( (ulimit -u 2>/dev/null) || ulimit -p )" && test "$nproc_val" = "{}""#,
        n_lim.cpu_seconds, want_blocks, n_lim.max_open_files, want_mem_kb, n_lim.max_procs
    );
    let mut lim_args = base_minimal_root_args("");
    lim_args.extend([
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--setenv".to_string(),
        "PATH".to_string(),
        DEFAULT_SANDBOX_PATH.to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        lim_script,
        "--".to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        check_limit_cmd,
    ]);
    let mut lim_cmd = Command::new(&bwrap_path);
    lim_cmd.args(&lim_args).env_clear();
    if let Ok(lim_out) = run_command_bounded(&mut lim_cmd, PROBE_TIMEOUT, 64 * 1024, 64 * 1024)
        && lim_out.success()
    {
        props.resource_limits_enforced = true;
    }

    Ok((props, bwrap_path))
}

/// Deterministically computes the exact `invocation_digest`, `checker_digest`,
/// and `verifier_binary_digest` that `Tier2Launcher::attest_run` embeds into a
/// signed `VerifierOutcome` for `cfg` without launching `bwrap`.
pub fn compute_expected_invocation_digests(
    cfg: &RunConfig,
    limits: ResourceLimits,
) -> Result<ExpectedInvocationDigests, OathError> {
    let bwrap_path = find_pinned_bwrap()?;
    let (go_bin, _) = resolve_pinned_go()?;
    let go_args = build_protected_go_test_args(&cfg.go_test_args, &cfg.packages)?;
    let ro_mounts = canonicalize_and_hash_read_only_mounts(&cfg.read_only_mounts)?;

    let command_digest = sha256_file(&go_bin).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("sandbox: hash go binary: {e}"),
            false,
        )
    })?;
    let bwrap_digest = sha256_file(&bwrap_path).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("sandbox: hash bwrap binary: {e}"),
            false,
        )
    })?;
    let checker_digest =
        sha256_hex(format!("gotest-adapter-v1|{bwrap_digest}|{command_digest}").as_bytes());
    let mut verifier_binary_digest = command_digest;
    if let Ok(exe) = std::env::current_exe()
        && let Ok(d) = sha256_file(&exe)
    {
        verifier_binary_digest = d;
    }

    let (_, invocation_digest) = canonical_json_and_sha256(&InvocationDigestPayload {
        bwrap_path: &bwrap_path,
        go_bin: &go_bin,
        args: &go_args,
        limits: limits.normalized(),
        platform: &cfg.platform,
        profile: &cfg.profile,
        purpose: &cfg.purpose,
        group: &cfg.group,
        read_only_mounts: mount_digest_slice(&ro_mounts),
    })?;

    Ok(ExpectedInvocationDigests {
        invocation_digest,
        checker_digest,
        verifier_binary_digest,
    })
}

fn is_valid_commit_oid(s: &str) -> bool {
    if s.len() != 40 && s.len() != 64 {
        return false;
    }
    let mut all_zero = true;
    for b in s.bytes() {
        if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return false;
        }
        if b != b'0' {
            all_zero = false;
        }
    }
    !all_zero
}

#[derive(Debug, Clone)]
struct ReadOnlyMount {
    host_path: String,
    dest: String,
    sha256: String,
}

#[derive(Debug, Clone, Serialize)]
struct MountDigestEntry<'a> {
    dest: &'a str,
    sha256: &'a str,
}

#[derive(Serialize)]
struct InvocationDigestPayload<'a> {
    bwrap_path: &'a str,
    go_bin: &'a str,
    args: &'a [String],
    limits: ResourceLimits,
    platform: &'a str,
    profile: &'a str,
    purpose: &'a str,
    group: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_only_mounts: Option<Vec<MountDigestEntry<'a>>>,
}

#[derive(Serialize)]
struct ObservableInputsPayload<'a> {
    manifest_digest: &'a str,
    commit_oid: &'a str,
    tree_oid: &'a str,
    salt: &'a str,
    environment_digest: &'a str,
    invocation_digest: &'a str,
    platform: &'a str,
    profile: &'a str,
    purpose: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_only_mounts: Option<Vec<MountDigestEntry<'a>>>,
}

fn mount_digest_slice(mounts: &[ReadOnlyMount]) -> Option<Vec<MountDigestEntry<'_>>> {
    if mounts.is_empty() {
        return None;
    }
    Some(
        mounts
            .iter()
            .map(|m| MountDigestEntry {
                dest: &m.dest,
                sha256: &m.sha256,
            })
            .collect(),
    )
}

/// Lexical path clean matching Go's `filepath.Clean` on POSIX paths.
fn clean_path_str(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let abs = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if abs || parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if abs {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn validate_read_only_mount_dest(dest: &str) -> Result<String, OathError> {
    if dest.is_empty() || !dest.starts_with('/') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("sandbox mount destination {dest:?} must be absolute"),
            false,
        ));
    }
    let clean_dest = clean_path_str(dest);
    if dest != clean_dest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("sandbox mount destination {dest:?} is not canonical (clean={clean_dest:?})"),
            false,
        ));
    }
    for seg in clean_dest.split('/') {
        if seg == ".." || seg == "." {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("sandbox mount destination {dest:?} contains traversal segment"),
                false,
            ));
        }
    }
    if !clean_dest.starts_with(RO_INPUTS_PREFIX) || clean_dest.len() <= RO_INPUTS_PREFIX.len() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "sandbox mount destination {dest:?} must reside strictly under {RO_INPUTS_PREFIX}<name>"
            ),
            false,
        ));
    }
    Ok(clean_dest)
}

fn canonicalize_and_hash_read_only_mounts(
    mounts: &BTreeMap<String, String>,
) -> Result<Vec<ReadOnlyMount>, OathError> {
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen_dest: BTreeMap<String, String> = BTreeMap::new();
    let mut out = Vec::with_capacity(mounts.len());

    for (host_path, dest) in mounts {
        let clean_dest = validate_read_only_mount_dest(dest)?;
        if let Some(prev_host) = seen_dest.insert(clean_dest.clone(), host_path.clone()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "duplicate sandbox mount destination {clean_dest:?} for {prev_host:?} and {host_path:?}"
                ),
                false,
            ));
        }
        let resolved = fs::canonicalize(host_path).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("sandbox: resolve read-only mount {host_path:?}: {e}"),
                false,
            )
        })?;
        let digest = sha256_path_or_tree(&resolved)?;
        out.push(ReadOnlyMount {
            host_path: resolved.to_string_lossy().into_owned(),
            dest: clean_dest,
            sha256: digest,
        });
    }

    out.sort_by(|a, b| a.dest.cmp(&b.dest).then_with(|| a.host_path.cmp(&b.host_path)));
    Ok(out)
}

fn sha256_path_or_tree(root: &Path) -> Result<String, OathError> {
    let meta = fs::symlink_metadata(root).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("sandbox: lstat mount {}: {e}", root.display()),
            false,
        )
    })?;
    if meta.file_type().is_file() {
        return sha256_file(root).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sandbox: hash mount file {}: {e}", root.display()),
                false,
            )
        });
    }
    if !meta.file_type().is_dir() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "unsupported non-regular, non-directory mount source {:?}",
                root
            ),
            false,
        ));
    }

    let mut rels = Vec::new();
    collect_tree_entries(root, root, &mut rels)?;
    rels.sort();

    let mut hasher = Sha256::new();
    for rel in &rels {
        let full = root.join(rel);
        let fi = fs::symlink_metadata(&full).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sandbox: lstat {}: {e}", full.display()),
                false,
            )
        })?;
        let mode = fi.permissions().mode() & 0o777;
        if fi.is_dir() {
            let mut line = String::new();
            let _ = writeln!(&mut line, "D\0{rel}\0{mode:o}");
            hasher.update(line.as_bytes());
        } else {
            let fd = sha256_file(&full).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("sandbox: hash {}: {e}", full.display()),
                    false,
                )
            })?;
            let mut line = String::new();
            let _ = writeln!(&mut line, "F\0{rel}\0{mode:o}\0{}\0{fd}", fi.len());
            hasher.update(line.as_bytes());
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

fn collect_tree_entries(root: &Path, dir: &Path, rels: &mut Vec<String>) -> Result<(), OathError> {
    let rd = fs::read_dir(dir).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("sandbox: read_dir {}: {e}", dir.display()),
            false,
        )
    })?;
    for entry in rd {
        let entry = entry.map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sandbox: dir entry {}: {e}", dir.display()),
                false,
            )
        })?;
        let path = entry.path();
        let rel = path.strip_prefix(root).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sandbox: strip prefix: {e}"),
                false,
            )
        })?;
        let rel_slash = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        let ft = entry.file_type().map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("sandbox: file_type {}: {e}", path.display()),
                false,
            )
        })?;
        if ft.is_symlink() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("read-only mount directory contains symlink {rel_slash:?}"),
                false,
            ));
        }
        if !ft.is_dir() && !ft.is_file() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("read-only mount directory contains special file {rel_slash:?}"),
                false,
            ));
        }
        rels.push(rel_slash);
        if ft.is_dir() {
            collect_tree_entries(root, &path, rels)?;
        }
    }
    Ok(())
}

fn is_valid_build_tags(val: &str) -> bool {
    if val.is_empty() || val.starts_with('-') {
        return false;
    }
    val.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'.' | b',' | b'+' | b'-')
    })
}

fn is_valid_positive_int(val: &str) -> bool {
    if val.is_empty() {
        return false;
    }
    matches!(val.parse::<i64>(), Ok(n) if n >= 1)
}

fn is_valid_cpu_list(val: &str) -> bool {
    if val.is_empty() {
        return false;
    }
    val.split(',').all(is_valid_positive_int)
}

/// Enforces a strict allowlist of safe `go test` flags (P0-02).
///
/// Any unrecognized or dangerous flag (`-exec`, `-toolexec`, `-overlay`,
/// `-modfile`, `-run`, `-skip`, `-short`, `-gcflags`, `-ldflags`, `-asmflags`,
/// `-args`, `--`, etc.) fails closed with `GateStatus::PolicyViolation`.
pub fn build_protected_go_test_args(
    extra_args: &[String],
    packages: &[String],
) -> Result<Vec<String>, OathError> {
    let mut out = vec![
        "test".to_string(),
        "-json".to_string(),
        "-count=1".to_string(),
    ];
    let reject = |arg: &str, reason: &str| {
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("disallowed go test flag {arg:?}: {reason}"),
            false,
        ))
    };

    let mut i = 0;
    while i < extra_args.len() {
        let arg = extra_args[i].as_str();
        if i == 0 && arg == "test" {
            i += 1;
            continue;
        }
        if arg == "--" {
            return reject(arg, "end-of-flags separator forbidden");
        }
        if arg == "-v" || arg == "-race" {
            out.push(arg.to_string());
        } else if arg == "-json" || arg == "--json" || arg == "-count=1" || arg == "--count=1" {
            // Always forced above; harmless to normalize.
        } else if arg == "-count" || arg == "--count" {
            if i + 1 >= extra_args.len() || extra_args[i + 1] != "1" {
                return reject(arg, "only -count=1 is permitted");
            }
            i += 1;
        } else if let Some(val) = arg.strip_prefix("-tags=") {
            if !is_valid_build_tags(val) {
                return reject(arg, "invalid build tags value");
            }
            out.push(format!("-tags={val}"));
        } else if arg == "-tags" {
            if i + 1 >= extra_args.len() || !is_valid_build_tags(&extra_args[i + 1]) {
                return reject(arg, "missing or invalid build tags value");
            }
            i += 1;
            out.push(format!("-tags={}", extra_args[i]));
        } else if let Some(val) = arg.strip_prefix("-parallel=") {
            if !is_valid_positive_int(val) {
                return reject(arg, "-parallel requires a positive integer");
            }
            out.push(format!("-parallel={val}"));
        } else if arg == "-parallel" {
            if i + 1 >= extra_args.len() || !is_valid_positive_int(&extra_args[i + 1]) {
                return reject(arg, "-parallel requires a positive integer");
            }
            i += 1;
            out.push(format!("-parallel={}", extra_args[i]));
        } else if let Some(val) = arg.strip_prefix("-cpu=") {
            if !is_valid_cpu_list(val) {
                return reject(arg, "-cpu requires comma-separated positive integers");
            }
            out.push(format!("-cpu={val}"));
        } else if arg == "-cpu" {
            if i + 1 >= extra_args.len() || !is_valid_cpu_list(&extra_args[i + 1]) {
                return reject(arg, "-cpu requires comma-separated positive integers");
            }
            i += 1;
            out.push(format!("-cpu={}", extra_args[i]));
        } else {
            return reject(arg, "flag not in strict sandbox allowlist");
        }
        i += 1;
    }

    if packages.is_empty() {
        out.push("./...".to_string());
    } else {
        out.extend(packages.iter().cloned());
    }
    Ok(out)
}

fn hash_env_map(env_map: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (k, v) in env_map {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

fn sha256_file(path: impl AsRef<Path>) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

struct CommandOutput {
    status: Option<ExitStatus>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    timed_out: bool,
}

impl CommandOutput {
    fn success(&self) -> bool {
        !self.timed_out && self.status.is_some_and(|s| s.success())
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if limit == 0 {
                        continue;
                    }
                    let rem = limit.saturating_sub(out.len());
                    if rem == 0 {
                        truncated = true;
                        continue;
                    }
                    if n > rem {
                        out.extend_from_slice(&chunk[..rem]);
                        truncated = true;
                    } else {
                        out.extend_from_slice(&chunk[..n]);
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (out, truncated)
    })
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> io::Result<CommandOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut child = cmd.spawn()?;
    let pid = child.id();
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");

    let stdout_handle = spawn_bounded_reader(stdout, max_stdout);
    let stderr_handle = spawn_bounded_reader(stderr, max_stderr);

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            // Kill the entire process group so no sandbox child survives.
            unsafe {
                let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };

    let (stdout_bytes, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let (stderr_bytes, _) = stderr_handle.join().unwrap_or_default();

    Ok(CommandOutput {
        status,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        stdout_truncated,
        timed_out,
    })
}

fn verify_net_isolated(output: &str, host_net_ns: &str, have_host_ns: bool) -> bool {
    let mut sandbox_ns = "";
    let mut section = "";
    let mut route_header_seen = false;
    let mut dev_headers_seen = 0;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(ns) = line.strip_prefix("NS=") {
            sandbox_ns = ns;
            continue;
        }
        if line == "---ROUTE---" {
            section = "route";
            continue;
        }
        if line == "---DEV---" {
            section = "dev";
            continue;
        }
        match section {
            "route" => {
                if !route_header_seen {
                    route_header_seen = true;
                    continue;
                }
                // Any data line in /proc/net/route means a route exists!
                return false;
            }
            "dev" => {
                if dev_headers_seen < 2 {
                    dev_headers_seen += 1;
                    continue;
                }
                let Some((iface, _)) = line.split_once(':') else {
                    return false;
                };
                if iface.trim() != "lo" {
                    return false;
                }
            }
            _ => {}
        }
    }

    if !route_header_seen || dev_headers_seen < 2 {
        return false;
    }
    if have_host_ns && (sandbox_ns.is_empty() || sandbox_ns == host_net_ns) {
        return false;
    }
    true
}

fn default_platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}/{arch}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::types::SignerIdentity;
    use oath_evidence::dsse::verify_envelope;
    use oath_evidence::keys::{generate_ed25519_keypair, parse_openssh_public_key};
    use tempfile::TempDir;

    fn run_git_test(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Sandbox Test")
            .env("GIT_AUTHOR_EMAIL", "test@oath.dev")
            .env("GIT_COMMITTER_NAME", "Sandbox Test")
            .env("GIT_COMMITTER_EMAIL", "test@oath.dev")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn make_test_module_repo(files: &[(&str, &str)]) -> (TempDir, String) {
        let dir = TempDir::new().expect("tempdir");
        let repo = dir.path();
        run_git_test(repo, &["init", "-b", "main"]);
        for (rel, content) in files {
            let full = repo.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("mkdir");
            }
            fs::write(&full, content).expect("write");
            run_git_test(repo, &["add", "--", rel]);
        }
        run_git_test(repo, &["commit", "-m", "init module"]);
        let oid = run_git_test(repo, &["rev-parse", "HEAD"]);
        (dir, oid)
    }

    #[test]
    fn test_probe_tier2_real_bwrap() {
        let (props, bwrap_path) = probe_tier2().expect("probe_tier2 failed");
        assert!(
            bwrap_path == "/usr/bin/bwrap" || bwrap_path == "/bin/bwrap",
            "expected pinned bwrap path, got {bwrap_path:?}"
        );
        assert!(
            props.verified_tier2(),
            "expected full verified Tier-2 properties on this host, got {props:?}"
        );
    }

    #[test]
    fn test_attest_run_clean_module_verified_tier2_and_dsse() {
        let (launcher, props) = Tier2Launcher::new().expect("Tier2Launcher::new");
        assert!(props.verified_tier2(), "expected verified_tier2, got {props:?}");

        let (repo_dir, commit_oid) = make_test_module_repo(&[
            ("go.mod", "module example.com/cleanmod\n\ngo 1.24\n"),
            (
                "math.go",
                "package cleanmod\n\nfunc Add(a, b int) int { return a + b }\n",
            ),
            (
                "math_test.go",
                r#"package cleanmod

import "testing"

func TestAdd(t *testing.T) {
	t.Run("positive", func(t *testing.T) {
		if Add(2, 3) != 5 {
			t.Fatalf("unexpected sum")
		}
	})
	t.Run("zero", func(t *testing.T) {
		if Add(0, 7) != 7 {
			t.Fatalf("unexpected sum")
		}
	})
}
"#,
            ),
        ]);

        let (_pub_key, priv_key, pub_line) = generate_ed25519_keypair();
        let (_vk, key_id) = parse_openssh_public_key(&pub_line).expect("parse pubkey");

        let salt = "salt-sandbox-test-v1";
        let (outcome, env) = launcher
            .attest_run(&AttestConfig {
                run: RunConfig {
                    project_id: "github.com/example/cleanmod".to_string(),
                    run_id: "run-clean-1".to_string(),
                    repo_dir: repo_dir.path().to_path_buf(),
                    commit_oid,
                    packages: vec!["./...".to_string()],
                    platform: default_platform(),
                    profile: "go-core".to_string(),
                    purpose: "contract".to_string(),
                    group: "grp-main".to_string(),
                    timeout: Duration::from_secs(60),
                    ..Default::default()
                },
                git: None,
                allow_submodules: false,
                allow_lfs: false,
                obligation_revision: String::new(),
                dependency_manifest_digest: String::new(),
                policy_digest: sha256_hex(b"test-policy"),
                spec_identity: sha256_hex(b"test-spec"),
                trust_epoch: Counter(1),
                salt: salt.to_string(),
                verifier_id: String::new(),
                checker_id: String::new(),
                oracle_independence: String::new(),
                effective_config_digest: String::new(),
                bounds: Counter(0),
                replay_status: String::new(),
                key_id: key_id.clone(),
                signing_key: priv_key,
            })
            .expect("attest_run");

        assert_eq!(outcome.actual_isolation_tier, IsolationTier::Tier2);
        assert!(outcome.actual_isolation_props.verified_tier2());
        assert_eq!(outcome.domain_verdict, DomainVerdict::Pass);
        assert!(outcome.execution_error.is_explicit_null());
        let imp = outcome.implementation.as_ref().expect("impl payload");
        assert_eq!(outcome.manifest_digest, imp.source_manifest.digest);
        assert!(outcome.independent_observer);
        assert!(outcome.complete);

        // Verify DSSE envelope signature and validate_verifier_outcome strictly.
        let allowed = vec![SignerIdentity {
            principal: "ci-verifier@oath.dev".to_string(),
            role: "verifier".to_string(),
            public_key: pub_line,
            key_id,
            namespaces: Vec::new(),
            valid_after: None,
            valid_before: None,
            revoked: false,
        }];
        let (stmt, signer) =
            verify_envelope(&env, SSHSIG_NAMESPACE_VERIFIER, &allowed, &["verifier"])
                .expect("verify_envelope");
        assert_eq!(signer.principal, "ci-verifier@oath.dev");
        assert_eq!(stmt.subject.len(), 1);
        assert_eq!(
            stmt.subject[0].digest.get("sha256").map(String::as_str),
            Some(outcome.manifest_digest.as_str())
        );
        let validated = validate_verifier_outcome(
            stmt.predicate.get().as_bytes(),
            salt,
            &outcome.observable_inputs_digest,
        )
        .expect("validate_verifier_outcome");
        let observed = validated
            .implementation
            .as_ref()
            .and_then(|i| i.observed_cases.as_ref())
            .expect("observed_cases");
        assert!(observed.len() >= 2, "expected subtest leaf cases, got {observed:?}");

        let raw = serde_json::to_vec(&validated).expect("marshal validated");
        assert!(
            validate_verifier_outcome(&raw, "wrong-salt", "").is_err(),
            "expected salt mismatch failure"
        );
    }

    #[test]
    fn test_sandbox_network_denied_and_read_only_and_no_signing_key_leak() {
        let (launcher, _) = Tier2Launcher::new().expect("Tier2Launcher::new");

        let secret_dir = TempDir::new().expect("secret dir");
        let secret_key_path = secret_dir.path().join("verifier_signing_key.pem");
        let secret_marker = "OATH-TOP-SECRET-SIGNING-KEY-MARKER-987654";
        fs::write(&secret_key_path, secret_marker).expect("write secret key");

        // Temporarily set secret ambient env vars (we do NOT pass them in allowed_env).
        unsafe {
            std::env::set_var("OATH_SIGNING_KEY_SECRET", secret_marker);
            std::env::set_var("GITHUB_TOKEN", "ghp_secret_should_never_leak");
        }

        let (_pub_key, priv_key, _pub_line) = generate_ed25519_keypair();
        let secret_path_str = secret_key_path.to_string_lossy();
        let test_src = format!(
            r#"package iso

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestNetworkDenied(t *testing.T) {{
	conn, err := net.DialTimeout("tcp", "1.1.1.1:53", 500*time.Millisecond)
	if err == nil {{
		conn.Close()
		t.Fatalf("SECURITY FAILURE: outbound TCP succeeded inside --unshare-net sandbox")
	}}
}}

func TestWorkDirReadOnly(t *testing.T) {{
	if err := os.WriteFile("/work/tamper.txt", []byte("pwned"), 0o644); err == nil {{
		t.Fatalf("SECURITY FAILURE: write to /work succeeded inside --ro-bind sandbox")
	}}
	if err := os.WriteFile("/work/go.mod", []byte("pwned"), 0o644); err == nil {{
		t.Fatalf("SECURITY FAILURE: overwrite /work/go.mod succeeded inside --ro-bind sandbox")
	}}
}}

func TestSigningKeyAbsentFromEnvAndFS(t *testing.T) {{
	for _, k := range []string{{"OATH_SIGNING_KEY_SECRET", "GITHUB_TOKEN", "SSH_AUTH_SOCK"}} {{
		if v, ok := os.LookupEnv(k); ok && v != "" {{
			t.Fatalf("SECURITY FAILURE: secret env var %s leaked into sandbox", k)
		}}
	}}
	if _, err := os.Stat("{secret_path_str}"); err == nil {{
		t.Fatalf("SECURITY FAILURE: host signing key file is visible inside sandbox")
	}}
	if _, err := os.Stat("/root"); err == nil {{
		t.Fatalf("SECURITY FAILURE: host /root is visible inside minimal sandbox")
	}}
}}
"#
        );

        let (repo_dir, commit_oid) = make_test_module_repo(&[
            ("go.mod", "module example.com/iso\n\ngo 1.24\n"),
            ("iso_test.go", &test_src),
        ]);

        let (outcome, _) = launcher
            .attest_run(&AttestConfig {
                run: RunConfig {
                    project_id: "github.com/example/iso".to_string(),
                    run_id: "run-iso-1".to_string(),
                    repo_dir: repo_dir.path().to_path_buf(),
                    commit_oid,
                    packages: vec!["./...".to_string()],
                    platform: default_platform(),
                    profile: "go-core".to_string(),
                    purpose: "isolation-check".to_string(),
                    group: "grp-main".to_string(),
                    timeout: Duration::from_secs(60),
                    ..Default::default()
                },
                git: None,
                allow_submodules: false,
                allow_lfs: false,
                obligation_revision: String::new(),
                dependency_manifest_digest: String::new(),
                policy_digest: sha256_hex(b"iso-policy"),
                spec_identity: sha256_hex(b"iso-spec"),
                trust_epoch: Counter(1),
                salt: "salt-iso-v1".to_string(),
                verifier_id: String::new(),
                checker_id: String::new(),
                oracle_independence: String::new(),
                effective_config_digest: String::new(),
                bounds: Counter(0),
                replay_status: String::new(),
                key_id: "test-key".to_string(),
                signing_key: priv_key,
            })
            .expect("attest_run");

        assert_eq!(outcome.domain_verdict, DomainVerdict::Pass);
        let observed = outcome
            .implementation
            .as_ref()
            .and_then(|i| i.observed_cases.as_ref())
            .expect("observed_cases");
        assert_eq!(observed.len(), 3, "expected 3 isolation test cases, got {observed:?}");

        unsafe {
            std::env::remove_var("OATH_SIGNING_KEY_SECRET");
            std::env::remove_var("GITHUB_TOKEN");
        }
    }

    #[test]
    fn test_run_sandboxed_rejects_blocked_env_and_flag_injection() {
        let (launcher, _) = Tier2Launcher::new().expect("Tier2Launcher::new");
        let (repo_dir, commit_oid) =
            make_test_module_repo(&[("go.mod", "module example.com/rej\n\ngo 1.24\n")]);

        assert!(
            launcher
                .run_sandboxed(&RunConfig {
                    run_id: "run-flag-inj".to_string(),
                    repo_dir: repo_dir.path().to_path_buf(),
                    commit_oid: commit_oid.clone(),
                    packages: vec!["-exec=/bin/sh".to_string()],
                    ..Default::default()
                })
                .is_err(),
            "expected flag injection rejection"
        );

        let mut allowed_env = BTreeMap::new();
        allowed_env.insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
        assert!(
            launcher
                .run_sandboxed(&RunConfig {
                    run_id: "run-env-inj".to_string(),
                    repo_dir: repo_dir.path().to_path_buf(),
                    commit_oid,
                    packages: vec!["./...".to_string()],
                    allowed_env,
                    ..Default::default()
                })
                .is_err(),
            "expected LD_PRELOAD rejection inside sandbox"
        );
    }

    #[test]
    fn test_sandbox_p0_p1_regressions() {
        let (launcher, _) = Tier2Launcher::new().expect("Tier2Launcher::new");
        let (repo_dir, commit_oid) = make_test_module_repo(&[
            ("go.mod", "module example.com/reg\n\ngo 1.24\n"),
            (
                "ok_test.go",
                "package reg\nimport (\"os\"; \"strings\"; \"testing\")\nfunc TestOK(t *testing.T) { data, err := os.ReadFile(\"/proc/self/status\"); if err != nil { t.Fatal(err) }; if !strings.Contains(string(data), \"CapEff:\\t0000000000000000\") { t.Fatalf(\"capabilities not dropped: %s\", string(data)) } }\n",
            ),
        ]);
        let extra_input_dir = TempDir::new().expect("extra_input_dir");
        fs::write(extra_input_dir.path().join("data.txt"), b"v1").expect("write v1");
        let (_pub_key, priv_key, _pub_line) = generate_ed25519_keypair();

        // P1-01: default_resource_limits enforces non-zero limits for all controls.
        let defs = default_resource_limits();
        assert!(
            defs.memory_bytes > 0
                && defs.max_procs > 0
                && defs.cpu_seconds > 0
                && defs.max_file_size_bytes > 0
                && defs.max_open_files > 0
        );
        let mut custom_limits = default_resource_limits();
        custom_limits.max_open_files = 512;
        let (custom_props, _) =
            probe_tier2_with_limits(custom_limits).expect("probe_tier2_with_limits");
        assert!(
            custom_props.resource_limits_enforced,
            "probe_tier2_with_limits failed for max_open_files=512: {custom_props:?}"
        );

        // P1-02: --cap-drop ALL zeroes CapEff inside real bwrap sandbox.
        let mut ro_mounts = BTreeMap::new();
        ro_mounts.insert(
            extra_input_dir.path().to_string_lossy().into_owned(),
            "/ro-inputs/data".to_string(),
        );
        let (cap_outcome, _) = launcher
            .attest_run(&AttestConfig {
                run: RunConfig {
                    project_id: "github.com/example/reg".to_string(),
                    run_id: "run-capdrop".to_string(),
                    repo_dir: repo_dir.path().to_path_buf(),
                    commit_oid: commit_oid.clone(),
                    packages: vec!["./...".to_string()],
                    read_only_mounts: ro_mounts.clone(),
                    platform: default_platform(),
                    profile: "go-core".to_string(),
                    purpose: "capdrop-check".to_string(),
                    group: "grp-main".to_string(),
                    timeout: Duration::from_secs(60),
                    ..Default::default()
                },
                git: None,
                allow_submodules: false,
                allow_lfs: false,
                obligation_revision: String::new(),
                dependency_manifest_digest: String::new(),
                policy_digest: sha256_hex(b"pol"),
                spec_identity: sha256_hex(b"spec"),
                trust_epoch: Counter(1),
                salt: "salt-reg-1".to_string(),
                verifier_id: String::new(),
                checker_id: String::new(),
                oracle_independence: String::new(),
                effective_config_digest: String::new(),
                bounds: Counter(0),
                replay_status: String::new(),
                key_id: "k1".to_string(),
                signing_key: priv_key.clone(),
            })
            .expect("capdrop attest_run");
        assert_eq!(cap_outcome.domain_verdict, DomainVerdict::Pass);
        // P1-03: expected_scope MUST remain empty when caller leaves it empty.
        assert!(
            cap_outcome
                .implementation
                .as_ref()
                .and_then(|i| i.expected_scope.as_ref())
                .is_none_or(Vec::is_empty)
        );

        // P0-01: ReadOnlyMounts traversal, system overmounts, and non-canonical dests MUST be rejected.
        for bad_dest in [
            "/tmp/../work",
            "/work",
            "/work/sub",
            "/usr/local/go/bin/go",
            "/bin/sh",
            "/etc/ld.so.cache",
            "/ro-inputs",
            "/ro-inputs/",
            "/ro-inputs/a/../b",
            "/ro-inputs/a/",
            "relative/path",
            "/tmp/foo",
        ] {
            let mut m = BTreeMap::new();
            m.insert(
                extra_input_dir.path().to_string_lossy().into_owned(),
                bad_dest.to_string(),
            );
            assert!(
                launcher
                    .run_sandboxed(&RunConfig {
                        run_id: "bad-mount".to_string(),
                        repo_dir: repo_dir.path().to_path_buf(),
                        commit_oid: commit_oid.clone(),
                        packages: vec!["./...".to_string()],
                        read_only_mounts: m,
                        ..Default::default()
                    })
                    .is_err(),
                "P0-01: expected rejection for read_only_mounts dest {bad_dest:?}"
            );
        }

        // P0-01: read_only_mounts contents affect invocation_digest & observable_inputs_digest.
        fs::write(extra_input_dir.path().join("data.txt"), b"v2-mutated").expect("write v2");
        let (mut_outcome, _) = launcher
            .attest_run(&AttestConfig {
                run: RunConfig {
                    project_id: "github.com/example/reg".to_string(),
                    run_id: "run-capdrop-v2".to_string(),
                    repo_dir: repo_dir.path().to_path_buf(),
                    commit_oid: commit_oid.clone(),
                    packages: vec!["./...".to_string()],
                    read_only_mounts: ro_mounts,
                    platform: default_platform(),
                    profile: "go-core".to_string(),
                    purpose: "capdrop-check".to_string(),
                    group: "grp-main".to_string(),
                    timeout: Duration::from_secs(60),
                    ..Default::default()
                },
                git: None,
                allow_submodules: false,
                allow_lfs: false,
                obligation_revision: String::new(),
                dependency_manifest_digest: String::new(),
                policy_digest: sha256_hex(b"pol"),
                spec_identity: sha256_hex(b"spec"),
                trust_epoch: Counter(1),
                salt: "salt-reg-1".to_string(),
                verifier_id: String::new(),
                checker_id: String::new(),
                oracle_independence: String::new(),
                effective_config_digest: String::new(),
                bounds: Counter(0),
                replay_status: String::new(),
                key_id: "k1".to_string(),
                signing_key: priv_key.clone(),
            })
            .expect("mutated attest_run");
        assert_ne!(mut_outcome.invocation_digest, cap_outcome.invocation_digest);
        assert_ne!(
            mut_outcome.observable_inputs_digest,
            cap_outcome.observable_inputs_digest
        );

        // P0-02: Dangerous / unallowlisted go test flags MUST fail closed.
        let bad_args_cases: &[&[&str]] = &[
            &["-exec=/bin/sh"],
            &["-exec", "/bin/sh"],
            &["-toolexec=/tmp/evil"],
            &["-overlay=/tmp/ov.json"],
            &["-modfile=/tmp/evil.mod"],
            &["-run=^TestTrivial$"],
            &["-skip=.*"],
            &["-short"],
            &["-gcflags=-l"],
            &["-ldflags=-X=a=b"],
            &["-asmflags=-D=X"],
            &["-args"],
            &["--"],
            &["-count=0"],
            &["-count", "2"],
            &["-tags=bad tag"],
            &["-parallel=0"],
            &["-cpu=1,0"],
            &["-unknown-flag"],
        ];
        for bad in bad_args_cases {
            let owned: Vec<String> = bad.iter().map(|s| (*s).to_string()).collect();
            assert!(
                build_protected_go_test_args(&owned, &["./...".to_string()]).is_err(),
                "P0-02: expected rejection for go_test_args {bad:?}"
            );
        }
        let valid_args: Vec<String> = [
            "-v",
            "-race",
            "-tags=integration,ci",
            "-parallel=2",
            "-cpu=1,2",
            "-count=1",
            "-json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let got_args = build_protected_go_test_args(&valid_args, &["./...".to_string()])
            .expect("P0-02: valid allowlisted flags rejected");
        assert_eq!(got_args.first().map(String::as_str), Some("test"));

        // P0-03: Mutable commit_oid rejected in both run_sandboxed and attest_run.
        let zero_oid = "0".repeat(40);
        let upper_oid = commit_oid.to_ascii_uppercase();
        for bad_oid in ["", "HEAD", "refs/heads/main", &upper_oid, &zero_oid, "abc123"] {
            assert!(
                launcher
                    .run_sandboxed(&RunConfig {
                        run_id: "bad-oid".to_string(),
                        repo_dir: repo_dir.path().to_path_buf(),
                        commit_oid: bad_oid.to_string(),
                        packages: vec!["./...".to_string()],
                        ..Default::default()
                    })
                    .is_err(),
                "P0-03: run_sandboxed accepted bad commit_oid {bad_oid:?}"
            );
            assert!(
                launcher
                    .attest_run(&AttestConfig {
                        run: RunConfig {
                            project_id: "github.com/example/reg".to_string(),
                            run_id: "bad-oid".to_string(),
                            repo_dir: repo_dir.path().to_path_buf(),
                            commit_oid: bad_oid.to_string(),
                            packages: vec!["./...".to_string()],
                            ..Default::default()
                        },
                        git: None,
                        allow_submodules: false,
                        allow_lfs: false,
                        obligation_revision: String::new(),
                        dependency_manifest_digest: String::new(),
                        policy_digest: sha256_hex(b"pol"),
                        spec_identity: sha256_hex(b"spec"),
                        trust_epoch: Counter(1),
                        salt: "salt".to_string(),
                        verifier_id: String::new(),
                        checker_id: String::new(),
                        oracle_independence: String::new(),
                        effective_config_digest: String::new(),
                        bounds: Counter(0),
                        replay_status: String::new(),
                        key_id: "k1".to_string(),
                        signing_key: priv_key.clone(),
                    })
                    .is_err(),
                "P0-03: attest_run accepted bad commit_oid {bad_oid:?}"
            );
        }

        // P1-03: Untrusted go_bin rejected.
        let bad_launcher = Tier2Launcher {
            bwrap_path: launcher.bwrap_path.clone(),
            go_bin: "/bin/sh".to_string(),
            go_root: launcher.go_root.clone(),
            adapter: Arc::clone(&launcher.adapter),
            limits: launcher.limits,
        };
        assert!(
            bad_launcher
                .run_sandboxed(&RunConfig {
                    run_id: "bad-gobin".to_string(),
                    repo_dir: repo_dir.path().to_path_buf(),
                    commit_oid: commit_oid.clone(),
                    packages: vec!["./...".to_string()],
                    ..Default::default()
                })
                .is_err(),
            "P1-03: expected rejection of untrusted go_bin"
        );

        // P1-03: Empty policy_digest or spec_identity rejected in attest_run.
        for (name, pol, spec) in [
            ("empty-policy", String::new(), sha256_hex(b"spec")),
            ("empty-spec", sha256_hex(b"pol"), String::new()),
        ] {
            assert!(
                launcher
                    .attest_run(&AttestConfig {
                        run: RunConfig {
                            project_id: "github.com/example/reg".to_string(),
                            run_id: name.to_string(),
                            repo_dir: repo_dir.path().to_path_buf(),
                            commit_oid: commit_oid.clone(),
                            packages: vec!["./...".to_string()],
                            ..Default::default()
                        },
                        git: None,
                        allow_submodules: false,
                        allow_lfs: false,
                        obligation_revision: String::new(),
                        dependency_manifest_digest: String::new(),
                        policy_digest: pol,
                        spec_identity: spec,
                        trust_epoch: Counter(1),
                        salt: "salt".to_string(),
                        verifier_id: String::new(),
                        checker_id: String::new(),
                        oracle_independence: String::new(),
                        effective_config_digest: String::new(),
                        bounds: Counter(0),
                        replay_status: String::new(),
                        key_id: "k1".to_string(),
                        signing_key: priv_key.clone(),
                    })
                    .is_err(),
                "P1-03: expected rejection for {name}"
            );
        }
    }

    #[test]
    fn test_compute_expected_invocation_digests_matches_attest_run() {
        let (launcher, _) = Tier2Launcher::new().expect("Tier2Launcher::new");
        let (repo_dir, commit_oid) = make_test_module_repo(&[
            ("go.mod", "module example.com/dig\n\ngo 1.24\n"),
            (
                "dig_test.go",
                "package dig\nimport \"testing\"\nfunc TestDig(t *testing.T) {}\n",
            ),
        ]);
        let run_cfg = RunConfig {
            project_id: "github.com/example/dig".to_string(),
            run_id: "run-dig-1".to_string(),
            repo_dir: repo_dir.path().to_path_buf(),
            commit_oid,
            packages: vec!["./...".to_string()],
            platform: default_platform(),
            profile: "go-core".to_string(),
            purpose: "contract".to_string(),
            group: "grp-main".to_string(),
            timeout: Duration::from_secs(60),
            ..Default::default()
        };
        let expected = compute_expected_invocation_digests(&run_cfg, launcher.limits)
            .expect("compute_expected_invocation_digests");
        let (_, priv_key, _) = generate_ed25519_keypair();
        let (outcome, _) = launcher
            .attest_run(&AttestConfig {
                run: run_cfg,
                git: None,
                allow_submodules: false,
                allow_lfs: false,
                obligation_revision: String::new(),
                dependency_manifest_digest: String::new(),
                policy_digest: sha256_hex(b"pol"),
                spec_identity: sha256_hex(b"spec"),
                trust_epoch: Counter(1),
                salt: "salt-dig".to_string(),
                verifier_id: String::new(),
                checker_id: String::new(),
                oracle_independence: String::new(),
                effective_config_digest: String::new(),
                bounds: Counter(0),
                replay_status: String::new(),
                key_id: "k1".to_string(),
                signing_key: priv_key,
            })
            .expect("attest_run");

        assert_eq!(expected.invocation_digest, outcome.invocation_digest);
        assert_eq!(expected.checker_digest, outcome.checker_digest);
        assert_eq!(
            expected.verifier_binary_digest,
            outcome.verifier_binary_digest
        );
    }
}
