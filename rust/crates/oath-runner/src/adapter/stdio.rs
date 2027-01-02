//! Versioned external stdio verifier protocol (`oath.adapter.stdio/v1`, `docs/SPEC.md` §4).
//!
//! Verifies the trusted launcher binary SHA-256 digest before spawning (staging a private
//! `0700`/`0500` copy to eliminate verify-vs-exec TOCTOU), runs with `build_minimal_env`,
//! enforces timeouts and bounded stdout/stderr (marking truncation as an error, never complete),
//! decodes JSON strictly via `oath_core::jcs::validate_strict_json_no_case_collisions` plus
//! `#[serde(deny_unknown_fields)]`, requires explicit non-empty `evidence_kind` and
//! `execution_error`, and ensures exit code 0 or aggregate `passed_count` never satisfy
//! enumerated obligations without explicit per-case terminal records.

use crate::env::{build_minimal_env, env_entries_to_pairs, is_blocked_env_var};
use oath_core::jcs::{canonicalize_json, validate_strict_json_no_case_collisions};
use oath_core::types::{
    CaseClaimLink, CaseOutcomeStatus, Counter, DomainVerdict, GateStatus, NullableError,
    OathError, ObservedCase, REASON_DUPLICATE_TERMINAL_EVENT, REASON_ESCAPING_SYMLINK_OR_COLLISION,
    REASON_INCOMPLETE_EXECUTION, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_MISSING_EXECUTION_ERROR_FIELD, REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_MISSING,
    REASON_STREAM_TRUNCATED, REASON_ZERO_TEST_SUITE,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Pinned external stdio verifier protocol schema.
pub const SCHEMA_VERSION: &str = "oath.adapter.stdio/v1";
/// Default subprocess timeout when `LauncherConfig::timeout` is zero.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default stdout byte limit when `LauncherConfig::max_stdout_bytes == 0`.
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
/// Default stderr byte limit when `LauncherConfig::max_stderr_bytes == 0`.
pub const DEFAULT_MAX_STDERR_BYTES: usize = 64 * 1024;

/// Canonical JSON request written to the external verifier's stdin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub schema_version: String,
    pub run_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub work_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub purpose: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_cases: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

/// Strict JSON response expected on the external verifier's stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub schema_version: String,
    pub run_id: String,
    pub evidence_kind: String,
    pub domain_verdict: DomainVerdict,
    #[serde(default = "NullableError::absent")]
    pub execution_error: NullableError,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed_count: Option<Counter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_count: Option<Counter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_count: Option<Counter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<ObservedCase>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub case_claim_links: Vec<CaseClaimLink>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub diagnostic: String,
}

/// Configures trusted external verifier spawning and bounds.
#[derive(Debug, Clone, Default)]
pub struct LauncherConfig {
    pub binary_path: PathBuf,
    pub expected_sha256: String,
    pub args: Vec<String>,
    pub allowed_env: BTreeMap<String, String>,
    pub env_overrides: BTreeMap<String, String>,
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub independent_observer: bool,
}

/// Execution metadata, integrity flags, and validated per-case outcomes.
#[derive(Debug, Clone, Default)]
pub struct RunResult {
    pub response: Option<Response>,
    pub exit_code: i32,
    pub timed_out: bool,
    pub truncated: bool,
    pub stream_valid: bool,
    pub stream_error: String,
    pub binary_sha256: String,
    pub environment_digest: String,
    pub observed_cases: Vec<ObservedCase>,
    pub missing_cases: Vec<String>,
    pub duplicate_cases: Vec<String>,
    pub raw_stdout: Vec<u8>,
    pub raw_stderr: Vec<u8>,
}

/// Executes and validates external verifiers speaking `oath.adapter.stdio/v1`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Adapter;

impl Adapter {
    /// Returns a new stdio verifier `Adapter`.
    pub fn new() -> Self {
        Self
    }

    /// Verifies the launcher digest, constructs a minimal environment, runs the verifier
    /// with timeout and bounded stdout/stderr, and strictly validates its response.
    pub fn execute(
        &self,
        cfg: &LauncherConfig,
        req: &Request,
    ) -> (RunResult, Result<(), OathError>) {
        let mut res = RunResult {
            stream_valid: false,
            ..Default::default()
        };

        if req.schema_version != SCHEMA_VERSION {
            let err = OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "invalid stdio request schema_version {:?}; required {SCHEMA_VERSION:?}",
                    req.schema_version
                ),
                false,
            );
            res.stream_error = err.to_string();
            return (res, Err(err));
        }
        if req.run_id.trim().is_empty() {
            let err = OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "stdio request missing required run_id",
                false,
            );
            res.stream_error = err.to_string();
            return (res, Err(err));
        }

        // Reject blocked environment variables in allowed_env before build_minimal_env (P0-18).
        for k in cfg.allowed_env.keys() {
            if is_blocked_env_var(k) {
                let err = OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("blocked dangerous environment variable {k:?} in AllowedEnv"),
                    false,
                );
                res.stream_error = err.to_string();
                return (res, Err(err));
            }
        }

        // Reject symlinked work_dir (P2-03).
        let safe_work_dir = if !req.work_dir.is_empty() {
            match validate_work_dir(&req.work_dir) {
                Ok(wd) => Some(wd),
                Err(err) => {
                    res.stream_error = err.to_string();
                    return (res, Err(err));
                }
            }
        } else {
            None
        };

        // Verify digest and stage private verified copy to eliminate verify-vs-exec TOCTOU (P0-16).
        let (staged_path, _stage_dir, digest) =
            match verify_and_stage_binary(&cfg.binary_path, &cfg.expected_sha256) {
                Ok(staged) => staged,
                Err(err) => {
                    res.stream_error = err.to_string();
                    return (res, Err(err));
                }
            };
        res.binary_sha256 = digest;

        let (env, env_digest) = match build_minimal_env(&cfg.allowed_env, &cfg.env_overrides) {
            Ok(pair) => pair,
            Err(err) => {
                res.stream_error = err.to_string();
                return (res, Err(err));
            }
        };
        res.environment_digest = env_digest;

        let raw_req = match serde_json::to_vec(req) {
            Ok(b) => b,
            Err(e) => {
                let err = OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("marshal stdio request failed: {e}"),
                    false,
                );
                res.stream_error = err.to_string();
                return (res, Err(err));
            }
        };
        let canon_req = match canonicalize_json(&raw_req) {
            Ok(b) => b,
            Err(err) => {
                res.stream_error = err.to_string();
                return (res, Err(err));
            }
        };

        let timeout = if cfg.timeout.is_zero() {
            DEFAULT_TIMEOUT
        } else {
            cfg.timeout
        };
        let max_stdout = if cfg.max_stdout_bytes == 0 {
            DEFAULT_MAX_STDOUT_BYTES
        } else {
            cfg.max_stdout_bytes
        };
        let max_stderr = if cfg.max_stderr_bytes == 0 {
            DEFAULT_MAX_STDERR_BYTES
        } else {
            cfg.max_stderr_bytes
        };

        let mut cmd = Command::new(&staged_path);
        cmd.args(&cfg.args)
            .env_clear()
            .envs(env_entries_to_pairs(&env))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        if let Some(ref wd) = safe_work_dir {
            cmd.current_dir(wd);
        }

        // Bounded retry on Linux ETXTBSY: concurrent fork()+execve() in another thread
        // of the same process can transiently hold an inherited writable FD to the
        // freshly staged 0500 executable before its own O_CLOEXEC exec completes.
        let mut child = {
            let mut attempt = 0u32;
            loop {
                match cmd.spawn() {
                    Ok(c) => break c,
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && attempt < 8 => {
                        attempt += 1;
                        thread::sleep(Duration::from_millis(5 * u64::from(attempt)));
                    }
                    Err(e) => {
                        res.stream_error = format!("execute stdio verifier: {e}");
                        let err = OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_INCOMPLETE_EXECUTION,
                            res.stream_error.clone(),
                            false,
                        );
                        return (res, Err(err));
                    }
                }
            }
        };

        let stdin_handle = child.stdin.take().map(|mut stdin| {
            thread::spawn(move || {
                let _ = stdin.write_all(&canon_req);
            })
        });

        let stdout_buf = BoundedWriter::new(max_stdout);
        let stderr_buf = BoundedWriter::new(max_stderr);

        let stdout_reader = child.stdout.take().map(|mut out| {
            let bw = stdout_buf.clone();
            thread::spawn(move || drain_into(&mut out, &bw))
        });
        let stderr_reader = child.stderr.take().map(|mut err| {
            let bw = stderr_buf.clone();
            thread::spawn(move || drain_into(&mut err, &bw))
        });

        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let pid = child.id() as libc::pid_t;
                        if pid > 0 {
                            unsafe {
                                libc::kill(-pid, libc::SIGKILL);
                            }
                        }
                        let _ = child.kill();
                        break child.wait();
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => break Err(e),
            }
        };

        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        if let Some(h) = stdout_reader {
            let _ = h.join();
        }
        if let Some(h) = stderr_reader {
            let _ = h.join();
        }

        res.raw_stdout = stdout_buf.bytes();
        res.raw_stderr = stderr_buf.bytes();

        match exit_status {
            Ok(status) => {
                res.exit_code = status.code().unwrap_or(-1);
            }
            Err(e) => {
                res.stream_error = format!("execute stdio verifier: {e}");
                let err = OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    res.stream_error.clone(),
                    false,
                );
                return (res, Err(err));
            }
        }

        if timed_out {
            res.timed_out = true;
            res.stream_error = format!("stdio verifier timed out after {timeout:?}");
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }
        if stdout_buf.truncated() {
            res.truncated = true;
            res.stream_error = format!("stdio verifier stdout exceeded {max_stdout} bytes");
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_STREAM_TRUNCATED,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }
        if stderr_buf.truncated() {
            res.truncated = true;
            res.stream_error = format!("stdio verifier stderr exceeded {max_stderr} bytes");
            let err = OathError::gate(
                GateStatus::Inconclusive,
                REASON_STREAM_TRUNCATED,
                res.stream_error.clone(),
                false,
            );
            return (res, Err(err));
        }

        let (resp, cases, missing, dupes, val_res) = validate_response_internal(
            &res.raw_stdout,
            req,
            cfg.independent_observer,
            res.exit_code,
        );
        res.response = resp;
        res.observed_cases = cases;
        res.missing_cases = missing;
        res.duplicate_cases = dupes;
        if let Err(err) = val_res {
            res.stream_error = err.to_string();
            return (res, Err(err));
        }

        if res.exit_code != 0
            && res
                .response
                .as_ref()
                .is_some_and(|r| r.domain_verdict == DomainVerdict::Pass)
        {
            let err = OathError::gate(
                GateStatus::Failed,
                REASON_INCOMPLETE_EXECUTION,
                format!(
                    "stdio verifier exited with status {} while claiming domain_verdict=pass",
                    res.exit_code
                ),
                false,
            );
            res.stream_error = err.to_string();
            return (res, Err(err));
        }

        res.stream_valid = true;
        (res, Ok(()))
    }
}

/// Checks that `binary_path` is an absolute path with non-symlink parent directories pointing
/// to a non-symlink regular executable file whose SHA-256 digest matches `expected_hex`.
pub fn verify_binary_digest(binary_path: &Path, expected_hex: &str) -> Result<String, OathError> {
    let want = validate_binary_inputs(binary_path, expected_hex)?;
    let mut f = open_verified_regular_executable(binary_path)?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    format!("hash launcher binary {binary_path:?} failed: {e}"),
                    false,
                ));
            }
        }
    }
    let got = hex::encode(hasher.finalize());
    if !constant_time_eq(got.as_bytes(), want.as_bytes()) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("launcher binary SHA-256 mismatch: got {got}, expected {want}"),
            false,
        ));
    }
    Ok(got)
}

/// Strictly validates raw stdout JSON bytes against `oath.adapter.stdio/v1` and `req`.
pub fn validate_response(
    raw: &[u8],
    req: &Request,
    independent_observer: bool,
) -> Result<(Response, Vec<ObservedCase>), OathError> {
    let (resp, cases, _, _, res) =
        validate_response_internal(raw, req, independent_observer, 0);
    res?;
    Ok((
        resp.expect("response present on Ok"),
        cases,
    ))
}

fn validate_binary_inputs(binary_path: &Path, expected_hex: &str) -> Result<String, OathError> {
    if binary_path.as_os_str().is_empty() || !binary_path.is_absolute() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("launcher binary path {binary_path:?} must be non-empty and absolute"),
            false,
        ));
    }
    let want = expected_hex.trim().to_ascii_lowercase();
    if want.len() != 64 || !is_hex_string(&want) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "expected_sha256 must be a 64-character hex SHA-256 digest",
            false,
        ));
    }
    let parent = clean_path(binary_path.parent().unwrap_or_else(|| Path::new("/")));
    let eval_parent = fs::canonicalize(&parent).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("resolve launcher parent directory {parent:?} failed: {e}"),
            false,
        )
    })?;
    if clean_path(&eval_parent) != parent {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!(
                "launcher binary parent directory {parent:?} contains symlink (resolved to {eval_parent:?})"
            ),
            false,
        ));
    }
    Ok(want)
}

fn open_verified_regular_executable(binary_path: &Path) -> Result<File, OathError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(binary_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("launcher binary {binary_path:?} must not be a symlink"),
                    false,
                )
            } else {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("open launcher binary {binary_path:?} failed: {e}"),
                    false,
                )
            }
        })?;
    let meta = f.metadata().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("stat launcher binary {binary_path:?} failed: {e}"),
            false,
        )
    })?;
    if !meta.is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("launcher binary {binary_path:?} must be a regular file"),
            false,
        ));
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("launcher binary {binary_path:?} is not executable"),
            false,
        ));
    }
    Ok(f)
}

/// Eliminates verify-vs-exec TOCTOU (P0-16) by opening the binary once with
/// `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, hashing while copying into a private `0700`
/// ephemeral directory as a `0500` fsynced executable, and returning that staged copy.
fn verify_and_stage_binary(
    binary_path: &Path,
    expected_hex: &str,
) -> Result<(PathBuf, TempDir, String), OathError> {
    let want = validate_binary_inputs(binary_path, expected_hex)?;
    let mut src = open_verified_regular_executable(binary_path)?;

    let stage_dir = tempfile::Builder::new()
        .prefix("oath-stdio-")
        .tempdir()
        .map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                format!("create ephemeral staging dir failed: {e}"),
                false,
            )
        })?;
    fs::set_permissions(stage_dir.path(), fs::Permissions::from_mode(0o700)).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            format!("chmod ephemeral staging dir failed: {e}"),
            false,
        )
    })?;

    let file_name = binary_path
        .file_name()
        .ok_or_else(|| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("launcher binary path {binary_path:?} missing filename"),
                false,
            )
        })?;
    let dst_path = stage_dir.path().join(file_name);
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&dst_path)
        .map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                format!("create staged binary failed: {e}"),
                false,
            )
        })?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = src.read(&mut buf).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                format!("stage/hash launcher binary {binary_path:?} failed: {e}"),
                false,
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n]).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                format!("stage/hash launcher binary {binary_path:?} failed: {e}"),
                false,
            )
        })?;
    }

    let got = hex::encode(hasher.finalize());
    if !constant_time_eq(got.as_bytes(), want.as_bytes()) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("launcher binary SHA-256 mismatch: got {got}, expected {want}"),
            false,
        ));
    }
    dst.sync_all().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            format!("fsync staged binary failed: {e}"),
            false,
        )
    })?;
    fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o500)).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            format!("chmod staged binary failed: {e}"),
            false,
        )
    })?;
    drop(dst);
    Ok((dst_path, stage_dir, got))
}

fn validate_work_dir(work_dir: &str) -> Result<PathBuf, OathError> {
    let p = Path::new(work_dir);
    let abs = if p.is_absolute() {
        clean_path(p)
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("invalid work_dir {work_dir:?}: {e}"),
                false,
            )
        })?;
        clean_path(&cwd.join(p))
    };
    let lmeta = fs::symlink_metadata(&abs).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("lstat work_dir {abs:?} failed: {e}"),
            false,
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("work_dir {abs:?} must not be a symlink"),
            false,
        ));
    }
    if !lmeta.is_dir() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("work_dir {abs:?} must be a directory"),
            false,
        ));
    }
    let eval_wd = fs::canonicalize(&abs).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("resolve work_dir {abs:?} failed: {e}"),
            false,
        )
    })?;
    if clean_path(&eval_wd) != abs {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("work_dir {abs:?} contains symlink component (resolved to {eval_wd:?})"),
            false,
        ));
    }
    Ok(abs)
}

type ValidatedResponseTuple = (
    Option<Response>,
    Vec<ObservedCase>,
    Vec<String>,
    Vec<String>,
    Result<(), OathError>,
);

fn validate_response_internal(
    raw: &[u8],
    req: &Request,
    independent_observer: bool,
    exit_code: i32,
) -> ValidatedResponseTuple {
    let trimmed = trim_ascii_bytes(raw);
    if trimmed.is_empty() {
        return (
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "empty stdio verifier response",
                false,
            )),
        );
    }

    if let Err(err) = validate_strict_json_no_case_collisions(trimmed) {
        return (None, Vec::new(), Vec::new(), Vec::new(), Err(err));
    }

    let resp: Response = match serde_json::from_slice(trimmed) {
        Ok(r) => r,
        Err(e) => {
            return (
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("invalid stdio verifier response JSON: {e}"),
                    false,
                )),
            );
        }
    };

    if resp.schema_version != SCHEMA_VERSION {
        let msg = format!(
            "invalid stdio response schema_version {:?}; required {SCHEMA_VERSION:?}",
            resp.schema_version
        );
        return (
            Some(resp),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )),
        );
    }
    if resp.run_id != req.run_id {
        let msg = format!(
            "stdio response run_id {:?} does not match request run_id {:?}",
            resp.run_id, req.run_id
        );
        return (
            Some(resp),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )),
        );
    }
    if resp.evidence_kind.trim().is_empty() {
        return (
            Some(resp),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "stdio response missing required non-empty evidence_kind",
                false,
            )),
        );
    }
    if !resp.execution_error.present {
        return (
            Some(resp),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_MISSING_EXECUTION_ERROR_FIELD,
                "stdio response missing mandatory explicit execution_error field (absence != null)",
                false,
            )),
        );
    }
    if !resp.complete {
        return (
            Some(resp),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "stdio response marked complete=false",
                false,
            )),
        );
    }
    if resp.domain_verdict == DomainVerdict::Pass && !resp.execution_error.is_explicit_null() {
        return (
            Some(resp),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "stdio response claims domain_verdict=pass with non-null execution_error",
                false,
            )),
        );
    }

    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_id: BTreeMap<String, ObservedCase> = BTreeMap::new();
    let mut dup_set = BTreeSet::new();

    for (i, mut c) in resp.cases.clone().into_iter().enumerate() {
        let id = c.id.trim().to_string();
        if id.is_empty() {
            return (
                Some(resp),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("stdio response cases[{i}] missing required non-empty id"),
                    false,
                )),
            );
        }
        c.id = id.clone();
        if c.platform.is_empty() {
            c.platform = req.platform.clone();
        }
        if c.purpose.is_empty() {
            c.purpose = req.purpose.clone();
        }
        c.independent = independent_observer;

        let count = {
            let entry = seen.entry(id.clone()).or_insert(0);
            *entry += 1;
            *entry
        };
        if count > 1 {
            dup_set.insert(id.clone());
            if let Some(prev) = by_id.get_mut(&id) {
                prev.status = CaseOutcomeStatus::Duplicate;
                prev.terminal_count = Counter(count);
            }
            continue;
        }
        if c.status == CaseOutcomeStatus::Pass && c.terminal_count != Counter(1) {
            c.status = CaseOutcomeStatus::Incomplete;
        }
        by_id.insert(id, c);
    }

    let cases: Vec<ObservedCase> = by_id.values().cloned().collect();
    let dupes: Vec<String> = dup_set.into_iter().collect();

    let mut missing_set = BTreeSet::new();
    for exp in &req.expected_cases {
        match by_id.get(exp) {
            Some(obs) if obs.status != CaseOutcomeStatus::Incomplete => {}
            _ => {
                missing_set.insert(exp.clone());
            }
        }
    }
    let missing: Vec<String> = missing_set.into_iter().collect();

    if !req.expected_cases.is_empty() && resp.cases.is_empty() {
        let msg = format!(
            "enumerated obligations ({} expected cases) cannot be satisfied by exit code {exit_code} or aggregate counts without explicit per-case terminal records",
            req.expected_cases.len()
        );
        return (
            Some(resp),
            cases,
            missing,
            dupes,
            Err(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_MISSING,
                msg,
                false,
            )),
        );
    }
    if resp.passed_count.is_some_and(|c| c.0 > 0) && resp.cases.is_empty() {
        return (
            Some(resp),
            cases,
            missing,
            dupes,
            Err(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_MISSING,
                "aggregate passed_count cannot satisfy verifier outcome without explicit per-case terminal records",
                false,
            )),
        );
    }
    if !dupes.is_empty() {
        let msg = format!("duplicate terminal case records: {}", dupes.join(", "));
        return (
            Some(resp),
            cases,
            missing,
            dupes,
            Err(OathError::gate(
                GateStatus::Failed,
                REASON_DUPLICATE_TERMINAL_EVENT,
                msg,
                false,
            )),
        );
    }
    if !missing.is_empty() {
        let msg = format!("missing explicit terminal case records: {}", missing.join(", "));
        return (
            Some(resp),
            cases,
            missing,
            dupes,
            Err(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_MISSING,
                msg,
                false,
            )),
        );
    }

    if resp.domain_verdict == DomainVerdict::Pass {
        if cases.is_empty() {
            return (
                Some(resp),
                cases,
                missing,
                dupes,
                Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_ZERO_TEST_SUITE,
                    "stdio response cannot claim domain_verdict=pass with zero cases",
                    false,
                )),
            );
        }
        for c in &cases {
            if c.status != CaseOutcomeStatus::Pass {
                let msg = format!(
                    "stdio response claims domain_verdict=pass while case {:?} has status {:?}",
                    c.id, c.status
                );
                return (
                    Some(resp),
                    cases,
                    missing,
                    dupes,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        msg,
                        false,
                    )),
                );
            }
        }
    }

    let mut actual_passed = Counter(0);
    let mut actual_failed = Counter(0);
    let mut actual_skipped = Counter(0);
    for c in &cases {
        match c.status {
            CaseOutcomeStatus::Pass => actual_passed.0 += 1,
            CaseOutcomeStatus::Fail | CaseOutcomeStatus::BuildFail => actual_failed.0 += 1,
            CaseOutcomeStatus::Skip | CaseOutcomeStatus::Xfail => actual_skipped.0 += 1,
            _ => {}
        }
    }
    if let Some(want) = resp.passed_count
        && want != actual_passed
    {
        let msg = format!(
            "stdio response passed_count={} does not match observed passing cases={}",
            want.0, actual_passed.0
        );
        return (
            Some(resp),
            cases,
            missing,
            dupes,
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )),
        );
    }
    if let Some(want) = resp.failed_count
        && want != actual_failed
    {
        let msg = format!(
            "stdio response failed_count={} does not match observed failing cases={}",
            want.0, actual_failed.0
        );
        return (
            Some(resp),
            cases,
            missing,
            dupes,
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )),
        );
    }
    if let Some(want) = resp.skipped_count
        && want != actual_skipped
    {
        let msg = format!(
            "stdio response skipped_count={} does not match observed skipped cases={}",
            want.0, actual_skipped.0
        );
        return (
            Some(resp),
            cases,
            missing,
            dupes,
            Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )),
        );
    }

    for (i, link) in resp.case_claim_links.iter().enumerate() {
        let cid = link.case_id.trim();
        if cid.is_empty() || link.claim_id.trim().is_empty() {
            return (
                Some(resp),
                cases,
                missing,
                dupes,
                Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("stdio response case_claim_links[{i}] missing required case_id or claim_id"),
                    false,
                )),
            );
        }
        let Some(obs) = by_id.get(cid) else {
            let msg = format!(
                "stdio response case_claim_links[{i}] references missing case {cid:?}"
            );
            return (
                Some(resp),
                cases,
                missing,
                dupes,
                Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    msg,
                    false,
                )),
            );
        };
        if link.satisfied && obs.status != CaseOutcomeStatus::Pass {
            let msg = format!(
                "stdio response case_claim_links[{i}] marks claim {:?} satisfied for non-passing case {cid:?} (status={:?})",
                link.claim_id, obs.status
            );
            return (
                Some(resp),
                cases,
                missing,
                dupes,
                Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    msg,
                    false,
                )),
            );
        }
    }

    (Some(resp), cases, missing, dupes, Ok(()))
}

#[derive(Clone)]
struct BoundedWriter {
    inner: Arc<Mutex<BoundedState>>,
}

struct BoundedState {
    buf: Vec<u8>,
    limit: usize,
    truncated: bool,
}

impl BoundedWriter {
    fn new(limit: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BoundedState {
                buf: Vec::new(),
                limit,
                truncated: false,
            })),
        }
    }

    fn write_bytes(&self, p: &[u8]) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rem = st.limit.saturating_sub(st.buf.len());
        if rem == 0 {
            st.truncated = true;
            return;
        }
        if p.len() > rem {
            st.buf.extend_from_slice(&p[..rem]);
            st.truncated = true;
            return;
        }
        st.buf.extend_from_slice(p);
    }

    fn bytes(&self) -> Vec<u8> {
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.buf.clone()
    }

    fn truncated(&self) -> bool {
        let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.truncated
    }
}

fn drain_into<R: Read>(r: &mut R, bw: &BoundedWriter) {
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => bw.write_bytes(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn clean_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            _ => out.push(comp.as_os_str()),
        }
    }
    out
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn is_hex_string(s: &str) -> bool {
    s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::types::REASON_DUPLICATE_JSON_KEY;
    use std::os::unix::fs::symlink;

    fn write_mock_verifier(dir: &Path, name: &str, script_body: &str) -> (PathBuf, String) {
        let p = dir.join(name);
        let content = format!("#!/usr/bin/env python3\n{script_body}\n");
        fs::write(&p, content.as_bytes()).expect("write mock verifier");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod mock verifier");
        let digest = hex::encode(Sha256::digest(content.as_bytes()));
        (p, digest)
    }

    #[test]
    fn execute_valid_protocol_and_minimal_env() {
        let dir = tempfile::tempdir().expect("tempdir");
        let script = r#"
import json, os, sys
req = json.loads(sys.stdin.read())
assert req["schema_version"] == "oath.adapter.stdio/v1"
assert os.environ.get("GOTOOLCHAIN") == "local"
assert "LD_PRELOAD" not in os.environ
resp = {
    "schema_version": "oath.adapter.stdio/v1",
    "run_id": req["run_id"],
    "evidence_kind": "external_blackbox",
    "domain_verdict": "pass",
    "execution_error": None,
    "complete": True,
    "cases": [
        {
            "id": "ext/case_1",
            "package": "ext",
            "test": "case_1",
            "leaf": "case_1",
            "purpose": req["purpose"],
            "status": "pass",
            "duration_ms": "12",
            "terminal_count": "1",
            "platform": req["platform"],
            "independent": True
        },
        {
            "id": "ext/case_2",
            "package": "ext",
            "test": "case_2",
            "leaf": "case_2",
            "purpose": req["purpose"],
            "status": "pass",
            "duration_ms": "5",
            "terminal_count": "1",
            "platform": req["platform"],
            "independent": True
        }
    ]
}
sys.stdout.write(json.dumps(resp))
"#;
        let (bin_path, digest) = write_mock_verifier(dir.path(), "ok_verifier.py", script);
        let mut allowed_env = BTreeMap::new();
        allowed_env.insert("PATH".to_string(), "/usr/local/go/bin:/usr/bin:/bin".to_string());
        let (res, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: bin_path,
                expected_sha256: digest.clone(),
                allowed_env,
                timeout: Duration::from_secs(5),
                independent_observer: true,
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-001".to_string(),
                platform: "linux/amd64".to_string(),
                purpose: "acceptance".to_string(),
                expected_cases: vec!["ext/case_1".to_string(), "ext/case_2".to_string()],
                ..Default::default()
            },
        );
        err.unwrap_or_else(|e| {
            panic!("unexpected error: {e} (stderr={})", String::from_utf8_lossy(&res.raw_stderr))
        });
        assert!(res.stream_valid && !res.timed_out && !res.truncated);
        assert_eq!(res.binary_sha256, digest);
        assert_eq!(res.observed_cases.len(), 2);
    }

    #[test]
    fn execute_digest_mismatch_and_symlink_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (bin_path, _) = write_mock_verifier(dir.path(), "v.py", "import sys; sys.exit(0)");

        let (_, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: bin_path.clone(),
                expected_sha256: "a".repeat(64),
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-bad-digest".to_string(),
                ..Default::default()
            },
        );
        let err = err.expect_err("expected digest mismatch error");
        let (_, reason, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(reason, REASON_INVALID_SIGNATURE_OR_SCHEMA);

        let link_path = dir.path().join("v_link.py");
        symlink(&bin_path, &link_path).expect("symlink");
        let (_, digest) = write_mock_verifier(dir.path(), "v2.py", "import sys; sys.exit(0)");
        let (_, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: link_path,
                expected_sha256: digest,
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-symlink".to_string(),
                ..Default::default()
            },
        );
        let err = err.expect_err("expected symlink rejection");
        let (_, reason, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(reason, REASON_ESCAPING_SYMLINK_OR_COLLISION);
    }

    #[test]
    fn execute_rejects_aggregate_count_only_and_missing_evidence_kind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agg_script = r#"
import json, sys
req = json.loads(sys.stdin.read())
sys.stdout.write(json.dumps({
    "schema_version": "oath.adapter.stdio/v1",
    "run_id": req["run_id"],
    "evidence_kind": "external_blackbox",
    "domain_verdict": "pass",
    "execution_error": None,
    "complete": True,
    "passed_count": "2"
}))
"#;
        let (bin_path, digest) = write_mock_verifier(dir.path(), "agg_only.py", agg_script);
        let (res, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: bin_path,
                expected_sha256: digest,
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-agg".to_string(),
                expected_cases: vec!["ext/a".to_string(), "ext/b".to_string()],
                ..Default::default()
            },
        );
        let err = err.expect_err("expected aggregate-count-only rejection");
        assert!(!res.stream_valid);
        let (_, reason, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(reason, REASON_REQUIRED_CASE_MISSING);

        let req = Request {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: "r1".to_string(),
            ..Default::default()
        };
        let no_kind = br#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"","domain_verdict":"pass","execution_error":null,"complete":true}"#;
        assert!(validate_response(no_kind, &req, true).is_err());

        let no_err_field = br#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","complete":true}"#;
        let err = validate_response(no_err_field, &req, true).expect_err("missing execution_error");
        let (_, reason, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(reason, REASON_MISSING_EXECUTION_ERROR_FIELD);

        let dup_key = br#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","domain_verdict":"pass","execution_error":null,"complete":true}"#;
        let err = validate_response(dup_key, &req, true).expect_err("duplicate key");
        let (_, reason, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(reason, REASON_DUPLICATE_JSON_KEY);
    }

    #[test]
    fn execute_truncation_and_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");

        let (big_bin, big_digest) =
            write_mock_verifier(dir.path(), "big.py", "import sys\nsys.stdout.write('A' * 4096)");
        let (res, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: big_bin,
                expected_sha256: big_digest,
                max_stdout_bytes: 512,
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-trunc".to_string(),
                ..Default::default()
            },
        );
        let err = err.expect_err("expected truncation failure");
        assert!(res.truncated && !res.stream_valid);
        let (_, reason, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(reason, REASON_STREAM_TRUNCATED);

        let (slow_bin, slow_digest) =
            write_mock_verifier(dir.path(), "slow.py", "import time\ntime.sleep(5)");
        let (res, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: slow_bin,
                expected_sha256: slow_digest,
                timeout: Duration::from_millis(150),
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-timeout".to_string(),
                ..Default::default()
            },
        );
        assert!(err.is_err() && res.timed_out && !res.stream_valid);
    }

    #[test]
    fn execute_blocks_blocked_env_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (bin_path, digest) =
            write_mock_verifier(dir.path(), "env.py", "import sys; sys.exit(0)");
        let mut env_overrides = BTreeMap::new();
        env_overrides.insert("LD_PRELOAD".to_string(), "/evil.so".to_string());
        let (_, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: bin_path,
                expected_sha256: digest,
                env_overrides,
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-env".to_string(),
                ..Default::default()
            },
        );
        assert!(err.is_err());
    }

    #[test]
    fn validate_response_nonzero_exit_conflict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let raw_resp = serde_json::json!({
            "schema_version": SCHEMA_VERSION,
            "run_id": "run-exit1",
            "evidence_kind": "blackbox",
            "domain_verdict": "pass",
            "execution_error": null,
            "complete": true
        })
        .to_string();
        let lit = serde_json::to_string(&raw_resp).expect("json string literal");
        let script = format!("import sys; sys.stdout.write({lit}); sys.exit(1)");
        let (bin_path, digest) = write_mock_verifier(dir.path(), "exit1.py", &script);
        let (res, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: bin_path,
                expected_sha256: digest,
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "run-exit1".to_string(),
                ..Default::default()
            },
        );
        assert!(err.is_err() && !res.stream_valid);
    }

    #[test]
    fn verify_and_stage_rejects_symlink_parent_and_cleans_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real_dir = dir.path().join("real");
        fs::create_dir_all(&real_dir).expect("mkdir");
        let (bin_path, digest) = write_mock_verifier(&real_dir, "v.py", "import sys; sys.exit(0)");

        let sym_dir = dir.path().join("sym");
        symlink(&real_dir, &sym_dir).expect("symlink dir");
        assert!(verify_binary_digest(&sym_dir.join("v.py"), &digest).is_err());

        let (staged, stage_dir, got_digest) =
            verify_and_stage_binary(&bin_path, &digest).expect("verify_and_stage_binary");
        assert_eq!(got_digest, digest);
        assert_eq!(
            fs::metadata(stage_dir.path())
                .expect("stat stage dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&staged)
                .expect("stat staged")
                .permissions()
                .mode()
                & 0o777,
            0o500
        );
        fs::write(&bin_path, b"#!/bin/sh\necho PWNED\n").expect("overwrite original");
        let raw = fs::read_to_string(&staged).expect("read staged");
        assert!(!raw.contains("PWNED"));
    }

    #[test]
    fn validate_response_p017_hardening() {
        let req = Request {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: "r1".to_string(),
            ..Default::default()
        };
        let cases = [
            ("bogus_status", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"bogus","terminal_count":"1"}]}"#),
            ("pass_with_fail_case", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"fail","terminal_count":"1"}]}"#),
            ("pass_with_skip_case", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"skip","terminal_count":"1"}]}"#),
            ("pass_with_zero_cases", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[]}"#),
            ("passed_count_mismatch", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"passed_count":"2","cases":[{"id":"ext/a","status":"pass","terminal_count":"1"}]}"#),
            ("failed_count_mismatch", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"failed_count":"0","cases":[{"id":"ext/a","status":"fail","terminal_count":"1"}]}"#),
            ("skipped_count_mismatch", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"skipped_count":"2","cases":[{"id":"ext/a","status":"skip","terminal_count":"1"}]}"#),
            ("claim_missing_case", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"pass","terminal_count":"1"}],"case_claim_links":[{"case_id":"ext/missing","claim_id":"C1","event_id":"e1","satisfied":true}]}"#),
            ("claim_satisfied_on_fail", r#"{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"fail","terminal_count":"1"}],"case_claim_links":[{"case_id":"ext/a","claim_id":"C1","event_id":"e1","satisfied":true}]}"#),
        ];
        for (name, raw) in cases {
            assert!(
                validate_response(raw.as_bytes(), &req, true).is_err(),
                "{name}: expected rejection"
            );
        }
    }

    #[test]
    fn execute_blocks_allowed_env_and_symlink_workdir_and_stderr_trunc() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (bin_path, digest) = write_mock_verifier(
            dir.path(),
            "v.py",
            "import sys; sys.stderr.write('E' * 2048); sys.exit(0)",
        );

        for k in ["LD_PRELOAD", "PYTHONPATH", "RUSTFLAGS"] {
            let mut allowed_env = BTreeMap::new();
            allowed_env.insert(k.to_string(), "/evil".to_string());
            let (_, err) = Adapter::new().execute(
                &LauncherConfig {
                    binary_path: bin_path.clone(),
                    expected_sha256: digest.clone(),
                    allowed_env,
                    ..Default::default()
                },
                &Request {
                    schema_version: SCHEMA_VERSION.to_string(),
                    run_id: "r-allowed-blocked".to_string(),
                    ..Default::default()
                },
            );
            assert!(err.is_err(), "expected AllowedEnv key {k} rejected");
        }

        let real_wd = dir.path().join("wd");
        fs::create_dir_all(&real_wd).expect("mkdir wd");
        let sym_wd = dir.path().join("wd_sym");
        symlink(&real_wd, &sym_wd).expect("symlink wd");
        let (_, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: bin_path.clone(),
                expected_sha256: digest.clone(),
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "r-sym-wd".to_string(),
                work_dir: sym_wd.to_string_lossy().into_owned(),
                ..Default::default()
            },
        );
        assert!(err.is_err(), "expected symlinked work_dir rejected");

        let (res, err) = Adapter::new().execute(
            &LauncherConfig {
                binary_path: bin_path,
                expected_sha256: digest,
                max_stderr_bytes: 128,
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
            &Request {
                schema_version: SCHEMA_VERSION.to_string(),
                run_id: "r-stderr-trunc".to_string(),
                ..Default::default()
            },
        );
        let err = err.expect_err("expected stderr truncation failure");
        assert!(res.truncated && !res.stream_valid);
        let (_, reason, _) = err.gate_details(GateStatus::Failed, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(reason, REASON_STREAM_TRUNCATED);

        let bw = BoundedWriter::new(64);
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let bw = bw.clone();
                thread::spawn(move || {
                    for _ in 0..20 {
                        bw.write_bytes(b"abcdef");
                        let _ = bw.bytes();
                        let _ = bw.truncated();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("thread join");
        }
        assert!(bw.truncated());
    }
}
