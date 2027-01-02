//! Independent observer supervisor for `go test -json -count=1` (R27, R62).

use crate::adapter::gotest::{GoTestAdapter, GoTestParseOptions};
use crate::adapter::is_case_platform_exempt;
use crate::cache::{should_force_count_one, validate_cache_config};
use crate::env::{build_minimal_env, env_entries_to_pairs, finalize_env_entries};
use oath_core::jcs::canonical_json_and_sha256;
use oath_core::types::{
    CaseOutcomeStatus, DomainVerdict, GateStatus, IsolationTier, NullableError, OathError,
    RunResult, RunSpec, REASON_CACHE_ISOLATION_VIOLATION, REASON_INCOMPLETE_EXECUTION,
    REASON_INFRA_FAULT, REASON_MISSING_INDEPENDENT_OBSERVER, REASON_POLICY_VIOLATION,
    REASON_STREAM_TRUNCATED,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_STDERR_BYTES: usize = 4 * 1024 * 1024;

/// Executes `go test -json -count=1` as an independent observer outside candidate code,
/// enforcing minimal env, cache separation, bounded output capture, and strict streaming
/// parsing (R27, R62).
pub struct Supervisor {
    adapter: Arc<dyn GoTestAdapter>,
}

impl Supervisor {
    pub fn new(adapter: Arc<dyn GoTestAdapter>) -> Self {
        Self { adapter }
    }

    /// Runs `go test` with `-json` and `-count=1` (forced for protected runs and `--no-cache`),
    /// private clean `HOME`/`TMPDIR`, minimal allowlisted environment, timeout, and bounded
    /// output capture.
    pub fn run_go_test(
        &self,
        spec: &RunSpec,
        packages: &[String],
    ) -> Result<RunResult, OathError> {
        let mut res = RunResult {
            run_id: spec.run_id.clone(),
            exit_code: 0,
            timed_out: false,
            stream_truncated: false,
            stream_closed_cleanly: false,
            infra_fault: false,
            infra_fault_reason: String::new(),
            environment_digest: String::new(),
            invocation_digest: String::new(),
            command_digest: String::new(),
            raw_stdout: Vec::new(),
            raw_stderr: Vec::new(),
            observed_cases: Vec::new(),
            case_claim_links: Vec::new(),
            unmapped_claims: Vec::new(),
            execution_error: NullableError::some(REASON_INCOMPLETE_EXECUTION),
            domain_verdict: DomainVerdict::Unknown,
        };

        if let Err(err) = validate_packages(packages) {
            res.execution_error = NullableError::some(REASON_POLICY_VIOLATION);
            res.domain_verdict = DomainVerdict::Unknown;
            return Err(err);
        }

        let ci_mode = spec.isolation_tier >= IsolationTier::Tier2;
        if let Err(err) = validate_cache_config(
            spec.isolation_tier,
            &spec.trust_domain,
            &spec.build_cache_dir,
            ci_mode,
            spec.no_cache,
        ) {
            res.execution_error = NullableError::some(REASON_CACHE_ISOLATION_VIOLATION);
            res.domain_verdict = DomainVerdict::Unknown;
            return Err(err);
        }

        let ephemeral = tempfile::Builder::new()
            .prefix("oath-run-")
            .tempdir()
            .map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create ephemeral dir: {e}"),
                    true,
                )
            })?;

        let home_dir = ephemeral.path().join("home");
        let tmp_dir = ephemeral.path().join("tmp");
        fs::create_dir_all(&home_dir).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create private HOME: {e}"),
                true,
            )
        })?;
        fs::create_dir_all(&tmp_dir).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create private TMPDIR: {e}"),
                true,
            )
        })?;
        let _ = fs::set_permissions(&home_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700));

        // Validate caller-supplied allowed_env strictly via build_minimal_env FIRST (P0-11, P1-20).
        let (base_entries, _) = match build_minimal_env(&spec.allowed_env, &BTreeMap::new()) {
            Ok(v) => v,
            Err(err) => {
                res.execution_error = NullableError::some(REASON_POLICY_VIOLATION);
                res.domain_verdict = DomainVerdict::Unknown;
                return Err(err);
            }
        };

        let go_cache_dir = if !spec.build_cache_dir.is_empty() && !spec.no_cache {
            crate::cache::clean_path(Path::new(&spec.build_cache_dir))
        } else {
            let d = ephemeral.path().join("gocache");
            fs::create_dir_all(&d).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("create cold GOCACHE: {e}"),
                    true,
                )
            })?;
            let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
            d
        };

        let mut internal = BTreeMap::new();
        internal.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());
        internal.insert("TMPDIR".to_string(), tmp_dir.to_string_lossy().into_owned());
        internal.insert(
            "GOCACHE".to_string(),
            go_cache_dir.to_string_lossy().into_owned(),
        );
        let (env_entries, env_digest) = inject_internal_env(&base_entries, &internal);
        res.environment_digest = env_digest;

        let cmd_name = if spec.command.is_empty() {
            "go"
        } else {
            spec.command.as_str()
        };
        let resolved_cmd = resolve_executable(cmd_name, &env_entries).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("resolve command {cmd_name:?}: {e}"),
                true,
            )
        })?;
        res.command_digest = sha256_file(&resolved_cmd).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("hash command binary {resolved_cmd:?}: {e}"),
                true,
            )
        })?;

        let force_count_one = should_force_count_one(spec.isolation_tier, spec.no_cache, true);
        let args = build_go_test_args(&spec.args, packages, force_count_one);
        res.invocation_digest = compute_invocation_digest(&resolved_cmd, &args, spec)?;

        let max_out = if spec.max_output_bytes > 0 {
            spec.max_output_bytes
        } else {
            DEFAULT_MAX_OUTPUT_BYTES
        };
        let max_err = if spec.max_output_bytes > 0 {
            spec.max_output_bytes.min(DEFAULT_MAX_STDERR_BYTES)
        } else {
            DEFAULT_MAX_STDERR_BYTES
        };

        let mut cmd = Command::new(&resolved_cmd);
        cmd.args(&args)
            .env_clear()
            .envs(env_entries_to_pairs(&env_entries))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !spec.work_dir.is_empty() {
            cmd.current_dir(&spec.work_dir);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                res.exit_code = -1;
                res.infra_fault = true;
                res.infra_fault_reason = e.to_string();
                res.execution_error = NullableError::some(REASON_INFRA_FAULT);
                res.domain_verdict = DomainVerdict::Unknown;
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("spawn {resolved_cmd:?}: {e}"),
                    true,
                ));
            }
        };

        let stdout_pipe = child.stdout.take().ok_or_else(|| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "missing stdout pipe",
                true,
            )
        })?;
        let stderr_pipe = child.stderr.take().ok_or_else(|| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "missing stderr pipe",
                true,
            )
        })?;

        let out_handle = thread::spawn(move || read_bounded(stdout_pipe, max_out));
        let err_handle = thread::spawn(move || read_bounded(stderr_pipe, max_err));

        let status = if spec.timeout_ms > 0 {
            let deadline = Instant::now() + Duration::from_millis(spec.timeout_ms);
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => break st,
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            if let Ok((b, t)) = out_handle.join() {
                                res.raw_stdout = b;
                                res.stream_truncated = t;
                            }
                            if let Ok((b, _)) = err_handle.join() {
                                res.raw_stderr = b;
                            }
                            res.timed_out = true;
                            res.stream_closed_cleanly = false;
                            res.exit_code = -1;
                            res.execution_error = NullableError::some("timeout");
                            res.domain_verdict = DomainVerdict::Timeout;
                            return Ok(res);
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => {
                        res.exit_code = -1;
                        res.infra_fault = true;
                        res.infra_fault_reason = e.to_string();
                        res.stream_closed_cleanly = false;
                        res.execution_error = NullableError::some(REASON_INFRA_FAULT);
                        res.domain_verdict = DomainVerdict::Unknown;
                        return Ok(res);
                    }
                }
            }
        } else {
            match child.wait() {
                Ok(st) => st,
                Err(e) => {
                    res.exit_code = -1;
                    res.infra_fault = true;
                    res.infra_fault_reason = e.to_string();
                    res.stream_closed_cleanly = false;
                    res.execution_error = NullableError::some(REASON_INFRA_FAULT);
                    res.domain_verdict = DomainVerdict::Unknown;
                    return Ok(res);
                }
            }
        };

        let (stdout_bytes, stdout_trunc) = out_handle.join().unwrap_or_default();
        let (stderr_bytes, _stderr_trunc) = err_handle.join().unwrap_or_default();
        res.raw_stdout = stdout_bytes;
        res.raw_stderr = stderr_bytes;
        res.stream_truncated = stdout_trunc;
        res.exit_code = status.code().unwrap_or(-1);

        if res.stream_truncated {
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_STREAM_TRUNCATED);
            res.domain_verdict = DomainVerdict::Unknown;
            return Ok(res);
        }

        res.stream_closed_cleanly = true;
        self.parse_and_populate(&res.raw_stdout.clone(), spec, true, &mut res);
        Ok(res)
    }

    /// Parses a `go test -json` stream from an existing qualified CI run while strictly
    /// enforcing the independent-observer contract (R27).
    pub fn parse_external_go_test_stream(
        &self,
        reader: &mut dyn Read,
        spec: &RunSpec,
    ) -> Result<RunResult, OathError> {
        let mut res = RunResult {
            run_id: spec.run_id.clone(),
            exit_code: 0,
            timed_out: false,
            stream_truncated: false,
            stream_closed_cleanly: false,
            infra_fault: false,
            infra_fault_reason: String::new(),
            environment_digest: String::new(),
            invocation_digest: String::new(),
            command_digest: String::new(),
            raw_stdout: Vec::new(),
            raw_stderr: Vec::new(),
            observed_cases: Vec::new(),
            case_claim_links: Vec::new(),
            unmapped_claims: Vec::new(),
            execution_error: NullableError::some(REASON_INCOMPLETE_EXECUTION),
            domain_verdict: DomainVerdict::Unknown,
        };

        if !spec.isolation_props.external_supervisor {
            res.execution_error = NullableError::some(REASON_MISSING_INDEPENDENT_OBSERVER);
            res.domain_verdict = DomainVerdict::Unknown;
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_MISSING_INDEPENDENT_OBSERVER,
                "external go test stream lacks independent external supervisor attestation",
                false,
            ));
        }

        let max_out = if spec.max_output_bytes > 0 {
            spec.max_output_bytes
        } else {
            DEFAULT_MAX_OUTPUT_BYTES
        };
        let (bytes, truncated) = read_bounded(reader, max_out);
        res.raw_stdout = bytes;
        res.stream_truncated = truncated;
        if res.stream_truncated {
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_STREAM_TRUNCATED);
            res.domain_verdict = DomainVerdict::Unknown;
            return Ok(res);
        }

        let (_, env_digest) = build_minimal_env(&spec.allowed_env, &BTreeMap::new())?;
        res.environment_digest = env_digest;
        res.invocation_digest = compute_invocation_digest(&spec.command, &spec.args, spec)?;
        res.stream_closed_cleanly = true;
        self.parse_and_populate(&res.raw_stdout.clone(), spec, true, &mut res);
        Ok(res)
    }

    fn parse_and_populate(
        &self,
        raw_stdout: &[u8],
        spec: &RunSpec,
        independent: bool,
        res: &mut RunResult,
    ) {
        let opts = GoTestParseOptions {
            platform: spec.platform.clone(),
            purpose: spec.purpose.clone(),
            independent_observer: independent,
            expected_packages: spec.expected_packages.clone(),
            expected_cases: spec.expected_scope.clone(),
            pre_declared_platforms: spec.pre_declared_platforms.clone(),
            claim_mappings: spec.claim_mappings.clone(),
        };
        let mut cursor = Cursor::new(raw_stdout);
        let parsed = match self.adapter.parse_stream(&mut cursor, &opts) {
            Ok(p) => p,
            Err(_) => {
                res.stream_closed_cleanly = false;
                res.execution_error = NullableError::some(REASON_INCOMPLETE_EXECUTION);
                res.domain_verdict = DomainVerdict::Unknown;
                return;
            }
        };

        res.observed_cases = parsed.observed_cases;
        res.case_claim_links = parsed.case_claim_links;
        res.unmapped_claims = parsed.unmapped_claims;

        if !parsed.stream_valid {
            res.stream_closed_cleanly = false;
            res.execution_error = NullableError::some(REASON_INCOMPLETE_EXECUTION);
            res.domain_verdict = DomainVerdict::Unknown;
            return;
        }

        // Clean parse succeeded: explicit null execution_error on both pass and domain fail!
        res.execution_error = NullableError::null();

        if !parsed.build_failed_pkgs.is_empty()
            || !parsed.early_exit_pkgs.is_empty()
            || parsed.zero_case_suite
            || !parsed.duplicate_cases.is_empty()
            || !parsed.missing_cases.is_empty()
            || !res.unmapped_claims.is_empty()
            || res.case_claim_links.iter().any(|l| !l.satisfied)
        {
            res.domain_verdict = DomainVerdict::Fail;
            return;
        }

        for obs in &res.observed_cases {
            match obs.status {
                CaseOutcomeStatus::Pass => continue,
                CaseOutcomeStatus::Skip => {
                    if is_case_platform_exempt(&obs.id, &spec.platform, &spec.pre_declared_platforms)
                    {
                        continue;
                    }
                    res.domain_verdict = DomainVerdict::Fail;
                    return;
                }
                _ => {
                    res.domain_verdict = DomainVerdict::Fail;
                    return;
                }
            }
        }

        if res.exit_code != 0 {
            res.domain_verdict = DomainVerdict::Fail;
            return;
        }
        res.domain_verdict = DomainVerdict::Pass;
    }
}

fn validate_packages(packages: &[String]) -> Result<(), OathError> {
    for pkg in packages {
        if pkg.starts_with('-') {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("package argument {pkg:?} must not start with '-'"),
                false,
            ));
        }
    }
    Ok(())
}

fn inject_internal_env(
    base_entries: &[String],
    internal: &BTreeMap<String, String>,
) -> (Vec<String>, String) {
    let upper_internal: std::collections::HashSet<String> =
        internal.keys().map(|k| k.to_ascii_uppercase()).collect();
    let mut env_map = BTreeMap::new();
    for kv in base_entries {
        if let Some((k, v)) = kv.split_once('=')
            && !upper_internal.contains(&k.to_ascii_uppercase())
        {
            env_map.insert(k.to_string(), v.to_string());
        }
    }
    for (k, v) in internal {
        env_map.insert(k.clone(), v.clone());
    }
    finalize_env_entries(&env_map)
}

pub(crate) fn build_go_test_args(
    base_args: &[String],
    packages: &[String],
    force_count_one: bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(base_args.len() + packages.len() + 4);
    let mut has_test_subcmd = false;
    let mut has_json = false;
    let mut has_count_one = false;

    let mut i = 0;
    while i < base_args.len() {
        let arg = &base_args[i];
        if i == 0 && arg == "test" {
            has_test_subcmd = true;
            out.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "-json" || arg == "--json" {
            has_json = true;
            out.push("-json".to_string());
            i += 1;
            continue;
        }
        if force_count_one {
            if arg == "-count" || arg == "--count" {
                if i + 1 < base_args.len() {
                    i += 1;
                }
                if !has_count_one {
                    out.push("-count=1".to_string());
                    has_count_one = true;
                }
                i += 1;
                continue;
            }
            if arg.starts_with("-count=") || arg.starts_with("--count=") {
                if !has_count_one {
                    out.push("-count=1".to_string());
                    has_count_one = true;
                }
                i += 1;
                continue;
            }
        }
        out.push(arg.clone());
        i += 1;
    }

    let mut prefix = Vec::with_capacity(3);
    if !has_test_subcmd {
        prefix.push("test".to_string());
    }
    if !has_json {
        prefix.push("-json".to_string());
    }
    if force_count_one && !has_count_one {
        prefix.push("-count=1".to_string());
    }

    let mut final_args = Vec::with_capacity(prefix.len() + out.len() + packages.len());
    if has_test_subcmd {
        final_args.push(out[0].clone());
        final_args.extend(prefix);
        final_args.extend(out.into_iter().skip(1));
    } else {
        final_args.extend(prefix);
        final_args.extend(out);
    }
    for pkg in packages {
        if !pkg.starts_with('-') {
            final_args.push(pkg.clone());
        }
    }
    final_args
}

fn resolve_executable(cmd_name: &str, env_entries: &[String]) -> Result<String, String> {
    let path = Path::new(cmd_name);
    if cmd_name.contains(std::path::MAIN_SEPARATOR) {
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            return Err(format!("{cmd_name:?} is a directory"));
        }
        return fs::canonicalize(path)
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| e.to_string());
    }
    let path_val = env_entries
        .iter()
        .find_map(|e| e.strip_prefix("PATH="))
        .unwrap_or("");
    for dir in path_val.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join(cmd_name);
        if let Ok(meta) = fs::metadata(&cand)
            && !meta.is_dir()
            && meta.permissions().mode() & 0o111 != 0
        {
            return Ok(cand.to_string_lossy().into_owned());
        }
    }
    Err(format!(
        "executable {cmd_name:?} not found in minimal PATH {path_val:?}"
    ))
}

fn sha256_file(path: &str) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[derive(Serialize)]
struct InvocationDigestPayload<'a> {
    command: &'a str,
    args: &'a [String],
    work_dir: &'a str,
    platform: &'a str,
    profile: &'a str,
    purpose: &'a str,
    group: &'a str,
    no_cache: bool,
}

fn compute_invocation_digest(
    resolved_cmd: &str,
    args: &[String],
    spec: &RunSpec,
) -> Result<String, OathError> {
    let payload = InvocationDigestPayload {
        command: resolved_cmd,
        args,
        work_dir: &spec.work_dir,
        platform: &spec.platform,
        profile: &spec.profile,
        purpose: &spec.purpose,
        group: &spec.group,
        no_cache: spec.no_cache,
    };
    let (_, digest) = canonical_json_and_sha256(&payload)?;
    Ok(digest)
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < limit {
                    let take = (limit - out.len()).min(n);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (out, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::gotest::Adapter as GoTestAdapterImpl;

    #[test]
    fn test_supervisor_external_stream_and_unsatisfied_claim_and_flags() {
        let sup = Supervisor::new(Arc::new(GoTestAdapterImpl::new()));
        let stream = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestOK"}"#,
            r#"{"Action":"pass","Package":"example.com/p","Test":"TestOK","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.02}"#,
        ]
        .join("\n")
            + "\n";

        // Candidate-only self-report MUST be rejected.
        let mut spec = RunSpec {
            run_id: "ext-1".into(),
            platform: "linux/amd64".into(),
            ..Default::default()
        };
        let err = sup
            .parse_external_go_test_stream(&mut Cursor::new(stream.as_bytes()), &spec)
            .unwrap_err();
        assert_eq!(
            err.gate_details(GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION)
                .1,
            REASON_MISSING_INDEPENDENT_OBSERVER
        );

        // External supervisor accepted.
        spec.isolation_props.external_supervisor = true;
        let res = sup
            .parse_external_go_test_stream(&mut Cursor::new(stream.as_bytes()), &spec)
            .unwrap();
        assert_eq!(res.domain_verdict, DomainVerdict::Pass);
        assert!(res.execution_error.is_explicit_null());

        // Platform-exempt skip mapped to claim -> VerdictFail (P1-06).
        let skip_stream = [
            r#"{"Action":"start","Package":"example.com/p"}"#,
            r#"{"Action":"run","Package":"example.com/p","Test":"TestWin"}"#,
            r#"{"Action":"skip","Package":"example.com/p","Test":"TestWin","Elapsed":0.0}"#,
            r#"{"Action":"pass","Package":"example.com/p","Elapsed":0.01}"#,
        ]
        .join("\n")
            + "\n";
        let claim_spec = RunSpec {
            run_id: "claim-1".into(),
            platform: "linux/amd64".into(),
            isolation_props: oath_core::types::IsolationProperties {
                external_supervisor: true,
                ..Default::default()
            },
            pre_declared_platforms: BTreeMap::from([(
                "example.com/p/TestWin".into(),
                oath_core::types::PlatformRule {
                    required_platforms: Some(vec!["windows/amd64".into()]),
                    excluded_platforms: None,
                },
            )]),
            claim_mappings: BTreeMap::from([(
                "example.com/p/TestWin".into(),
                vec!["CLM-WIN".into()],
            )]),
            ..Default::default()
        };
        let claim_res = sup
            .parse_external_go_test_stream(&mut Cursor::new(skip_stream.as_bytes()), &claim_spec)
            .unwrap();
        assert!(claim_res.unmapped_claims.is_empty());
        assert!(!claim_res.case_claim_links[0].satisfied);
        assert_eq!(claim_res.domain_verdict, DomainVerdict::Fail);

        // Env error propagated (P1-20).
        let mut bad_env_spec = spec.clone();
        bad_env_spec
            .allowed_env
            .insert("PATH".into(), "relative/path".into());
        assert!(sup
            .parse_external_go_test_stream(&mut Cursor::new(skip_stream.as_bytes()), &bad_env_spec)
            .is_err());

        // Flag injection rejected (P2-04).
        for bad_pkg in ["-count=0", "-exec=/bin/sh", "--race"] {
            let err = sup
                .run_go_test(
                    &RunSpec {
                        run_id: "flag-inj".into(),
                        work_dir: tempfile::tempdir().unwrap().path().to_string_lossy().into_owned(),
                        isolation_tier: IsolationTier::Tier2,
                        no_cache: true,
                        ..Default::default()
                    },
                    &[bad_pkg.to_string(), "./...".to_string()],
                )
                .unwrap_err();
            assert_eq!(
                err.gate_details(GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION)
                    .0,
                GateStatus::PolicyViolation
            );
        }

        // build_go_test_args forces -json and -count=1.
        let args = build_go_test_args(
            &["-count=5".to_string(), "-run".to_string(), "^TestA$".to_string()],
            &["./...".to_string()],
            true,
        );
        assert!(args.contains(&"-json".to_string()));
        assert!(args.contains(&"-count=1".to_string()));
        assert!(!args.contains(&"-count=5".to_string()));
    }

    #[test]
    fn test_supervisor_run_real_script_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fakego");
        let stream = [
            r#"{"Action":"start","Package":"example.com/sup"}"#,
            r#"{"Action":"run","Package":"example.com/sup","Test":"TestPass"}"#,
            r#"{"Action":"pass","Package":"example.com/sup","Test":"TestPass","Elapsed":0.01}"#,
            r#"{"Action":"pass","Package":"example.com/sup","Elapsed":0.01}"#,
        ]
        .join("\n")
            + "\n";
        fs::write(&script, format!("#!/bin/sh\ncat <<'EOF'\n{stream}EOF\n")).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let sup = Supervisor::new(Arc::new(GoTestAdapterImpl::new()));
        let res = sup
            .run_go_test(
                &RunSpec {
                    run_id: "r-pass".into(),
                    work_dir: dir.path().to_string_lossy().into_owned(),
                    command: script.to_string_lossy().into_owned(),
                    platform: "linux/amd64".into(),
                    isolation_tier: IsolationTier::Tier2,
                    no_cache: true,
                    timeout_ms: 5000,
                    ..Default::default()
                },
                &["./...".to_string()],
            )
            .unwrap();
        assert_eq!(res.domain_verdict, DomainVerdict::Pass);
        assert!(res.execution_error.is_explicit_null());
        assert!(!res.environment_digest.is_empty());
        assert!(!res.invocation_digest.is_empty());
        assert!(!res.command_digest.is_empty());

        // Truncated stream never passes.
        let trunc = sup
            .run_go_test(
                &RunSpec {
                    run_id: "r-trunc".into(),
                    work_dir: dir.path().to_string_lossy().into_owned(),
                    command: script.to_string_lossy().into_owned(),
                    platform: "linux/amd64".into(),
                    isolation_tier: IsolationTier::Tier2,
                    no_cache: true,
                    max_output_bytes: 32,
                    timeout_ms: 5000,
                    ..Default::default()
                },
                &["./...".to_string()],
            )
            .unwrap();
        assert!(trunc.stream_truncated);
        assert!(!trunc.stream_closed_cleanly);
        assert_eq!(
            trunc.execution_error.value.as_deref(),
            Some(REASON_STREAM_TRUNCATED)
        );
        assert_eq!(trunc.domain_verdict, DomainVerdict::Unknown);
    }
}
