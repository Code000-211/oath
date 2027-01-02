//! Companion §6 deterministic paired performance trials and Git-child provenance checks.

use git_core::{DiffBackendPolicy, DiffBackendUsed, GitSession};
use oath_core::{
    canonicalize_json, classify_change, ClassifyChangeOptions, PolicyResolutionMode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use tempfile::TempDir;

pub const SCHEMA_VERSION_PERF_REPORT: &str = "oath.perf-trials/v1";

#[derive(Debug, Clone)]
pub struct PerfConfig {
    pub go_bin: Option<PathBuf>,
    pub rust_bin: Option<PathBuf>,
    pub iters: usize,
    pub warmups: usize,
    pub json_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfReport {
    pub schema_version: String,
    pub iters: usize,
    pub warmups: usize,
    pub strace_available: bool,
    pub workloads: Vec<WorkloadPerf>,
    pub cold_vs_warm: ColdVsWarmSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadPerf {
    pub name: String,
    pub description: String,
    pub expect_native_auto: bool,
    pub unique_blob_count: Option<usize>,
    pub decision_digest_sha256: String,
    pub backends: Vec<BackendTiming>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackendTiming {
    pub backend: String,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub git_subprocesses: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strace_git_execs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_backend_used: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub samples_ms: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColdVsWarmSummary {
    pub workload: String,
    pub cold_p50_ms: f64,
    pub cold_p95_ms: f64,
    pub warm_p50_ms: f64,
    pub warm_p95_ms: f64,
    pub speedup_ratio: f64,
}

struct PreparedWorkload {
    name: &'static str,
    description: &'static str,
    expect_native_auto: bool,
    unique_blob_count: Option<usize>,
    _tmp: TempDir,
    repo_dir: PathBuf,
    base_rev: String,
    cand_rev: String,
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Oath Perf")
        .env("GIT_AUTHOR_EMAIL", "perf@oath.local")
        .env("GIT_AUTHOR_DATE", "2027-01-01T00:00:00Z")
        .env("GIT_COMMITTER_NAME", "Oath Perf")
        .env("GIT_COMMITTER_EMAIL", "perf@oath.local")
        .env("GIT_COMMITTER_DATE", "2027-01-01T00:00:00Z")
        .output()
        .map_err(|e| format!("spawn git {args:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn init_repo(dir: &Path) -> Result<(), String> {
    let out = Command::new("git")
        .args(["init", "-b", "main"])
        .arg(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .map_err(|e| format!("spawn git init: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn make_4k_payload(seed: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4096);
    let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    let mut line_idx = 0usize;
    while buf.len() < 4096 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let line = format!("rec={line_idx:04} val={state:016x}\n");
        let rem = 4096 - buf.len();
        if line.len() <= rem {
            buf.extend_from_slice(line.as_bytes());
        } else {
            buf.extend_from_slice(&line.as_bytes()[..rem]);
        }
        line_idx += 1;
    }
    buf
}

fn make_binary_payload(size: usize, seed: u64) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    for chunk in buf.as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *chunk = state.to_le_bytes();
    }
    let rem = size % 8;
    if rem > 0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        buf[size - rem..].copy_from_slice(&bytes[..rem]);
    }
    buf
}

fn prepare_n_files_workload(
    name: &'static str,
    description: &'static str,
    count: usize,
) -> Result<PreparedWorkload, String> {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let repo = tmp.path().to_path_buf();
    init_repo(&repo)?;
    fs::create_dir_all(repo.join("src")).map_err(|e| format!("mkdir src: {e}"))?;
    for i in 0..count {
        let path = repo.join(format!("src/file_{i:04}.txt"));
        fs::write(&path, make_4k_payload(i as u64 + 1)).map_err(|e| format!("write {i}: {e}"))?;
    }
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base = run_git(&repo, &["rev-parse", "HEAD"])?;

    let mut edited = make_4k_payload(1);
    edited[0] ^= 0x20;
    edited[4095] = b'!';
    fs::write(repo.join("src/file_0000.txt"), &edited).map_err(|e| format!("write edit: {e}"))?;
    run_git(&repo, &["add", "src/file_0000.txt"])?;
    run_git(&repo, &["commit", "-q", "-m", "candidate"])?;
    let cand = run_git(&repo, &["rev-parse", "HEAD"])?;

    Ok(PreparedWorkload {
        name,
        description,
        expect_native_auto: true,
        unique_blob_count: None,
        _tmp: tmp,
        repo_dir: repo,
        base_rev: base,
        cand_rev: cand,
    })
}

fn prepare_packed_delta_chain() -> Result<PreparedWorkload, String> {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let repo = tmp.path().to_path_buf();
    init_repo(&repo)?;
    fs::create_dir_all(repo.join("src")).map_err(|e| format!("mkdir src: {e}"))?;

    let mut base_data: Vec<Vec<u8>> = (0..40).map(|i| make_4k_payload(1000 + i)).collect();
    for (i, data) in base_data.iter().enumerate() {
        fs::write(repo.join(format!("src/mod_{i:02}.txt")), data)
            .map_err(|e| format!("write mod_{i}: {e}"))?;
    }
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "v0"])?;

    for step in 1..=6usize {
        for (i, data) in base_data.iter_mut().enumerate() {
            let patch = format!("step={step} mod={i:02}\n");
            let off = (step * 128) % (data.len() - patch.len());
            data[off..off + patch.len()].copy_from_slice(patch.as_bytes());
            fs::write(repo.join(format!("src/mod_{i:02}.txt")), data)
                .map_err(|e| format!("write mod_{i} s{step}: {e}"))?;
        }
        run_git(&repo, &["add", "-A"])?;
        run_git(&repo, &["commit", "-q", "-m", &format!("v{step}")])?;
    }
    let base = run_git(&repo, &["rev-parse", "HEAD~1"])?;
    let cand = run_git(&repo, &["rev-parse", "HEAD"])?;
    run_git(&repo, &["repack", "-a", "-d", "-f", "--depth=50", "--window=50"])?;

    Ok(PreparedWorkload {
        name: "packed_delta_chain",
        description: "40 files x 6 sequential edits, repacked -a -d -f with delta chains",
        expect_native_auto: true,
        unique_blob_count: None,
        _tmp: tmp,
        repo_dir: repo,
        base_rev: base,
        cand_rev: cand,
    })
}

fn prepare_duplicate_blobs() -> Result<PreparedWorkload, String> {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let repo = tmp.path().to_path_buf();
    init_repo(&repo)?;
    fs::create_dir_all(repo.join("dup")).map_err(|e| format!("mkdir dup: {e}"))?;

    let payloads: Vec<Vec<u8>> = (0..4).map(|k| make_4k_payload(5000 + k)).collect();
    for i in 0..200usize {
        fs::write(repo.join(format!("dup/item_{i:03}.txt")), &payloads[i % 4])
            .map_err(|e| format!("write dup {i}: {e}"))?;
    }
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base = run_git(&repo, &["rev-parse", "HEAD"])?;

    let mut updated = payloads[0].clone();
    updated[0..8].copy_from_slice(b"UPDATED!");
    for i in (0..200usize).step_by(4) {
        fs::write(repo.join(format!("dup/item_{i:03}.txt")), &updated)
            .map_err(|e| format!("write dup edit {i}: {e}"))?;
    }
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "candidate"])?;
    let cand = run_git(&repo, &["rev-parse", "HEAD"])?;

    let mut unique = BTreeSet::new();
    for p in [&updated, &payloads[1], &payloads[2], &payloads[3]] {
        unique.insert(sha256_hex(p));
    }

    Ok(PreparedWorkload {
        name: "duplicate_blobs",
        description: "200 files sharing 4 unique 4 KiB blob payloads (dedup proof)",
        expect_native_auto: true,
        unique_blob_count: Some(unique.len()),
        _tmp: tmp,
        repo_dir: repo,
        base_rev: base,
        cand_rev: cand,
    })
}

fn prepare_broad_rename() -> Result<PreparedWorkload, String> {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let repo = tmp.path().to_path_buf();
    init_repo(&repo)?;
    fs::create_dir_all(repo.join("old")).map_err(|e| format!("mkdir old: {e}"))?;
    fs::create_dir_all(repo.join("new")).map_err(|e| format!("mkdir new: {e}"))?;

    for i in 0..20usize {
        fs::write(repo.join(format!("old/f_{i:02}.txt")), make_4k_payload(9000 + i as u64))
            .map_err(|e| format!("write old {i}: {e}"))?;
    }
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base = run_git(&repo, &["rev-parse", "HEAD"])?;

    for i in 0..20usize {
        let src = format!("old/f_{i:02}.txt");
        let dst = format!("new/r_{i:02}.txt");
        run_git(&repo, &["mv", &src, &dst])?;
    }
    run_git(&repo, &["commit", "-q", "-m", "rename-20"])?;
    let cand = run_git(&repo, &["rev-parse", "HEAD"])?;

    Ok(PreparedWorkload {
        name: "broad_rename",
        description: "20 renamed files (triggers controlled reference diff fallback)",
        expect_native_auto: false,
        unique_blob_count: None,
        _tmp: tmp,
        repo_dir: repo,
        base_rev: base,
        cand_rev: cand,
    })
}

fn prepare_large_binary() -> Result<PreparedWorkload, String> {
    let tmp = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let repo = tmp.path().to_path_buf();
    init_repo(&repo)?;
    fs::create_dir_all(repo.join("bin")).map_err(|e| format!("mkdir bin: {e}"))?;
    let payload_a = make_binary_payload(2 * 1024 * 1024, 42);
    let mut payload_b = payload_a.clone();
    payload_b[1024] ^= 0xff;
    payload_b[payload_a.len() - 1] ^= 0xaa;
    fs::write(repo.join("bin/asset.dat"), &payload_a).map_err(|e| format!("write bin a: {e}"))?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base = run_git(&repo, &["rev-parse", "HEAD"])?;

    fs::write(repo.join("bin/asset.dat"), &payload_b).map_err(|e| format!("write bin b: {e}"))?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "candidate"])?;
    let cand = run_git(&repo, &["rev-parse", "HEAD"])?;

    Ok(PreparedWorkload {
        name: "large_binary",
        description: "2 MiB deterministic binary file updated in place",
        expect_native_auto: true,
        unique_blob_count: None,
        _tmp: tmp,
        repo_dir: repo,
        base_rev: base,
        cand_rev: cand,
    })
}

fn build_all_workloads() -> Result<Vec<PreparedWorkload>, String> {
    Ok(vec![
        prepare_n_files_workload("small_3_files", "3 distinct 4 KiB files, 1 edited", 3)?,
        prepare_n_files_workload("medium_100_files", "100 distinct 4 KiB files, 1 edited", 100)?,
        prepare_n_files_workload("large_1000_files", "1,000 distinct 4 KiB files, 1 edited", 1000)?,
        prepare_packed_delta_chain()?,
        prepare_duplicate_blobs()?,
        prepare_broad_rename()?,
        prepare_large_binary()?,
    ])
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn percentile_ms(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let rank = ((p / 100.0) * (n as f64)).ceil() as usize;
    let idx = rank.saturating_sub(1).min(n - 1);
    sorted[idx]
}

fn summarize_samples(samples: Vec<f64>) -> (f64, f64, f64, f64, Vec<f64>) {
    let p50 = percentile_ms(&samples, 50.0);
    let p95 = percentile_ms(&samples, 95.0);
    let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
    let max = samples.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (p50, p95, min, max, samples)
}

fn find_strace_bin() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("strace");
            if cand.is_file()
                && Command::new(&cand)
                    .arg("-V")
                    .output()
                    .is_ok_and(|o| o.status.success())
            {
                return Some(cand);
            }
        }
    }
    for fallback in ["/usr/bin/strace", "/bin/strace"] {
        let p = PathBuf::from(fallback);
        if p.is_file()
            && Command::new(&p)
                .arg("-V")
                .output()
                .is_ok_and(|o| o.status.success())
        {
            return Some(p);
        }
    }
    None
}

fn count_git_execs_via_strace(
    strace_bin: &Path,
    bin: &Path,
    args: &[String],
    path_override: Option<&str>,
) -> Result<u32, String> {
    let tmp = TempDir::new().map_err(|e| format!("strace tempdir: {e}"))?;
    let log_path = tmp.path().join("strace.log");
    let mut cmd = Command::new(strace_bin);
    cmd.arg("-f")
        .arg("-e")
        .arg("trace=execve")
        .arg("-o")
        .arg(&log_path)
        .arg(bin)
        .args(args);
    if let Some(p) = path_override {
        cmd.env("PATH", p);
    }
    let out = cmd.output().map_err(|e| format!("spawn strace: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "strace run failed for {} ({}): {}",
            bin.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let log = fs::read_to_string(&log_path).map_err(|e| format!("read strace log: {e}"))?;
    let mut git_count = 0u32;
    for line in log.lines() {
        // Only count successful execve calls (skip ENOENT probes when searching PATH)
        if !line.contains("execve(") || !line.contains("= 0") {
            continue;
        }
        if let Some(start) = line.find("execve(\"") {
            let rest = &line[start + 8..];
            if let Some(end) = rest.find('"') {
                let exe = &rest[..end];
                if Path::new(exe)
                    .file_name()
                    .is_some_and(|n| n == "git")
                {
                    git_count += 1;
                }
            }
        }
    }
    Ok(git_count)
}

fn measure_embedded(
    wl: &PreparedWorkload,
    policy: DiffBackendPolicy,
    iters: usize,
    warmups: usize,
) -> Result<(BackendTiming, Vec<u8>, i32), String> {
    let mut canonical_bytes = Vec::new();
    let mut exit_code = 0i32;
    let mut git_subprocesses = 0u32;
    let mut diff_backend_used = None;
    let mut fallback_reason = None;
    let mut samples = Vec::with_capacity(iters);

    let total_runs = warmups + iters;
    for run_idx in 0..total_runs {
        let t0 = Instant::now();
        let sess = GitSession::open(&wl.repo_dir).map_err(|e| format!("open {}: {e}", wl.name))?;
        let base_oid = sess
            .resolve_rev_cli(&wl.base_rev)
            .map_err(|e| format!("resolve base {}: {e}", wl.name))?;
        let cand_oid = sess
            .resolve_rev_cli(&wl.cand_rev)
            .map_err(|e| format!("resolve cand {}: {e}", wl.name))?;
        let base_snap = sess
            .open_commit(base_oid)
            .map_err(|e| format!("open base {}: {e}", wl.name))?;
        let cand_snap = sess
            .open_commit(cand_oid)
            .map_err(|e| format!("open cand {}: {e}", wl.name))?;
        let report = classify_change(
            &sess,
            &base_snap,
            &cand_snap,
            ClassifyChangeOptions {
                diff_backend: policy,
                policy_mode: PolicyResolutionMode::ModeACompat,
            },
        )
        .map_err(|e| format!("classify {}: {e}", wl.name))?;
        let sum = report.to_cli_summary();
        let raw = serde_json::to_vec(&sum).map_err(|e| format!("marshal summary: {e}"))?;
        let mut canon = canonicalize_json(&raw).map_err(|e| format!("canonicalize summary: {e}"))?;
        canon.push(b'\n');
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

        if run_idx == 0 {
            if let Some(expected_unique) = wl.unique_blob_count {
                let actual_unique: BTreeSet<&str> = report
                    .manifest
                    .manifest
                    .entries
                    .iter()
                    .map(|e| e.sha256.as_str())
                    .collect();
                if actual_unique.len() != expected_unique {
                    return Err(format!(
                        "{}: expected {expected_unique} unique blobs in manifest, got {}",
                        wl.name,
                        actual_unique.len()
                    ));
                }
            }
            git_subprocesses = report.diff_provenance.git_subprocesses;
            diff_backend_used = Some(match report.diff_provenance.backend {
                DiffBackendUsed::EqualTrees => "equal_trees".to_string(),
                DiffBackendUsed::Native => "native".to_string(),
                DiffBackendUsed::GitReference => "git_reference".to_string(),
            });
            fallback_reason = report.diff_provenance.fallback_reason.clone();
            exit_code = sum.status.exit_code().as_i32();
            canonical_bytes = canon;
        } else if canon != canonical_bytes {
            return Err(format!(
                "{}: nondeterministic embedded classification bytes across runs",
                wl.name
            ));
        }

        if run_idx >= warmups {
            samples.push(elapsed_ms);
        }
    }

    let (p50_ms, p95_ms, min_ms, max_ms, samples_ms) = summarize_samples(samples);
    let label = match policy {
        DiffBackendPolicy::Auto => "rust_embedded_auto",
        DiffBackendPolicy::ReferenceOnly => "rust_embedded_reference",
        DiffBackendPolicy::NativeOnly => "rust_embedded_native",
    };

    Ok((
        BackendTiming {
            backend: label.to_string(),
            p50_ms,
            p95_ms,
            min_ms,
            max_ms,
            git_subprocesses,
            strace_git_execs: None,
            diff_backend_used,
            fallback_reason,
            samples_ms,
        },
        canonical_bytes,
        exit_code,
    ))
}

struct CliTrialSpec<'a> {
    label: &'a str,
    bin: &'a Path,
    extra_args: &'a [&'a str],
    iters: usize,
    warmups: usize,
    strace_bin: Option<&'a Path>,
    path_override: Option<&'a str>,
}

fn measure_cli(
    spec: &CliTrialSpec<'_>,
    wl: &PreparedWorkload,
) -> Result<(BackendTiming, Vec<u8>, i32), String> {
    let CliTrialSpec {
        label,
        bin,
        extra_args,
        iters,
        warmups,
        strace_bin,
        path_override,
    } = *spec;
    if !bin.is_absolute() {
        return Err(format!("binary path must be absolute: {}", bin.display()));
    }
    let mut args = vec![
        "check".to_string(),
        "--classify-only".to_string(),
        "--repo".to_string(),
        wl.repo_dir.to_string_lossy().into_owned(),
        "--base".to_string(),
        wl.base_rev.clone(),
        "--candidate".to_string(),
        wl.cand_rev.clone(),
        "--json".to_string(),
    ];
    for a in extra_args {
        args.push((*a).to_string());
    }

    let mut canonical_bytes = Vec::new();
    let mut exit_code = 0i32;
    let mut samples = Vec::with_capacity(iters);

    for run_idx in 0..(warmups + iters) {
        let mut cmd = Command::new(bin);
        cmd.args(&args);
        if let Some(p) = path_override {
            cmd.env("PATH", p);
        }
        let t0 = Instant::now();
        let out = cmd
            .output()
            .map_err(|e| format!("spawn {label} ({}): {e}", bin.display()))?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let code = out.status.code().unwrap_or(-1);
        if run_idx == 0 {
            exit_code = code;
            canonical_bytes = out.stdout;
            if canonical_bytes.is_empty() {
                return Err(format!(
                    "{label} produced empty stdout on {} (exit={code}): {}",
                    wl.name,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        } else if out.stdout != canonical_bytes || code != exit_code {
            return Err(format!(
                "{label} produced nondeterministic output on {} (exit {code} vs {exit_code})",
                wl.name
            ));
        }
        if run_idx >= warmups {
            samples.push(elapsed_ms);
        }
    }

    let strace_git_execs = match strace_bin {
        Some(sb) => Some(count_git_execs_via_strace(sb, bin, &args, path_override)?),
        None => None,
    };

    let (p50_ms, p95_ms, min_ms, max_ms, samples_ms) = summarize_samples(samples);
    Ok((
        BackendTiming {
            backend: label.to_string(),
            p50_ms,
            p95_ms,
            min_ms,
            max_ms,
            git_subprocesses: strace_git_execs.unwrap_or(0),
            strace_git_execs,
            diff_backend_used: None,
            fallback_reason: None,
            samples_ms,
        },
        canonical_bytes,
        exit_code,
    ))
}

fn measure_cold_vs_warm(
    wl: &PreparedWorkload,
    iters: usize,
    warmups: usize,
) -> Result<ColdVsWarmSummary, String> {
    let mut cold_samples = Vec::with_capacity(iters);
    let mut warm_samples = Vec::with_capacity(iters);

    for run_idx in 0..(warmups + iters) {
        let t0 = Instant::now();
        let sess = GitSession::open(&wl.repo_dir).map_err(|e| format!("cold open: {e}"))?;
        let cand_oid = sess
            .resolve_rev_cli(&wl.cand_rev)
            .map_err(|e| format!("cold rev: {e}"))?;
        let cand_snap = sess
            .open_commit(cand_oid)
            .map_err(|e| format!("cold snap: {e}"))?;
        let bm = oath_core::build_source_manifest(&sess, &cand_snap, false, false)
            .map_err(|e| format!("cold manifest: {e}"))?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        std::hint::black_box(bm.manifest_digest);
        if run_idx >= warmups {
            cold_samples.push(elapsed_ms);
        }
    }

    let warm_sess = GitSession::open(&wl.repo_dir).map_err(|e| format!("warm open: {e}"))?;
    let warm_cand_oid = warm_sess
        .resolve_rev_cli(&wl.cand_rev)
        .map_err(|e| format!("warm rev: {e}"))?;
    let warm_cand_snap = warm_sess
        .open_commit(warm_cand_oid)
        .map_err(|e| format!("warm snap: {e}"))?;
    for run_idx in 0..(warmups + iters) {
        let t0 = Instant::now();
        let bm = oath_core::build_source_manifest(&warm_sess, &warm_cand_snap, false, false)
            .map_err(|e| format!("warm manifest: {e}"))?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        std::hint::black_box(bm.manifest_digest);
        if run_idx >= warmups {
            warm_samples.push(elapsed_ms);
        }
    }

    let cold_p50_ms = percentile_ms(&cold_samples, 50.0);
    let cold_p95_ms = percentile_ms(&cold_samples, 95.0);
    let warm_p50_ms = percentile_ms(&warm_samples, 50.0);
    let warm_p95_ms = percentile_ms(&warm_samples, 95.0);
    let speedup_ratio = if warm_p50_ms > 0.0 {
        cold_p50_ms / warm_p50_ms
    } else {
        1.0
    };

    Ok(ColdVsWarmSummary {
        workload: wl.name.to_string(),
        cold_p50_ms,
        cold_p95_ms,
        warm_p50_ms,
        warm_p95_ms,
        speedup_ratio,
    })
}

fn verify_and_collect_workload(
    wl: &PreparedWorkload,
    cfg: &PerfConfig,
    strace_bin: Option<&Path>,
) -> Result<WorkloadPerf, String> {
    let mut backends = Vec::new();

    let (emb_auto, ref_bytes, ref_exit) =
        measure_embedded(wl, DiffBackendPolicy::Auto, cfg.iters, cfg.warmups)?;
    if wl.expect_native_auto && emb_auto.git_subprocesses != 0 {
        return Err(format!(
            "{}: rust_embedded_auto expected 0 Git subprocesses, got {}",
            wl.name, emb_auto.git_subprocesses
        ));
    }
    if !wl.expect_native_auto {
        if emb_auto.git_subprocesses > 1 {
            return Err(format!(
                "{}: rust_embedded_auto expected <= 1 Git subprocess on fallback, got {}",
                wl.name, emb_auto.git_subprocesses
            ));
        }
        if emb_auto.fallback_reason.is_none() {
            return Err(format!(
                "{}: expected fallback_reason to be populated on {}",
                wl.name, wl.name
            ));
        }
    }
    backends.push(emb_auto);

    let (emb_ref, emb_ref_bytes, emb_ref_exit) =
        measure_embedded(wl, DiffBackendPolicy::ReferenceOnly, cfg.iters, cfg.warmups)?;
    if emb_ref_bytes != ref_bytes || emb_ref_exit != ref_exit {
        return Err(format!(
            "{}: byte-parity mismatch rust_embedded_auto vs rust_embedded_reference",
            wl.name
        ));
    }
    backends.push(emb_ref);

    if let Some(rust_bin) = cfg.rust_bin.as_deref() {
        let path_override = if wl.expect_native_auto {
            Some("/nonexistent")
        } else {
            None
        };
        let (rc_auto, rc_auto_bytes, rc_auto_exit) = measure_cli(
            &CliTrialSpec {
                label: "rust_cli_auto",
                bin: rust_bin,
                extra_args: &["--diff-backend", "auto"],
                iters: cfg.iters,
                warmups: cfg.warmups,
                strace_bin,
                path_override,
            },
            wl,
        )?;
        if rc_auto_bytes != ref_bytes || rc_auto_exit != ref_exit {
            return Err(format!(
                "{}: byte-parity mismatch rust_cli_auto vs rust_embedded_auto",
                wl.name
            ));
        }
        if wl.expect_native_auto && rc_auto.strace_git_execs.is_some_and(|n| n != 0) {
            return Err(format!(
                "{}: rust_cli_auto strace counted {:?} git execs (expected 0)",
                wl.name, rc_auto.strace_git_execs
            ));
        }
        if !wl.expect_native_auto && rc_auto.strace_git_execs.is_some_and(|n| n > 1) {
            return Err(format!(
                "{}: rust_cli_auto strace counted {:?} git execs on fallback (expected <= 1)",
                wl.name, rc_auto.strace_git_execs
            ));
        }
        backends.push(rc_auto);

        let (rc_ref, rc_ref_bytes, rc_ref_exit) = measure_cli(
            &CliTrialSpec {
                label: "rust_cli_reference",
                bin: rust_bin,
                extra_args: &["--diff-backend", "reference"],
                iters: cfg.iters,
                warmups: cfg.warmups,
                strace_bin,
                path_override: None,
            },
            wl,
        )?;
        if rc_ref_bytes != ref_bytes || rc_ref_exit != ref_exit {
            return Err(format!(
                "{}: byte-parity mismatch rust_cli_reference vs rust_embedded_auto",
                wl.name
            ));
        }
        backends.push(rc_ref);
    }

    if let Some(go_bin) = cfg.go_bin.as_deref() {
        let (go_res, go_bytes, go_exit) = measure_cli(
            &CliTrialSpec {
                label: "go_cli",
                bin: go_bin,
                extra_args: &[],
                iters: cfg.iters,
                warmups: cfg.warmups,
                strace_bin,
                path_override: None,
            },
            wl,
        )?;
        if go_bytes != ref_bytes || go_exit != ref_exit {
            return Err(format!(
                "{}: byte-parity mismatch go_cli vs rust_embedded_auto (exit {go_exit} vs {ref_exit})\n  go: {}\n  rs: {}",
                wl.name,
                String::from_utf8_lossy(&go_bytes),
                String::from_utf8_lossy(&ref_bytes)
            ));
        }
        backends.push(go_res);
    }

    Ok(WorkloadPerf {
        name: wl.name.to_string(),
        description: wl.description.to_string(),
        expect_native_auto: wl.expect_native_auto,
        unique_blob_count: wl.unique_blob_count,
        decision_digest_sha256: sha256_hex(&ref_bytes),
        backends,
    })
}

pub fn run_perf_trials(cfg: &PerfConfig) -> Result<PerfReport, String> {
    if cfg.iters == 0 {
        return Err("--perf-iters must be >= 1".to_string());
    }
    let strace_bin = find_strace_bin();
    let has_strace = strace_bin.is_some();
    let workloads = build_all_workloads()?;
    let mut results = Vec::with_capacity(workloads.len());
    for wl in &workloads {
        results.push(verify_and_collect_workload(wl, cfg, strace_bin.as_deref())?);
    }

    let cw_target = workloads
        .iter()
        .find(|w| w.name == "large_1000_files")
        .unwrap_or(&workloads[0]);
    let cold_vs_warm = measure_cold_vs_warm(cw_target, cfg.iters, cfg.warmups)?;

    let report = PerfReport {
        schema_version: SCHEMA_VERSION_PERF_REPORT.to_string(),
        iters: cfg.iters,
        warmups: cfg.warmups,
        strace_available: has_strace,
        workloads: results,
        cold_vs_warm,
    };

    print_summary_table(&report);

    if let Some(json_path) = cfg.json_out.as_deref() {
        if let Some(parent) = json_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let mut raw =
            serde_json::to_vec_pretty(&report).map_err(|e| format!("marshal perf JSON: {e}"))?;
        raw.push(b'\n');
        fs::write(json_path, raw)
            .map_err(|e| format!("write perf JSON {}: {e}", json_path.display()))?;
    }

    Ok(report)
}

fn print_summary_table(report: &PerfReport) {
    println!(
        "=== Oath Companion §6 Performance Trials (iters={}, warmups={}, strace={}) ===",
        report.iters, report.warmups, report.strace_available
    );
    println!(
        "{:<20} {:<24} {:>10} {:>10} {:>6} {:>10}",
        "WORKLOAD", "BACKEND", "P50 (ms)", "P95 (ms)", "GIT", "STRACE_GIT"
    );
    for wl in &report.workloads {
        for b in &wl.backends {
            let sg = b
                .strace_git_execs
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "{:<20} {:<24} {:>10.3} {:>10.3} {:>6} {:>10}",
                wl.name, b.backend, b.p50_ms, b.p95_ms, b.git_subprocesses, sg
            );
        }
    }
    println!(
        "Cold vs Warm manifest ({}): cold p50={:.3} ms (p95={:.3} ms) | warm p50={:.3} ms (p95={:.3} ms) | speedup={:.2}x",
        report.cold_vs_warm.workload,
        report.cold_vs_warm.cold_p50_ms,
        report.cold_vs_warm.cold_p95_ms,
        report.cold_vs_warm.warm_p50_ms,
        report.cold_vs_warm.warm_p95_ms,
        report.cold_vs_warm.speedup_ratio
    );
    println!("All backend decisions verified byte-identical per workload.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workloads_small_and_duplicate_blobs_zero_git_and_byte_identical() {
        let cfg = PerfConfig {
            go_bin: None,
            rust_bin: None,
            iters: 2,
            warmups: 1,
            json_out: None,
        };
        let small = prepare_n_files_workload("small_3_files", "3 distinct 4 KiB files", 3)
            .expect("prepare small_3_files");
        let small_perf = verify_and_collect_workload(&small, &cfg, None)
            .expect("small_3_files parity & zero git");
        let auto = small_perf
            .backends
            .iter()
            .find(|b| b.backend == "rust_embedded_auto")
            .unwrap();
        assert_eq!(auto.git_subprocesses, 0);
        assert_eq!(auto.diff_backend_used.as_deref(), Some("native"));

        let dup = prepare_duplicate_blobs().expect("prepare duplicate_blobs");
        let dup_perf = verify_and_collect_workload(&dup, &cfg, None)
            .expect("duplicate_blobs parity & dedup");
        assert_eq!(dup_perf.unique_blob_count, Some(4));
        let dup_auto = dup_perf
            .backends
            .iter()
            .find(|b| b.backend == "rust_embedded_auto")
            .unwrap();
        assert_eq!(dup_auto.git_subprocesses, 0);

        let rename = prepare_broad_rename().expect("prepare broad_rename");
        let rename_perf = verify_and_collect_workload(&rename, &cfg, None)
            .expect("broad_rename fallback proof");
        let ren_auto = rename_perf
            .backends
            .iter()
            .find(|b| b.backend == "rust_embedded_auto")
            .unwrap();
        assert!(ren_auto.git_subprocesses <= 1);
        assert!(ren_auto.fallback_reason.is_some());
        assert_eq!(ren_auto.diff_backend_used.as_deref(), Some("git_reference"));
    }

    #[test]
    fn percentile_uses_exact_order_statistic() {
        let samples = vec![10.0, 2.0, 5.0, 1.0, 9.0, 3.0, 8.0, 4.0, 7.0, 6.0];
        assert_eq!(percentile_ms(&samples, 50.0), 5.0);
        assert_eq!(percentile_ms(&samples, 95.0), 10.0);
        assert_eq!(percentile_ms(&[], 50.0), 0.0);
    }
}
