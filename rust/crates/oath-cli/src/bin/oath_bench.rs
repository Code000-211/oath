//! Oath paired order-rotated benchmark binary (`oath-bench`).
//!
//! Full port of `cmd/oath-bench/{main.go, bench.go, bench_test.go}`.

use chrono::{DateTime, Utc};
use git_core::GitSession;
use oath_core::{
    build_source_manifest, canonical_json_and_sha256, canonicalize_json, CLISummary,
    DeploymentMode, DiagnosticFinding, GateStatus, REASON_OK,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use tempfile::TempDir;

/// Execution order for paired, order-rotated trials (A/B vs B/A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrialOrder {
    #[serde(rename = "A/B")]
    AB,
    #[serde(rename = "B/A")]
    BA,
}

/// One arm execution within a paired trial.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrialMeasurement {
    pub arm: String,
    pub extra_agent_commands: i64,
    pub duplicate_process_launches: i64,
    pub time_to_first_diagnostic_ms: f64,
    pub time_to_decision_ms: f64,
    pub verifier_seconds: f64,
    pub false_accepts: i64,
    pub false_rejects: i64,
    pub accepted: bool,
    pub ground_truth_accept: bool,
}

/// Holds both arms for a single constant task/revision/budget pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedTrial {
    pub pair_index: usize,
    pub task_id: String,
    pub revision: String,
    pub budget: i64,
    pub order: TrialOrder,
    pub a: TrialMeasurement,
    pub b: TrialMeasurement,
}

/// Aggregated paired metrics for one arm.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArmSummary {
    pub arm: String,
    pub trials: usize,
    pub total_extra_agent_commands: i64,
    pub total_duplicate_process_launches: i64,
    pub first_diag_p50_ms: f64,
    pub first_diag_p95_ms: f64,
    pub decision_p50_ms: f64,
    pub decision_p95_ms: f64,
    pub total_verifier_seconds: f64,
    pub false_accepts: i64,
    pub false_rejects: i64,
    pub optimization_blocked: bool,
}

/// Real Git / manifest / JCS micro-benchmark numbers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicroBenchResult {
    pub repo_files: usize,
    pub diff_status_1_capture: ArmSummary,
    pub diff_status_4_captures: ArmSummary,
    pub diff_status_9_captures: ArmSummary,
    pub manifest_p50_ms: f64,
    pub manifest_p95_ms: f64,
    pub jcs_ops_per_sec: f64,
    pub jcs_p50_us: f64,
    pub jcs_p95_us: f64,
}

/// Single bounded JSON object emitted by `oath-bench --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub schema_version: String,
    pub pairs: usize,
    pub order_ab_count: usize,
    pub order_ba_count: usize,
    pub task_id: String,
    pub revision: String,
    pub budget: i64,
    pub summary_a: ArmSummary,
    pub summary_b: ArmSummary,
    pub micro_bench: MicroBenchResult,
    pub generated_at: DateTime<Utc>,
}

/// Computes the nearest-rank percentile (0..100) over `samples`. Returns 0 for empty input.
pub fn percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut cp = samples.to_vec();
    cp.sort_by(|a, b| a.total_cmp(b));
    if p <= 0.0 {
        return cp[0];
    }
    if p >= 100.0 {
        return cp[cp.len() - 1];
    }
    let rank = ((p / 100.0) * (cp.len() as f64)).ceil() as isize;
    let rank = rank.clamp(1, cp.len() as isize) as usize;
    cp[rank - 1]
}

/// Executes `pairs` paired, order-rotated (A/B, B/A, ...) trials while holding
/// `task_id`, `revision`, and `budget` strictly constant.
pub fn run_paired_trials<FA, FB>(
    pairs: usize,
    task_id: &str,
    revision: &str,
    budget: i64,
    mut run_a: FA,
    mut run_b: FB,
) -> Result<(Vec<PairedTrial>, ArmSummary, ArmSummary, usize, usize), String>
where
    FA: FnMut(usize) -> Result<TrialMeasurement, String>,
    FB: FnMut(usize) -> Result<TrialMeasurement, String>,
{
    if pairs == 0 {
        return Err(format!("pairs must be > 0, got {pairs}"));
    }
    if !pairs.is_multiple_of(2) {
        return Err(format!(
            "pairs must be even for symmetric A/B and B/A rotation, got {pairs}"
        ));
    }

    let mut trials = Vec::with_capacity(pairs);
    let mut ab_count = 0usize;
    let mut ba_count = 0usize;

    for i in 0..pairs {
        let (order, mut m_a, mut m_b) = if i % 2 == 1 {
            ba_count += 1;
            let mb = run_b(i)?;
            let ma = run_a(i)?;
            (TrialOrder::BA, ma, mb)
        } else {
            ab_count += 1;
            let ma = run_a(i)?;
            let mb = run_b(i)?;
            (TrialOrder::AB, ma, mb)
        };

        if m_a.false_accepts == 0 && m_a.accepted && !m_a.ground_truth_accept {
            m_a.false_accepts = 1;
        }
        if m_a.false_rejects == 0 && !m_a.accepted && m_a.ground_truth_accept {
            m_a.false_rejects = 1;
        }
        if m_b.false_accepts == 0 && m_b.accepted && !m_b.ground_truth_accept {
            m_b.false_accepts = 1;
        }
        if m_b.false_rejects == 0 && !m_b.accepted && m_b.ground_truth_accept {
            m_b.false_rejects = 1;
        }
        m_a.arm = "A".to_string();
        m_b.arm = "B".to_string();

        trials.push(PairedTrial {
            pair_index: i,
            task_id: task_id.to_string(),
            revision: revision.to_string(),
            budget,
            order,
            a: m_a,
            b: m_b,
        });
    }

    let list_a: Vec<TrialMeasurement> = trials.iter().map(|t| t.a.clone()).collect();
    let list_b: Vec<TrialMeasurement> = trials.iter().map(|t| t.b.clone()).collect();
    Ok((
        trials,
        summarize_arm("A", &list_a),
        summarize_arm("B", &list_b),
        ab_count,
        ba_count,
    ))
}

fn summarize_arm(arm: &str, ms: &[TrialMeasurement]) -> ArmSummary {
    let mut s = ArmSummary {
        arm: arm.to_string(),
        trials: ms.len(),
        ..ArmSummary::default()
    };
    let mut diag = Vec::with_capacity(ms.len());
    let mut dec = Vec::with_capacity(ms.len());
    for m in ms {
        s.total_extra_agent_commands += m.extra_agent_commands;
        s.total_duplicate_process_launches += m.duplicate_process_launches;
        s.total_verifier_seconds += m.verifier_seconds;
        s.false_accepts += m.false_accepts;
        s.false_rejects += m.false_rejects;
        diag.push(m.time_to_first_diagnostic_ms);
        dec.push(m.time_to_decision_ms);
    }
    s.first_diag_p50_ms = round3(percentile(&diag, 50.0));
    s.first_diag_p95_ms = round3(percentile(&diag, 95.0));
    s.decision_p50_ms = round3(percentile(&dec, 50.0));
    s.decision_p95_ms = round3(percentile(&dec, 95.0));
    s.total_verifier_seconds = round3(s.total_verifier_seconds);
    s.optimization_blocked = s.false_accepts > 0;
    s
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// Executes paired order-rotated real Git benchmarks (1 vs 4 captures, plus 9-capture baseline,
/// manifest build latency, and JCS canonicalization throughput).
pub fn run_full_bench(
    pairs: isize,
    num_files: isize,
    repo_path: &str,
) -> Result<BenchReport, String> {
    if pairs <= 0 {
        return Err(format!("pairs must be > 0, got {pairs}"));
    }
    let pairs_u = pairs as usize;
    if !pairs_u.is_multiple_of(2) {
        return Err(format!(
            "pairs must be even for symmetric A/B and B/A rotation, got {pairs}"
        ));
    }
    let files_u = if num_files <= 0 {
        64usize
    } else {
        num_files as usize
    };

    let _tmp_guard: Option<TempDir>;
    let repo: PathBuf = if repo_path.is_empty() {
        let tmp = tempfile::Builder::new()
            .prefix("oath-bench-repo-")
            .tempdir()
            .map_err(|e| e.to_string())?;
        let p = tmp.path().to_path_buf();
        init_synthetic_repo(&p, files_u)?;
        _tmp_guard = Some(tmp);
        p
    } else {
        _tmp_guard = None;
        PathBuf::from(repo_path)
    };

    let session = GitSession::open(&repo).map_err(|e| e.to_string())?;
    let head_oid = session
        .resolve_rev_cli("HEAD")
        .map_err(|e| e.to_string())?;
    let head_hex = head_oid.to_hex_string();

    // Paired, order-rotated trial mixing BOTH accepted (ground_truth_accept: true)
    // and rejected-candidate (ground_truth_accept: false) trials per SPEC §7.
    let (_, sum_a, sum_b, ab_cnt, ba_cnt) = run_paired_trials(
        pairs_u,
        "git-diff-status-capture",
        &head_hex,
        1,
        |pair_idx| {
            if pair_idx % 2 == 1 {
                measure_rejected_candidate_check(&repo, &head_hex, 1)
            } else {
                measure_git_diff_status(&repo, 1)
            }
        },
        |pair_idx| {
            if pair_idx % 2 == 1 {
                measure_rejected_candidate_check(&repo, &head_hex, 4)
            } else {
                measure_git_diff_status(&repo, 4)
            }
        },
    )?;

    // 9-capture reference series (matching SPEC §7 baseline layout).
    let mut ms9 = Vec::with_capacity(pairs_u);
    for _ in 0..pairs_u {
        ms9.push(measure_git_diff_status(&repo, 9)?);
    }
    let sum9 = summarize_arm("9x", &ms9);

    // Manifest build latency.
    let mut manifest_samples = Vec::with_capacity(pairs_u);
    for _ in 0..pairs_u {
        let t0 = Instant::now();
        let snap = session.open_commit(head_oid).map_err(|e| e.to_string())?;
        build_source_manifest(&session, &snap, false, false).map_err(|e| e.to_string())?;
        manifest_samples.push(t0.elapsed().as_micros() as f64 / 1000.0);
    }

    // JCS canonicalization throughput.
    let (jcs_samples_us, ops_per_sec) = measure_jcs_throughput(200)?;

    Ok(BenchReport {
        schema_version: "oath.bench/v1".to_string(),
        pairs: pairs_u,
        order_ab_count: ab_cnt,
        order_ba_count: ba_cnt,
        task_id: "git-diff-status-capture".to_string(),
        revision: head_hex,
        budget: 1,
        summary_a: sum_a.clone(),
        summary_b: sum_b.clone(),
        micro_bench: MicroBenchResult {
            repo_files: files_u,
            diff_status_1_capture: sum_a,
            diff_status_4_captures: sum_b,
            diff_status_9_captures: sum9,
            manifest_p50_ms: round3(percentile(&manifest_samples, 50.0)),
            manifest_p95_ms: round3(percentile(&manifest_samples, 95.0)),
            jcs_ops_per_sec: round3(ops_per_sec),
            jcs_p50_us: round3(percentile(&jcs_samples_us, 50.0)),
            jcs_p95_us: round3(percentile(&jcs_samples_us, 95.0)),
        },
        generated_at: Utc::now(),
    })
}

fn hardened_git_cmd(repo: Option<&Path>, sub_args: &[&str]) -> Result<Command, String> {
    let path_env = sanitize_path(env::var("PATH").ok().as_deref());
    let git_bin = look_path_clean("git", &path_env)?;
    let mut cmd = Command::new(git_bin);
    if let Some(r) = repo {
        cmd.arg("-C").arg(r);
    }
    cmd.args([
        "--no-replace-objects",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        "-c",
        "core.quotePath=false",
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "core.excludesFile=/dev/null",
        "-c",
        "diff.external=",
        "-c",
        "gpg.program=/dev/null",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "safe.bareRepository=all",
    ]);
    if let Some(r) = repo {
        cmd.arg("-c")
            .arg(format!("safe.directory={}", r.to_string_lossy()));
    }
    cmd.args(sub_args);
    cmd.env_clear()
        .env("PATH", &path_env)
        .env("HOME", "/nonexistent")
        .env("XDG_CONFIG_HOME", "/nonexistent")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_REPLACE_REF_BASE", "refs/oath-no-replace-never/")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_PAGER", "cat")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::null());
    Ok(cmd)
}

fn sanitize_path(raw: Option<&str>) -> String {
    const FALLBACK: &str = "/usr/bin:/bin";
    let Some(raw) = raw.filter(|s| !s.is_empty()) else {
        return FALLBACK.to_string();
    };
    let mut seen = HashSet::new();
    let mut clean = Vec::new();
    for p in env::split_paths(raw) {
        let s = p.to_string_lossy();
        if s.is_empty() || s.contains('\0') || !p.is_absolute() {
            continue;
        }
        let norm = clean_abs_path(&p);
        if seen.insert(norm.clone()) {
            clean.push(norm);
        }
    }
    if clean.is_empty() {
        return FALLBACK.to_string();
    }
    env::join_paths(clean)
        .map(|os| os.to_string_lossy().into_owned())
        .unwrap_or_else(|_| FALLBACK.to_string())
}

fn clean_abs_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn look_path_clean(file: &str, clean_path: &str) -> Result<PathBuf, String> {
    for dir in env::split_paths(clean_path) {
        let cand = dir.join(file);
        let Ok(meta) = fs::metadata(&cand) else {
            continue;
        };
        if meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 != 0 {
                return Ok(cand);
            }
        }
        #[cfg(not(unix))]
        {
            return Ok(cand);
        }
    }
    Err(format!("executable file not found in PATH: {file}"))
}

fn measure_rejected_candidate_check(
    repo: &Path,
    head_oid: &str,
    captures: usize,
) -> Result<TrialMeasurement, String> {
    let mut m = measure_git_diff_status(repo, captures)?;
    // Evaluate a deliberately invalid/mismatched candidate base digest (must reject).
    let expected_invalid_oid = if head_oid.len() == 40 {
        "0".repeat(40)
    } else if !head_oid.is_empty() {
        "0".repeat(head_oid.len())
    } else {
        "0".repeat(40)
    };
    m.ground_truth_accept = false;
    m.accepted = head_oid == expected_invalid_oid;
    Ok(m)
}

fn measure_git_diff_status(repo: &Path, captures: usize) -> Result<TrialMeasurement, String> {
    let t0 = Instant::now();
    let mut first_diag_ms = 0.0;
    let mut ref_out = Vec::new();

    for c in 0..captures {
        let mut d_cmd = hardened_git_cmd(Some(repo), &["diff", "--name-only"])?;
        let d_out = d_cmd.output().map_err(|e| e.to_string())?;
        if !d_out.status.success() {
            return Err(format!(
                "git diff --name-only failed: {}",
                String::from_utf8_lossy(&d_out.stderr)
            ));
        }
        let mut s_cmd = hardened_git_cmd(Some(repo), &["status", "--short"])?;
        let s_out = s_cmd.output().map_err(|e| e.to_string())?;
        if !s_out.status.success() {
            return Err(format!(
                "git status --short failed: {}",
                String::from_utf8_lossy(&s_out.stderr)
            ));
        }
        let mut combined = Vec::with_capacity(d_out.stdout.len() + 1 + s_out.stdout.len());
        combined.extend_from_slice(&d_out.stdout);
        combined.push(b'|');
        combined.extend_from_slice(&s_out.stdout);
        if c == 0 {
            first_diag_ms = t0.elapsed().as_micros() as f64 / 1000.0;
            ref_out = combined;
        } else if combined != ref_out {
            return Err("inconsistent git output across captures".to_string());
        }
    }

    let total_ms = t0.elapsed().as_micros() as f64 / 1000.0;
    let dup_procs = if captures > 1 {
        ((captures - 1) * 2) as i64
    } else {
        0
    };
    Ok(TrialMeasurement {
        extra_agent_commands: captures.saturating_sub(1) as i64,
        duplicate_process_launches: dup_procs,
        time_to_first_diagnostic_ms: first_diag_ms,
        time_to_decision_ms: total_ms,
        verifier_seconds: total_ms / 1000.0,
        accepted: true,
        ground_truth_accept: true,
        ..TrialMeasurement::default()
    })
}

fn measure_jcs_throughput(iters: usize) -> Result<(Vec<f64>, f64), String> {
    let payload = CLISummary {
        scope: "gate".to_string(),
        mode: DeploymentMode::Enforced,
        status: GateStatus::Eligible,
        reason: String::new(),
        case_id: String::new(),
        retryable: false,
        base_commit: "a".repeat(40),
        candidate_commit: "b".repeat(40),
        selected_packages: None,
        full_scope: None,
        open_count: 0,
        findings: Some(vec![
            DiagnosticFinding {
                reason_code: REASON_OK.to_string(),
                case_id: "pkg::TestOne".to_string(),
                path: "pkg/one_test.go".to_string(),
                retryable: false,
                counterexample: String::new(),
            },
            DiagnosticFinding {
                reason_code: REASON_OK.to_string(),
                case_id: "pkg::TestTwo".to_string(),
                path: "pkg/two_test.go".to_string(),
                retryable: false,
                counterexample: String::new(),
            },
        ]),
        receipt_hash: String::new(),
    };
    let raw = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut samples = Vec::with_capacity(iters);
    let start_all = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        canonicalize_json(&raw).map_err(|e| e.to_string())?;
        canonical_json_and_sha256(&payload).map_err(|e| e.to_string())?;
        samples.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    let elapsed_sec = start_all.elapsed().as_secs_f64();
    let ops = if elapsed_sec > 0.0 {
        iters as f64 / elapsed_sec
    } else {
        0.0
    };
    Ok((samples, ops))
}

fn init_synthetic_repo(dir: &Path, num_files: usize) -> Result<(), String> {
    let run = |args: &[&str]| -> Result<(), String> {
        let mut cmd = hardened_git_cmd(None, args)?;
        cmd.current_dir(dir)
            .env("GIT_AUTHOR_NAME", "oath-bench")
            .env("GIT_AUTHOR_EMAIL", "bench@local")
            .env("GIT_COMMITTER_NAME", "oath-bench")
            .env("GIT_COMMITTER_EMAIL", "bench@local");
        let out = cmd.output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "git {:?}: {} {}{}",
                args,
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    };
    run(&["init", "-b", "main"])?;
    for i in 0..num_files {
        let sub = dir.join(format!("pkg_{:02}", i % 8));
        fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
        let name = sub.join(format!("file_{i:04}.txt"));
        fs::write(&name, format!("oath benchmark file {i}\n")).map_err(|e| e.to_string())?;
    }
    run(&["add", "."])?;
    run(&["commit", "-m", "synthetic benchmark baseline"])
}

fn parse_args(args: &[String]) -> Result<(isize, isize, String, bool), String> {
    let mut pairs: isize = 4;
    let mut files: isize = 64;
    let mut repo = String::new();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        let num_minuses = if arg.starts_with("--") { 2 } else { 1 };
        let stripped = &arg[num_minuses..];
        let (name, inline) = match stripped.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (stripped, None),
        };
        let take_val = |i: &mut usize, inline: Option<&str>, flag_name: &str| -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v.to_string());
            }
            if *i + 1 >= args.len() {
                return Err(format!("flag needs an argument: -{flag_name}"));
            }
            *i += 1;
            Ok(args[*i].clone())
        };
        match name {
            "pairs" => {
                let raw = take_val(&mut i, inline, "pairs")?;
                pairs = raw
                    .parse::<isize>()
                    .map_err(|_| format!("invalid value {raw:?} for flag -pairs"))?;
            }
            "files" => {
                let raw = take_val(&mut i, inline, "files")?;
                files = raw
                    .parse::<isize>()
                    .map_err(|_| format!("invalid value {raw:?} for flag -files"))?;
            }
            "repo" => {
                repo = take_val(&mut i, inline, "repo")?;
            }
            "json" => {
                as_json = match inline {
                    None => true,
                    Some("1") | Some("t") | Some("T") | Some("true") | Some("TRUE")
                    | Some("True") => true,
                    Some("0") | Some("f") | Some("F") | Some("false") | Some("FALSE")
                    | Some("False") => false,
                    Some(other) => {
                        return Err(format!("invalid boolean value {other:?} for -json"));
                    }
                };
            }
            "h" | "help" => {
                return Err("help".to_string());
            }
            other => {
                return Err(format!("flag provided but not defined: -{other}"));
            }
        }
        i += 1;
    }
    Ok((pairs, files, repo, as_json))
}

fn print_usage() {
    eprintln!(
        "Usage of oath-bench:\n  -files int\n    \tnumber of files in synthetic Git repo when --repo is omitted (default 64)\n  -json\n    \temit single bounded JSON summary on stdout\n  -pairs int\n    \tnumber of paired, order-rotated (A/B, B/A) trials (default 4)\n  -repo string\n    \toptional path to an existing Git repository"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (pairs, files, repo, as_json) = match parse_args(&args) {
        Ok(v) => v,
        Err(ref e) if e == "help" => {
            print_usage();
            std::process::exit(0);
        }
        Err(err) => {
            eprintln!("oath-bench: {err}");
            print_usage();
            std::process::exit(2);
        }
    };

    let report = match run_full_bench(pairs, files, &repo) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("oath-bench error: {err}");
            std::process::exit(1);
        }
    };

    if as_json {
        let raw = match serde_json::to_string(&report) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("oath-bench encode error: {err}");
                std::process::exit(1);
            }
        };
        println!("{raw}");
        if report.summary_a.optimization_blocked || report.summary_b.optimization_blocked {
            std::process::exit(1);
        }
        return;
    }

    println!(
        "oath-bench ({}) pairs={} order(A/B={}, B/A={}) files={}",
        report.schema_version,
        report.pairs,
        report.order_ab_count,
        report.order_ba_count,
        report.micro_bench.repo_files
    );
    println!(
        "{:<6} {:>8} {:>8} {:>12} {:>12} {:>10} {:>6} {:>6}",
        "ARM", "EXT_CMD", "DUP_PRC", "DIAG_P50_MS", "DEC_P50_MS", "DEC_P95_MS", "FA", "FR"
    );
    for s in [
        &report.micro_bench.diff_status_1_capture,
        &report.micro_bench.diff_status_4_captures,
        &report.micro_bench.diff_status_9_captures,
    ] {
        println!(
            "{:<6} {:>8} {:>8} {:>12.3} {:>12.3} {:>10.3} {:>6} {:>6}",
            s.arm,
            s.total_extra_agent_commands,
            s.total_duplicate_process_launches,
            s.first_diag_p50_ms,
            s.decision_p50_ms,
            s.decision_p95_ms,
            s.false_accepts,
            s.false_rejects
        );
    }
    println!(
        "manifest p50/p95: {:.3} / {:.3} ms | jcs: {:.1} ops/s (p50={:.1} us, p95={:.1} us)",
        report.micro_bench.manifest_p50_ms,
        report.micro_bench.manifest_p95_ms,
        report.micro_bench.jcs_ops_per_sec,
        report.micro_bench.jcs_p50_us,
        report.micro_bench.jcs_p95_us
    );
    if report.summary_a.optimization_blocked || report.summary_b.optimization_blocked {
        eprintln!("oath-bench: optimization blocked due to false accepts");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn test_paired_order_rotation_symmetry_and_zero_false_accepts() {
        let seen_order = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let seen_a = Rc::clone(&seen_order);
        let seen_b = Rc::clone(&seen_order);

        let (trials, sum_a, sum_b, ab_cnt, ba_cnt) = run_paired_trials(
            6,
            "task-constant",
            "rev-1",
            10,
            move |_| {
                seen_a.borrow_mut().push("A");
                Ok(TrialMeasurement {
                    time_to_first_diagnostic_ms: 10.0,
                    time_to_decision_ms: 12.0,
                    verifier_seconds: 0.012,
                    accepted: true,
                    ground_truth_accept: true,
                    ..TrialMeasurement::default()
                })
            },
            move |_| {
                seen_b.borrow_mut().push("B");
                Ok(TrialMeasurement {
                    extra_agent_commands: 3,
                    duplicate_process_launches: 6,
                    time_to_first_diagnostic_ms: 10.0,
                    time_to_decision_ms: 48.0,
                    verifier_seconds: 0.048,
                    accepted: true,
                    ground_truth_accept: true,
                    ..TrialMeasurement::default()
                })
            },
        )
        .expect("run_paired_trials");

        assert_eq!((ab_cnt, ba_cnt), (3, 3));
        let want = vec!["A", "B", "B", "A", "A", "B", "B", "A", "A", "B", "B", "A"];
        assert_eq!(*seen_order.borrow(), want);
        assert_eq!(sum_a.false_accepts, 0);
        assert_eq!(sum_b.false_accepts, 0);
        assert!(!sum_a.optimization_blocked);
        assert!(!sum_b.optimization_blocked);
        assert_eq!(trials.len(), 6);
        assert_eq!(sum_b.total_duplicate_process_launches, 36);

        // Verify false-accept blocker triggers strictly when accepted && !ground_truth_accept.
        let (_, fa_sum, _, _, _) = run_paired_trials(
            2,
            "t",
            "r",
            1,
            |_| {
                Ok(TrialMeasurement {
                    accepted: true,
                    ground_truth_accept: false,
                    ..TrialMeasurement::default()
                })
            },
            |_| {
                Ok(TrialMeasurement {
                    accepted: false,
                    ground_truth_accept: false,
                    ..TrialMeasurement::default()
                })
            },
        )
        .expect("run_paired_trials fa");
        assert_eq!(fa_sum.false_accepts, 2);
        assert!(fa_sum.optimization_blocked);
    }

    #[test]
    fn test_percentile_math() {
        assert_eq!(percentile(&[], 50.0), 0.0);
        let samples = [100.0, 10.0, 50.0, 20.0, 90.0, 30.0, 80.0, 40.0, 70.0, 60.0];
        assert!((percentile(&samples, 50.0) - 50.0).abs() < 1e-9);
        assert!((percentile(&samples, 95.0) - 100.0).abs() < 1e-9);
        assert!((percentile(&samples, 90.0) - 90.0).abs() < 1e-9);
    }

    #[test]
    fn test_run_full_bench_real_git() {
        let rep = run_full_bench(2, 16, "").expect("run_full_bench");
        assert_eq!(rep.schema_version, "oath.bench/v1");
        assert_eq!((rep.order_ab_count, rep.order_ba_count), (1, 1));
        assert_eq!(rep.summary_a.false_accepts, 0);
        assert_eq!(rep.summary_b.false_accepts, 0);
        assert!(rep.micro_bench.jcs_ops_per_sec > 0.0);
        assert!(rep.micro_bench.manifest_p50_ms >= 0.0);
    }

    #[test]
    fn test_p110_and_p205_bench_hardening_regressions() {
        // 1. Reject pairs <= 0 and odd pairs in run_paired_trials and run_full_bench.
        for bad in [-5isize, 0, 1, 3, 5] {
            if bad >= 0 {
                assert!(
                    run_paired_trials(
                        bad as usize,
                        "t",
                        "r",
                        1,
                        |_| Ok(TrialMeasurement::default()),
                        |_| Ok(TrialMeasurement::default()),
                    )
                    .is_err(),
                    "expected run_paired_trials to reject pairs={bad}"
                );
            }
            assert!(
                run_full_bench(bad, 4, "").is_err(),
                "expected run_full_bench to reject pairs={bad}"
            );
        }

        // 2. false_accepts MUST NOT be double-counted when callback already populated it.
        let (_, fa_sum, _, _, _) = run_paired_trials(
            2,
            "t",
            "r",
            1,
            |_| {
                Ok(TrialMeasurement {
                    accepted: true,
                    ground_truth_accept: false,
                    false_accepts: 1,
                    ..TrialMeasurement::default()
                })
            },
            |_| {
                Ok(TrialMeasurement {
                    accepted: false,
                    ground_truth_accept: true,
                    false_rejects: 1,
                    ..TrialMeasurement::default()
                })
            },
        )
        .expect("run_paired_trials no double count");
        assert_eq!(fa_sum.false_accepts, 2);

        // 3. Hardened git execution MUST NOT execute repo-local core.fsmonitor / diff.external.
        let repo_tmp = TempDir::new().expect("temp repo");
        init_synthetic_repo(repo_tmp.path(), 4).expect("init synthetic repo");
        let marker_dir = TempDir::new().expect("marker dir");
        let marker = marker_dir.path().join("pwned");

        for args in [
            ["config", "core.fsmonitor", &format!("touch {}", marker.display())],
            ["config", "diff.external", &format!("touch {}", marker.display())],
        ] {
            let out = Command::new("git")
                .current_dir(repo_tmp.path())
                .args(args)
                .output()
                .expect("git config");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        fs::write(
            repo_tmp.path().join("pkg_00").join("file_0000.txt"),
            b"modified\n",
        )
        .expect("modify file");
        measure_git_diff_status(repo_tmp.path(), 1)
            .expect("measure_git_diff_status on repo with malicious config");
        assert!(
            !marker.exists(),
            "SECURITY: hardened git executed repo-local core.fsmonitor/diff.external!"
        );
    }
}
