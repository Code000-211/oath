//! Standalone Oath CLI (`oath` / `git-oath`) mapping layer over `git-core` and `oath-core` (M3 / PR 6).

use git_core::{DiffBackendPolicy, GitSession};
use oath_core::{
    build_source_manifest, canonicalize_json, classify_change, classify_diff, load_base_policy,
    normalize_diff, safe_reason_code, CLISummary, ClassifyChangeOptions, DeploymentMode,
    DiagnosticFinding, ExitCode, GateStatus, PolicyLoadStatus, PolicyResolutionMode,
    REASON_BASELINE_UNAVAILABLE, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_POLICY_VIOLATION,
};
use std::io::Write;

pub const CLI_VERSION: &str = "0.1.0-v3.5.1";
pub const MAX_JSON_OUTPUT_BYTES: usize = 1024 * 1024; // 1 MiB (plus trailing '\n')

/// Runs the CLI against explicit argument list and output writers, returning the process exit code.
pub fn run<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let Some(first) = args.first().map(String::as_str) else {
        print_usage(stderr);
        return ExitCode::Incomplete.as_i32();
    };

    match first {
        "check" => cmd_check(&args[1..], stdout, stderr),
        "version" | "--version" | "-version" => {
            let _ = writeln!(stdout, "oath {CLI_VERSION}");
            ExitCode::Success.as_i32()
        }
        "help" | "-h" | "--help" => {
            print_usage(stdout);
            ExitCode::Success.as_i32()
        }
        "gate" | "attest" | "publish" | "history" | "attempt" | "formal" | "probe" | "init"
        | "waive" => cmd_unsupported(first, &args[1..], stdout, stderr),
        other => {
            let _ = writeln!(stderr, "oath: unknown command {other:?}\n");
            print_usage(stderr);
            ExitCode::Incomplete.as_i32()
        }
    }
}

fn print_usage<W: Write>(w: &mut W) {
    let _ = writeln!(
        w,
        r#"oath — deterministic Git verification & promotion gate (v3.5.1)

Usage:
  oath <command> [flags]
  git oath <command> [flags]

Commands (M3 classification slice):
  check    Voluntary local advisory classification (--classify-only)
  version  Print CLI version
  help     Show this help message

Unimplemented commands (M4–M8, fail explicitly):
  gate, attest, publish, history, attempt, formal, probe, init, waive

Common flags:
  --json           Emit one bounded JSON object on stdout (diagnostics on stderr)
  --quiet          Suppress non-essential diagnostic logs on stderr
  --repo <path>    Path to Git repository (default: .)
  --base <rev>     Base commit/rev (defaults to resolved candidate)
  --candidate <rev> Candidate commit/rev (defaults to HEAD)
  --classify-only  Run non-cancellable manifest + diff classification only
  --diff-backend   Diff backend policy: auto (default), reference, or native

Exit codes:
  0  success in stated scope (eligible/landed)
  1  failed checks
  2  incomplete execution or invalid input
  3  review required
  4  stale inputs
  5  policy violation"#
    );
}

fn cmd_unsupported<W1: Write, W2: Write>(
    subcmd: &str,
    args: &[String],
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let json_out = args.iter().any(|a| a == "--json" || a == "-json");
    let quiet = args.iter().any(|a| a == "--quiet" || a == "-quiet");
    let msg = format!(
        "command {subcmd:?} is not yet supported in this M3 Rust build (explicit unsupported; no narrower fallback)"
    );
    log_diag(stderr, quiet, &msg);
    if json_out {
        let sum = CLISummary {
            scope: subcmd.to_string(),
            mode: DeploymentMode::Local,
            status: GateStatus::Inconclusive,
            reason: REASON_INFRA_FAULT.to_string(),
            case_id: String::new(),
            retryable: false,
            base_commit: String::new(),
            candidate_commit: String::new(),
            selected_packages: None,
            full_scope: None,
            open_count: 0,
            findings: Some(vec![DiagnosticFinding {
                reason_code: REASON_INFRA_FAULT.to_string(),
                case_id: String::new(),
                path: String::new(),
                retryable: false,
                counterexample: String::new(),
            }]),
            receipt_hash: String::new(),
        };
        let _ = emit_json(stdout, &sum);
    }
    ExitCode::Incomplete.as_i32()
}

struct CheckFlags {
    json_out: bool,
    quiet: bool,
    no_cache: bool,
    classify_only: bool,
    repo_dir: String,
    base_rev: String,
    cand_rev: String,
    spec_src: String,
    diff_backend: DiffBackendPolicy,
    positional: Vec<String>,
}

fn parse_check_flags(args: &[String]) -> Result<CheckFlags, String> {
    let mut flags = CheckFlags {
        json_out: false,
        quiet: false,
        no_cache: false,
        classify_only: false,
        repo_dir: ".".to_string(),
        base_rev: String::new(),
        cand_rev: String::new(),
        spec_src: String::new(),
        diff_backend: DiffBackendPolicy::Auto,
        positional: Vec::new(),
    };

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            flags.positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            flags.positional.extend(args[i..].iter().cloned());
            break;
        }
        let stripped = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')).unwrap();
        let (name, inline_val) = match stripped.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (stripped, None),
        };
        let take_value = |i: &mut usize, inline: Option<&str>, flag_name: &str| -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v.to_string());
            }
            if *i + 1 >= args.len() {
                return Err(format!("flag needs an argument: -{flag_name}"));
            }
            *i += 1;
            Ok(args[*i].clone())
        };
        let parse_bool_val = |inline: Option<&str>, flag_name: &str| -> Result<bool, String> {
            match inline {
                None => Ok(true),
                Some("true") | Some("1") | Some("t") | Some("TRUE") | Some("True") => Ok(true),
                Some("false") | Some("0") | Some("f") | Some("FALSE") | Some("False") => Ok(false),
                Some(other) => Err(format!("invalid boolean value {other:?} for -{flag_name}")),
            }
        };

        match name {
            "json" => flags.json_out = parse_bool_val(inline_val, "json")?,
            "quiet" => flags.quiet = parse_bool_val(inline_val, "quiet")?,
            "no-cache" => flags.no_cache = parse_bool_val(inline_val, "no-cache")?,
            "classify-only" => flags.classify_only = parse_bool_val(inline_val, "classify-only")?,
            "repo" => flags.repo_dir = take_value(&mut i, inline_val, "repo")?,
            "base" => flags.base_rev = take_value(&mut i, inline_val, "base")?,
            "candidate" => flags.cand_rev = take_value(&mut i, inline_val, "candidate")?,
            "spec" => flags.spec_src = take_value(&mut i, inline_val, "spec")?,
            "diff-backend" => {
                let val = take_value(&mut i, inline_val, "diff-backend")?;
                flags.diff_backend = match val.as_str() {
                    "auto" => DiffBackendPolicy::Auto,
                    "reference" => DiffBackendPolicy::ReferenceOnly,
                    "native" => DiffBackendPolicy::NativeOnly,
                    other => {
                        return Err(format!(
                            "invalid --diff-backend {other:?} (expected auto, reference, or native)"
                        ));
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

    Ok(flags)
}

fn cmd_check<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let flags = match parse_check_flags(args) {
        Ok(f) => f,
        Err(ref e) if e == "help" => {
            print_usage(stderr);
            return ExitCode::Incomplete.as_i32();
        }
        Err(err) => {
            let _ = writeln!(stderr, "oath: {err}");
            return ExitCode::Incomplete.as_i32();
        }
    };

    // P2-04: reject flag-like positional arguments (e.g. "-count=0").
    for pkg in &flags.positional {
        if pkg.starts_with('-') {
            return emit_check_error(
                flags.json_out,
                flags.quiet,
                stdout,
                stderr,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "",
                "",
                &format!("positional package argument must not start with '-': {pkg:?}"),
            );
        }
    }

    if !flags.spec_src.is_empty() {
        if flags.classify_only {
            return emit_check_error(
                flags.json_out,
                flags.quiet,
                stdout,
                stderr,
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "",
                "",
                "--classify-only cannot be combined with --spec",
            );
        }
        return emit_check_error(
            flags.json_out,
            flags.quiet,
            stdout,
            stderr,
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            "",
            "",
            "`oath check --spec` is not yet supported in this M3 Rust build (planned for M4 / PR 8)",
        );
    }

    // PR 6 contract: explicitly report unsupported modes; NEVER silently narrow `check` to `--classify-only`.
    if !flags.classify_only {
        return emit_check_error(
            flags.json_out,
            flags.quiet,
            stdout,
            stderr,
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            "",
            "",
            "`oath check` without `--classify-only` (local test execution) is not yet supported in this M3 Rust build (planned for M4 / PR 7)",
        );
    }

    let session = match GitSession::open(&flags.repo_dir) {
        Ok(s) => s,
        Err(err) => {
            return emit_check_error(
                flags.json_out,
                flags.quiet,
                stdout,
                stderr,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "",
                "",
                &format!("open repo: {err}"),
            );
        }
    };

    let cand_ref = if flags.cand_rev.is_empty() {
        "HEAD"
    } else {
        flags.cand_rev.as_str()
    };
    let cand_oid = match session.resolve_rev_cli(cand_ref) {
        Ok(oid) => oid,
        Err(err) => {
            return emit_check_error(
                flags.json_out,
                flags.quiet,
                stdout,
                stderr,
                GateStatus::Inconclusive,
                REASON_BASELINE_UNAVAILABLE,
                "",
                "",
                &format!("resolve candidate {cand_ref:?}: {err}"),
            );
        }
    };
    let cand_hex = cand_oid.to_hex_string();

    let base_oid = if flags.base_rev.is_empty() {
        cand_oid
    } else {
        match session.resolve_rev_cli(&flags.base_rev) {
            Ok(oid) => oid,
            Err(err) => {
                return emit_check_error(
                    flags.json_out,
                    flags.quiet,
                    stdout,
                    stderr,
                    GateStatus::Inconclusive,
                    REASON_BASELINE_UNAVAILABLE,
                    "",
                    &cand_hex,
                    &format!("resolve base {:?}: {err}", flags.base_rev),
                );
            }
        }
    };
    let base_hex = base_oid.to_hex_string();

    // Match Go's exact resolution order when B or C is a nonexistent syntactically-valid hex OID:
    // 1. Open candidate commit & build source manifest (after reading base policy if base commit exists).
    // 2. If base != candidate and base commit does not exist, fail at diff step with infra_fault.
    let cand_snap = match session.open_commit(cand_oid) {
        Ok(s) => s,
        Err(err) => {
            return emit_check_error(
                flags.json_out,
                flags.quiet,
                stdout,
                stderr,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                &base_hex,
                &cand_hex,
                &format!("build source manifest: {err}"),
            );
        }
    };

    let base_snap_res = if base_oid == cand_oid {
        Ok(cand_snap)
    } else {
        session.open_commit(base_oid)
    };

    if let Ok(base_snap) = base_snap_res {
        match classify_change(
            &session,
            &base_snap,
            &cand_snap,
            ClassifyChangeOptions {
                diff_backend: flags.diff_backend,
                policy_mode: PolicyResolutionMode::ModeACompat,
            },
        ) {
            Ok(report) => {
                let sum = report.to_cli_summary();
                return emit_check_summary(flags.json_out, flags.quiet, stdout, stderr, &sum);
            }
            Err(err) => {
                let (st, rc, _) = err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT);
                return emit_check_error(
                    flags.json_out,
                    flags.quiet,
                    stdout,
                    stderr,
                    st,
                    rc,
                    &base_hex,
                    &cand_hex,
                    &format!("classify change: {err}"),
                );
            }
        }
    }

    // Base commit OID did not exist in ODB (e.g. deadbeef...): build candidate manifest first
    // (preserving Go Mode A behavior if candidate manifest itself violates policy), then report diff error.
    let base_err = base_snap_res.unwrap_err();
    let _ = load_base_policy(&session, &cand_snap); // unused; base policy absent/unreadable
    let pol_status = PolicyLoadStatus::Unreadable(base_err.to_string());
    let _ = pol_status;
    if let Err(err) = build_source_manifest(&session, &cand_snap, false, false) {
        let (st, rc, _) = err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT);
        return emit_check_error(
            flags.json_out,
            flags.quiet,
            stdout,
            stderr,
            st,
            rc,
            &base_hex,
            &cand_hex,
            &format!("build source manifest: {err}"),
        );
    }
    let _ = (normalize_diff, classify_diff);
    emit_check_error(
        flags.json_out,
        flags.quiet,
        stdout,
        stderr,
        GateStatus::Inconclusive,
        REASON_INFRA_FAULT,
        &base_hex,
        &cand_hex,
        &format!("diff tree: resolve base commit {base_hex:?}: {base_err}"),
    )
}

fn log_diag<W: Write>(stderr: &mut W, quiet: bool, msg: &str) {
    if !quiet {
        let _ = writeln!(stderr, "oath: {msg}");
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_check_error<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    status: GateStatus,
    reason: &str,
    base_oid: &str,
    cand_oid: &str,
    msg: &str,
) -> i32 {
    log_diag(stderr, quiet, msg);
    let safe_reason = safe_reason_code(reason).to_string();
    let sum = CLISummary {
        scope: "check".to_string(),
        mode: DeploymentMode::Local,
        status,
        reason: safe_reason.clone(),
        case_id: String::new(),
        retryable: false,
        base_commit: base_oid.to_string(),
        candidate_commit: cand_oid.to_string(),
        selected_packages: None,
        full_scope: None,
        open_count: 0,
        findings: Some(vec![DiagnosticFinding {
            reason_code: safe_reason,
            case_id: String::new(),
            path: String::new(),
            retryable: false,
            counterexample: String::new(),
        }]),
        receipt_hash: String::new(),
    };
    emit_check_summary(json_out, quiet, stdout, stderr, &sum)
}

fn emit_check_summary<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    sum: &CLISummary,
) -> i32 {
    if json_out {
        if let Err(err) = emit_json(stdout, sum) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        if sum.case_id.is_empty() {
            let _ = writeln!(
                stdout,
                "check (mode=A, advisory): status={} reason={}",
                sum.status, sum.reason
            );
        } else {
            let _ = writeln!(
                stdout,
                "check (mode=A, advisory): status={} reason={} case={}",
                sum.status, sum.reason, sum.case_id
            );
        }
    }
    sum.status.exit_code().as_i32()
}

fn emit_json<W: Write, T: serde::Serialize>(stdout: &mut W, value: &T) -> Result<(), String> {
    let raw = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    let canon = canonicalize_json(&raw).unwrap_or(raw);
    if canon.len() > MAX_JSON_OUTPUT_BYTES {
        return Err(format!("JSON output exceeds {MAX_JSON_OUTPUT_BYTES} bytes"));
    }
    stdout.write_all(&canon).map_err(|e| e.to_string())?;
    stdout.write_all(b"\n").map_err(|e| e.to_string())?;
    Ok(())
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
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn run_cli(args: &[&str]) -> (i32, String, String) {
        let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&a, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn version_help_invalid_flags_and_unsupported_modes() {
        let (code, out, _) = run_cli(&["version"]);
        assert_eq!(code, 0);
        assert_eq!(out, "oath 0.1.0-v3.5.1\n");

        let (code, out, _) = run_cli(&["help"]);
        assert_eq!(code, 0);
        assert!(out.contains("oath <command>"));

        // Incompatible --spec + --classify-only -> policy_violation / exit 5
        let (code, out, _) = run_cli(&["check", "--classify-only", "--spec", "-", "--json"]);
        assert_eq!(code, 5);
        assert!(out.contains("\"status\":\"policy_violation\""));

        // check without --classify-only -> explicit unsupported (exit 2), NEVER silently narrows!
        let (code, out, err) = run_cli(&["check", "--json"]);
        assert_eq!(code, 2);
        assert!(out.contains("\"status\":\"inconclusive\""));
        assert!(err.contains("not yet supported"));

        // Remaining subcommand -> explicit unsupported (exit 2)
        let (code, _, err) = run_cli(&["gate"]);
        assert_eq!(code, 2);
        assert!(err.contains("not yet supported"));

        // Flag-like positional arg rejected -> exit 5
        let (code, out, _) = run_cli(&["check", "--classify-only", "--json", "--", "-count=0"]);
        assert_eq!(code, 5);
        assert!(out.contains("\"reason\":\"invalid_signature_or_schema\""));
    }

    #[test]
    fn marker_fixture_proves_zero_candidate_execution_and_untouched_index() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path();
        let marker = tmp.path().join("SHOULD_NOT_EXIST.marker");
        run_git(repo, &["init", "-b", "main"]);
        fs::write(repo.join("lib.rs"), "pub fn f() -> i32 { 1 }\n").unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "base"]);
        let b = run_git(repo, &["rev-parse", "HEAD"]);

        // Candidate adds a build.rs + Makefile + test that would write the marker file if executed.
        fs::write(
            repo.join("Makefile"),
            format!("all:\n\ttouch {}\n", marker.display()),
        )
        .unwrap();
        fs::write(
            repo.join("build.rs"),
            format!(
                "fn main() {{ std::fs::write({:?}, \"pwned\").unwrap(); }}\n",
                marker.display()
            ),
        )
        .unwrap();
        run_git(repo, &["add", "-A"]);
        run_git(repo, &["commit", "-m", "malicious candidate"]);
        let c = run_git(repo, &["rev-parse", "HEAD"]);

        // Leave worktree on base with an unstaged edit; verify index & worktree stay untouched.
        run_git(repo, &["checkout", &b]);
        let index_before = fs::read(repo.join(".git/index")).unwrap();
        fs::write(repo.join("lib.rs"), "pub fn f() -> i32 { 999 }\n").unwrap();

        let (code, out, _) = run_cli(&[
            "check",
            "--classify-only",
            "--repo",
            &repo.to_string_lossy(),
            "--base",
            &b,
            "--candidate",
            &c,
            "--json",
        ]);
        assert_eq!(code, 5, "stdout={out}");
        assert!(out.contains("\"status\":\"policy_violation\""));
        assert!(out.contains("\"reason\":\"prohibited_control_mutation\""));
        assert!(!marker.exists(), "classification MUST NEVER execute candidate code");
        assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index_before);
        assert_eq!(fs::read_to_string(repo.join("lib.rs")).unwrap(), "pub fn f() -> i32 { 999 }\n");
    }
}
