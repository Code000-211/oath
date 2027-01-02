//! Standalone Oath CLI (`oath` / `git-oath`) mapping layer over all Oath Rust crates.

mod attest;
mod attempt;
mod check;
mod flags;
mod formal;
mod gate;
mod helpers;
mod history;
mod init;
mod probe;
mod publish;
mod waive;

use oath_core::ExitCode;
use std::io::{self, Read, Write};

pub const CLI_VERSION: &str = "0.1.0-v3.5.1";
pub const MAX_JSON_OUTPUT_BYTES: usize = helpers::MAX_JSON_OUTPUT_BYTES;

/// Runs the CLI against explicit argument list and stdio streams, returning the process exit code.
pub fn run_with_stdin<R: Read, W1: Write, W2: Write>(
    args: &[String],
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let Some(first) = args.first().map(String::as_str) else {
        print_usage(stderr);
        return ExitCode::Incomplete.as_i32();
    };

    match first {
        "check" => check::cmd_check(&args[1..], stdin, stdout, stderr),
        "gate" => gate::cmd_gate(&args[1..], stdout, stderr),
        "attest" => attest::cmd_attest(&args[1..], stdout, stderr),
        "publish" => publish::cmd_publish(&args[1..], stdout, stderr),
        "history" => history::cmd_history(&args[1..], stdout, stderr),
        "attempt" => attempt::cmd_attempt(&args[1..], stdout, stderr),
        "formal" => formal::cmd_formal(&args[1..], stdout, stderr),
        "probe" => probe::cmd_probe(&args[1..], stdout, stderr),
        "init" => init::cmd_init(&args[1..], stdout, stderr),
        "waive" => waive::cmd_waive(&args[1..], stdout, stderr),
        "version" | "--version" | "-version" => {
            let _ = writeln!(stdout, "oath {CLI_VERSION}");
            ExitCode::Success.as_i32()
        }
        "help" | "-h" | "--help" => {
            print_usage(stdout);
            ExitCode::Success.as_i32()
        }
        other => {
            let _ = writeln!(stderr, "oath: unknown command {other:?}\n");
            print_usage(stderr);
            ExitCode::Incomplete.as_i32()
        }
    }
}

/// Runs the CLI with an empty stdin stream (convenience wrapper).
pub fn run<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let mut stdin = io::empty();
    run_with_stdin(args, &mut stdin, stdout, stderr)
}

pub(crate) fn print_usage<W: Write>(w: &mut W) {
    let _ = writeln!(
        w,
        r#"oath — deterministic Git verification & promotion gate (v3.5.1)

Usage:
  oath <command> [flags]
  git oath <command> [flags]

Commands:
  check    Voluntary local advisory Fast Loop (Mode A)
  gate     Promotion Gate (default Mode B1 observation; B2 enforced)
  attest   Execute tests in Tier-2 bwrap sandbox & emit signed DSSE outcome
  publish  Publish a verified AdmissionReceipt (local CAS or atomic push)
  history  Inspect durable R43 gate evaluation history and R44 persistent failures (read-only)
  attempt  Capture, list, or rebuild local Git attempt checkpoints
  formal   Verify Lean 4.37+ audits, SMT proofs/models, and roundtrip queries
  probe    Phase 0 target capability characterization
  init     Propose a starter .oath/policy.json (grants zero trust)
  waive    Verify or sign a detached scoped Waiver DSSE envelope
  version  Print CLI version
  help     Show this help message

Common flags:
  --json   Emit one bounded JSON object on stdout (diagnostics on stderr)
  --quiet  Suppress non-essential diagnostic logs on stderr

Exit codes:
  0  success in stated scope (eligible/landed)
  1  failed checks
  2  incomplete execution or invalid input
  3  review required
  4  stale inputs
  5  policy violation"#
    );
}
