// Command oath implements the pure-Go stdlib CLI (`oath` and `git oath`)
// for local advisory checks (Mode A) and promotion gating (Mode B1/B2).
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Code000-211/oath/pkg/oath"
)

const cliVersion = "0.1.0-v3.5.1"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return int(oath.ExitIncomplete)
	}

	switch args[0] {
	case "check":
		return cmdCheck(args[1:], stdin, stdout, stderr)
	case "gate":
		return cmdGate(args[1:], stdout, stderr)
	case "attest":
		return cmdAttest(args[1:], stdout, stderr)
	case "publish":
		return cmdPublish(args[1:], stdout, stderr)
	case "history":
		return cmdHistory(args[1:], stdout, stderr)
	case "attempt":
		return cmdAttempt(args[1:], stdout, stderr)
	case "formal":
		return cmdFormal(args[1:], stdout, stderr)
	case "probe":
		return cmdProbe(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "waive":
		return cmdWaive(args[1:], stdout, stderr)
	case "version", "--version", "-version":
		fmt.Fprintf(stdout, "oath %s\n", cliVersion)
		return int(oath.ExitSuccess)
	case "help", "-h", "--help":
		printUsage(stdout)
		return int(oath.ExitSuccess)
	default:
		fmt.Fprintf(stderr, "oath: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return int(oath.ExitIncomplete)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `oath — deterministic Git verification & promotion gate (v3.5.1)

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
  5  policy violation`)
}
