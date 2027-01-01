# oath

Language-agnostic, verification-native Git subcommand (`git oath` / `oath`) and CI admission gate written in **100% Pure Go stdlib** (`CGO_ENABLED=0`, zero external dependencies).

Works directly over unmodified Git (`>= 2.38`) without forking Git or replacing your forge.

## Architecture Highlights

- **Zero External Dependencies:** Pure Go standard library (`go.mod` has zero `require` directives), producing single static binaries (`bin/oath`, symlinked as `bin/git-oath`, and `bin/oath-bench`).
- **Cryptographic Attestation & Policy Enforcement:** RFC 8785 JCS canonicalization, strict exact-case JSON decoding (rejecting duplicate and case-colliding keys), OpenSSH `SSHSIG`, `in-toto` Statement v1 / DSSE v1 envelopes, global key revocations, role allowlists, and write-once `(project, ref, B, C)` admission receipt binding.
- **Tier-2 Hermetic Sandboxing (`bwrap`):** Minimal explicit mount namespace, `--unshare-net`, `--cap-drop ALL`, read-only source inputs, private writable outputs, resource limits, and external DSSE signing strictly outside the sandbox.
- **Forge & CI Integration:** GitHub (`User` vs `Org` capability probing, paginated PR review assignments bound to exact `HEAD` commit, GraphQL `updateRefs`), Forgejo (`fast-forward-only` exact-SHA merge with sole-parent enforcement), `git push --atomic --force-with-lease`, and SHA-pinned GitHub Actions workflows (`.github/workflows/oath-observe.yml`, `.github/workflows/oath-gate.yml`).
- **Multi-Language Adapters:** `go test -json -count=1`, pinned JUnit XML dialects (`ctest`, `gtest`, `standard-v1`), `cargo-nextest` (`>= 0.9.80`), `pytest`, and a versioned SHA-256-verified `oath.adapter.stdio/v1` protocol.
- **Formal Verification & Profiles:** Lean `>= 4.37.0` theorem & spec-declaration closure auditor, SMT UNSAT zero-hole proof replay (`Carcara`/`Ethos`) & Pure-Go `big.Int` SMT-LIB 2.7 SAT model evaluator, pre-locked sampled testing, model-to-implementation & release correspondence, spec-change graph closure & SMT-LIB 2.7 roundtrip query generator, `profiles/formal-design`, `profiles/micropi`, `profiles/project-rules`, and Tier-3 held-out evaluation.
- **Phase 4 Scale Extensions:** Physically partitioned signed verifier result cache (`R62`), opt-in cross-job signed provenance (`R31`), multi-group fault-isolated execution & selective reuse (`R34`, `R35`), opt-in multi-assignment composition (`R40`), external signed regression-set pointers (`R10`), private-index local attempt checkpoints (`R61`), Mode C coordinated swarm writer (`R63`), bounded speculative stacks (`R64`), and paired order-rotated benchmarking (`cmd/oath-bench`).

## Commands

| Command | Description |
| --- | --- |
| `git oath check [--classify-only] [--spec -] [-- <pkgs>]` | Voluntary local advisory Fast Loop (Mode A with private incremental build cache, `-count=1` preserved) or non-cancellable diff classification (`--classify-only`). |
| `git oath attest` | Execute candidate verification inside Tier-2 `bwrap` sandbox (with `--expected-package`, `--claim-map`, `--scheduler-state`) and emit a signed DSSE `VerifierOutcome`. |
| `git oath gate` | Evaluate Promotion Gate (`B1` observation default; `B2` enforced admission with live `--github-pr` assignment resolution, enrollment flags, and DSSE `--receipt-key` signing). |
| `git oath publish` | Publish a cryptographically verified DSSE `AdmissionReceipt` via local CAS, `--atomic-push`, or `--github-update-refs` with 2-phase one-use waiver reservation and live assignment drift checks. |
| `git oath history` | Read-only inspection of durable R43 blocked `GateEvaluation` history (`--binding-store`) and R44 persistent domain failures (`--scheduler-state`), strictly separated from quarantined R52 raw `--audit-dir` diagnostics. |
| `git oath attempt` | Capture, list, or rebuild local Git attempt checkpoints under `refs/oath/attempts/...`. |
| `git oath formal` | Verify Lean 4.37+ audits, SMT UNSAT proofs / SAT models, and SMT-LIB 2.7 roundtrip queries (enforcing explicit premises on implications). |
| `git oath probe` | Characterize target Git repository and live GitHub/Forgejo publisher capabilities (`--github-owner`/`--forgejo-url`, `--require-qualified`). |
| `git oath init` | Propose a starter `.oath/policy.json` for human review (grants zero trust). |
| `git oath waive` | Sign or verify a detached, scoped Waiver DSSE envelope. |

## Build & Verify

```bash
# Build static binaries (bin/oath, bin/git-oath, bin/oath-bench)
make build

# Run all 33 packages (CGO_ENABLED=0 and -race)
make test
make test-race

# Run the complete 64/64 acceptance contract suite (R01–R64)
make test-contract

# Run §7 paired order-rotated benchmarks
make bench
```

## Specification & Acceptance Contract

- Normative specification (v3.5.1 Frozen Baseline): [docs/SPEC.md](docs/SPEC.md)
- Machine-readable 64-scenario acceptance contract (`R01–R64`): [tests/contract/scenarios.json](tests/contract/scenarios.json)
