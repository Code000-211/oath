# `oath` Self-Hosting Core Specification (Phase 1 · Mode B1 Observation)

This file is the starter specification root tracked under `.oath/spec-chain/`
for self-hosting observation against `docs/SPEC.md` (v3.5.1 Frozen Baseline).

## Scope

- **Mode:** `B1` (observation only — zero publication authority until a
  qualified exact-`C` publisher passes `docs/SPEC.md` §6 / `R49` setup checks).
- **Language / Build:** Pure Go stdlib (`CGO_ENABLED=0`, zero external dependencies).
- **Active Profile:** `go-core` (`go test -json -count=1 ./...`).

## Core Invariants

1. **Strict canonical JSON & DSSE:** Every receipt, policy, outcome, and
   admission record uses RFC 8785 canonical JSON with duplicate/case-variant key
   rejection and OpenSSH SSHSIG signatures under role-scoped namespaces.
2. **Non-demoting inventory:** Committed obligations and leaf subtests are
   retained across transitions; skips, duplicates, missing cases, and zero-test
   suites never satisfy mandatory obligations.
3. **Genuine Tier-2 isolation:** Independent observer execution uses an
   ephemeral bubblewrap (`bwrap`) sandbox with minimal explicit mounts,
   read-only source checkout, private writable `/tmp` & `/home` & `/cache`,
   unshared network namespace, enforced resource limits, and zero signing keys
   or tokens inside the sandbox.
4. **Honest capability reporting:** Repositories lacking a verified exact-`C`
   atomic writer and blocked competing push paths remain honestly classified as
   `B1` (`observe`).
