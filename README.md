# oath

Language-agnostic, verification-native Git subcommand (`git oath`) and CI admission gate written in Pure Go (`CGO_ENABLED=0`, zero external dependencies).

Works directly over unmodified Git (`>= 2.38`) without forking Git or replacing your forge.

## Commands

- `git oath check [-- <selection>]` — Voluntary local advisory Fast Loop.
- `git oath gate` — Promotion Gate evaluator (Observation mode `B1` / Protected `B2`).
- `git oath probe` — Characterize target Git repo and publisher capabilities (Phase 0).
- `git oath init` — Propose initial `.oath/policy.json` for human review (grants zero trust).
- `git oath waive` — Create or validate a scoped, signed exception envelope.

## Build & Verify

```bash
make build
make test
make test-contract
```

See [docs/SPEC.md](docs/SPEC.md) for the frozen v3.5.1 normative specification and [tests/contract/scenarios.json](tests/contract/scenarios.json) for all 64 acceptance scenarios (`R01–R64`).
