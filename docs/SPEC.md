# `oath` · Master Architecture & Implementation Plan v3.5.1 (Frozen Baseline)

**Status** · Freeze-ready implementation baseline replacing v3.5. This document is **self-contained**: an independent team implementing `oath` (`git oath`) and its optional microPi (`µPi`) integration solely from v3.5.1 has every normative decision rule, invariant, protocol boundary, and all 64 acceptance obligations (`R01–R64`) without needing any prior draft alongside it.

**Decision** · `oath` determines which claims must hold and validates their evidence. `µPi` runs the conversation, research, and teamwork. The existing protected review records any approved change to intent. Protected CI verifies the integrated candidate inside one qualified execution where possible. One authorized writer installs exactly that verified candidate `C`.

**Budget for an ordinary fix** · Zero additional mandatory agent commands, model calls, user decisions, manual reports, or background polling under an unchanged spec and unchanged control rules. Reuse existing qualified CI executions when they satisfy all requirements. Preserve all previously mandatory checks, subtest obligations, and human approvals. This document belongs in engineering documentation, outside agent prompts and task checklists.

**What changes in v3.5.1** · Close the last three normative tensions and all remaining detail gaps identified in the v3.5 audit: (1) define **one shared mandatory signed outcome header** (including `salt`, all observable inputs, `domain_verdict`, and explicit nullable `execution_error` where absence ≠ `null`) required for **both** `design` and `implementation` outcomes (`R36`, `R45`, `R46`); (2) clarify that only the durable binding of the final **`eligible`** publication receipt is write-once per `(project, ref, B, C)`, while intermediate `review_required` / `inconclusive` evaluations preserve history and resume automatically on the same `C` (`R43`, `R50`); (3) remove the `inconclusive`-only shortcut for `cancel-in-progress` so pre-flight classification and mandatory observations are exempted from planned cancellation (`R52`); (4) restore the explicit independent-observer contract (`R27`), explicit setup verification of competing write paths and writer-cutover comparisons (`R49`), pre-declared platform-skip applicability (`R21`), pre-run seed/draw locking (`R09`), two-step `pending`-before-`approved` recording (`R39`), shared global resource budget + physical cache isolation + fresh Go `-count=1` (`R62`), full main-module `µPi` test resolution (218 dirs / 8,197 files) + single shared static `scanSpecTests` index + revision-checked late returns (`R53`, `R54`, `R57`, `R59`), and narrow `scenarios.json` strictly to `oath`'s own `tests/contract/` suite (`R19`).

[Workflow](#1-workflow) · [Trust](#2-trust-boundaries) · [Policy](#3-policy-and-exceptions) · [Verification](#4-verification) · [Evidence](#5-evidence-and-admission) · [Publication](#6-publication-and-recovery) · [Performance](#7-performance) · [Extensions](#8-optional-extensions) · [Delivery](#9-delivery-and-migration) · [Tests](#10-acceptance-tests)

---

## 1. Workflow

### Who does what

| Responsibility | Owner | Interface to other components |
|---|---|---|
| Establish intent | User and chosen authoring tool, including `µPi` | A proposed change to the requirements, only when they change |
| Research, questions, blind translation, planning, and task assignment | `µPi` or another harness | Public examples and references can enter the proposal. Conversation and task state stay local. |
| Derive domain obligations and graph dependencies | `oath` profile / adapter (e.g., `formal-design`) | Lowers domain contracts into typed core obligations without leaking harness internals into core |
| Compute obligations, validate approvals, preserve assurance, evaluate evidence, and decide admission | `oath` core in protected CI | One deterministic evaluator for local feedback and protected gating; one decision per evaluation of `B → C` and a compact diagnostic |
| Assemble contributions | Git, an eligible merge queue, or the protected integration job | Expected protected commit `B`, exact proposed final commit `C`, and tree `T = tree(C)` |
| Execute checks | Existing qualified runners, selected and supervised under protected policy | Structured per-case and per-claim evidence for the inputs actually checked |
| Install the verified update | Capable forge publisher or narrowly scoped trusted CI writer | Conditional update installing exact `C` over `B`, durable association with the decision, and crash reconciliation |

A developer can use the same gate with `µPi`, another harness, or plain Git. Closing `µPi`, changing team size, or disabling a local assistant cannot change mandatory checks.

### Three common paths

**A parser fix.** Edit code, run any useful local test, and push. The trusted review context confirms no spec change is expected (the agent submits no empty entry or explanation). CI checks the integrated candidate against the protected contract using the existing qualified test run. A missing public case or subtest is reported by ID; restoring it requires no explanation or exception.

**A new behavior.** The user and agent propose spec, tests, and implementation in one change. Show only the changed behavior, altered assumptions, and distinguishing examples. The existing protected review records which spec revision must accompany the work. Once that meaning decision is valid, later code-only fixes reuse it within its scope without a second spec PR or a "no change" confirmation on routine fixes.

**A team change.** SMAT coordinates peer work. Integrate the intended contributions before final verification. A workspace summary, a completed board, or green individual branches cannot establish that the combined result works. Deliver the single actionable gate result to the coordinator through existing CI.

```text
Optional local path (advisory only)
  conversation / edits → selected local checks or spec preview → local feedback

Protected path (enforced)
  B + exact C + protected review context → resolve expected and actual spec
       → non-cancellable pre-flight classification → derive obligations
       → register CI execution → verify available evidence → run missing checks
       → reconcile and seal → sign decision → bind eligible receipt (write-once)
       → conditional update B → C (activates accepted spec and next inventory)
       → confirm published transition and update derived displays
```

### The `µPi` integration

This optional adapter targets the [`µPi` baseline](https://github.com/Code000-211/microPi/tree/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5). No `µPi` session, plugin, or service is required on a CI runner. `µPi`-specific workflow fixes live inside `µPi`; `µPi`-specific graph and schema translations live inside the optional `oath` profile/adapter, never hardcoded into `oath` core.

| `µPi` workflow | Keep in `µPi` | Delegate to `oath` (profile / core) |
|---|---|---|
| `/formal-design`, `/btw`, `formal_clarify` | Elicit intent, cite facts, present opposing interpretations; offer `/formal-design --peers 1` (`formal_design.go#L29-L39`, `#L66-L97`) for crisp local research without spawning Hydra; preserve `formalDesignOrigin` across free-text refinements and session reloads (`plan.go#L66-L100`, `state.go#L175-L183`, `formal_design.go#L209-L221`); separate new objectives into fresh graphs (`formal_design.go#L120-L132`, `formal_graph.go#L413-L420`); bundle changed sign-off decisions into one view (`formal_smt.go#L833-L863`, optionally alongside execution-mode choice `plan.go#L475-L492` while keeping meaning, exceptions, and mode distinct); run blind backtranslations. | Normalize proposed contracts, reconcile original requirements, resolve dependencies, derive missing obligations, and compute revision impact. |
| `/hydra` | Investigate genuinely uncertain independent questions and conflicting sources (`hydra.go#L14-L18`, `#L119-L145` — min 2 / default 3 peers with its own positional syntax). No extra Hydra run for crisp local questions; no second research team inside `oath`. | Consume substantiated facts when relevant to the contract. Peer counts and agreement carry zero authority. |
| `smt_check` and `formal_roundtrip` | Help author formulas, persist raw signature/original/reconstructed/mapping inputs (`formal_graph.go#L58-L84`), guard all late return paths (`formal_smt.go#L689-L701`, `#L762-L771`, `#L799-L819`, `#L942-L953`) against objective, graph, displayed revision, and dependent content, display bundled local results, and collect scenario decisions. | Synthesize deterministic comparison queries via a shared generator, select pinned checkers, derive expected verdict from protected query type (`formal_smt.go#L787-L805`, `formal_graph.go#L233-L250`), verify UNSAT proofs and SAT models, and enforce required check kinds. |
| `/swarm` and SMAT | Recruit, dispatch, coordinate claims, manage worktrees, recover from peer exits, and synthesize handoffs. | Evaluate the integrated candidate once, including obligations whose original owner disappeared. |
| `/verify` and RETRACE | Route all four automatic post-implementation verification callers (`goal.go#L732`, `plan.go#L611`, `swarm.go#L1503`, `teamwork_gates.go#L526`) through one unified entry point that resumes valid results and audit history (`verify.go#L143-L167`, `#L190-L216`, `#L784-L821`) and triggers automatic verification once per active revision (`R53`); update design/verify prompts, tool descriptions, completion checks, and nudges together (`formal_design.go#L47-L62`, `verify.go#L219-L253`, `#L617-L658`) to pass open obligations in one batch; unify tool status (`verify.go#L469-L483`) and slash status (`verify.go#L794-L808`) onto one revision-bound stored projection; persist both reports (`verify.go#L68-L80`) and graphs (`formal_graph.go#L423-L436`) off the controller lock; terminate local pass on `ci_pending`. | Identify tested subjects, group compatible checks by executable inputs/purpose/trust, account for fixtures and cases, compare against the approved contract, and decide which results remain valid. |

**One evaluator, zero lock-held I/O, revision-guarded returns.** `µPi` invokes a pinned local `oath` binary or version-matched Go API backed by the same contract evaluator. Replace rule logic inside `ApprovalGaps` (`formal_graph.go#L217-L265`) and `verifyCompletionGaps` with reads of the last stored projection for the current inputs. Status reads (both tool status and slash status), context refreshes, and UI locks must never launch Git, network calls, subprocesses, or solvers. Edits mark affected projections stale; refresh runs outside locks on an existing verification trigger or explicit request and installs results only if the input revision still matches. Similarly, late backtranslation, solver, and dialog returns verify objective ID, graph ID, displayed revision, and dependent contents so a late answer for draft A can never bind to draft B (`R54`, `R60`). Leave `µPi`'s existing local build and vet feedback untouched; add no second per-edit loop, solver dispatcher, or CI poller.

**One snapshot and off-lock persistence (brief lock for immutable copy, all file I/O outside the lock).** Capture explicit base and complete intended content once per batch (including staged changes, deletions, full bytes of untracked in-scope files — not merely filenames — and relevant configs) and share an immutable view across checks and authorized readers. Detect concurrent modifications; if freshness cannot be established, mark the local view provisional and refresh before claiming completion. For both report and graph persistence, copy immutable state under a brief lock, write machine-readable state in order outside the lock (discarding stale revisions), and render Markdown views on demand rather than writing JSON+Markdown twice per leaf.

**Keep interaction short and preserve review state.** Show only changed or affected formal statements in one bundled sign-off view, with individual accept, correct, or defer per statement; submit approved content automatically from the frozen revision. Meaning confirmation, any scoped exception, and execution-mode selection remain explicitly distinct decisions (meaning confirmation never grants a technical downgrade or case removal; execution mode never enters admission). A new objective starts with its own fresh graph; refinement, free-text feedback, session reload, resume, delegation, and mode switches retain formal origin, review association, and frozen revision, triggering automatic verification once upon implementation completion (`R53`). Edits create a new draft while verification keeps the frozen revision. Resuming `/verify` (including automatic entry) loads still-applicable results and audit history; only an explicit fresh review creates a new attempt while preserving prior history. A missing UI grants zero approval.

| Local result | `µPi` behavior | Effect on admission |
|---|---|---|
| Local obligation missing, stale, or failed | Preserve progress and display the next actionable item. | No local authority. |
| `local_complete` and `ci_pending` | Terminate the local pass when only protected checks remain. No reminders, automatic retries, waiting model turns, or repeated solver calls. Receive existing CI notifications. | Protected evidence is still required. |
| Protected gate returns a result | Render its authorized projection for the matching review and candidate. | Only confirmed publication is `landed`. |

**SMAT and RETRACE.** Unify explicit base, full untruncated content, revision identity, reader, prompt, context restrictions, isolation, and review purpose across `/goal` (`goal.go#L648-L678`), `/teamwork` (`teamwork_gates.go#L434-L470`), `/swarm` (`swarm.go#L1410-L1438`, `retrace_tournament.go#L107-L157`), `/plan` (`plan.go#L607-L616`), and `/verify` (`verify.go#L322-L369`). While only slices exist, check handoff completeness and record partial scope without triggering extra full analyses unless explicitly required. Schedule complete blind diff reconstruction on the integrated subject; share an existing reconstruction only when complete and when every parameter above matches. Full machine-readable state need not be pasted verbatim into every model prompt, but omitting parts relevant to an obligation leaves that analysis incomplete. Preserve separately mandated independent judgments and require prior authorization to alter that requirement; board entries, model votes, or local audit notes cannot waive checks.

### Command surface (Native Git Subcommand)

Ship one static Go binary (`CGO_ENABLED=0`) installed as `oath` and discoverable on `PATH` as `git-oath`, so standard Git resolves `git oath <verb>` natively without forking Git. Both `oath <verb>` and `git oath <verb>` share one implementation.

| Command | Contract |
|---|---|
| `git oath check [-- <selection>]` | Voluntary local Fast Loop using local incremental builds. Emits scope, verdict, and concise diagnostic. Partial checks remain labeled partial. |
| `git oath check --spec - --json` | Optional adapter request reading a bounded proposal from stdin, deriving its revision, and batching requested local checks. Emits affected IDs, per-obligation outcomes, open decisions, and separate local vs. protected status. Zero protected writes or trust grants. |
| `git oath gate` | Promotion Gate. Trusted context supplies exact transition and complete requirements. Local invocations explain outcomes without publishing. Rejects caller-supplied subsets or weaker policies. |
| `git oath init` | Optional setup helper proposing policy for human review. Never grants trust, installs hooks, or enrolls a working tree as baseline. |
| `git oath waive` | Optional interface for an explicitly authorized human signing a scoped exception. Reuse existing qualified forge approvals when they satisfy identical identity, authority, and scope rules. |

Support `--quiet` and one bounded JSON object on stdout with `--json` (diagnostic logs go to stderr). Exit codes: `0` success in stated scope, `1` failed checks, `2` incomplete execution or invalid input, `3` review required, `4` stale inputs, `5` policy violation. CI must verify the signed decision and scope in addition to exit codes.

```json
{"scope":"gate","status":"failed","reason":"required_case_skipped","case_id":"parser/TestEmpty","retryable":false}
```

Apply §5 disclosure rules to all CLI output. Keep verbose logs, prompts, periodic status messages, per-tool interception, automatic LLM review, and task planning out of CLI output. An MCP server, resident daemon, local database, and mandatory local hooks are unnecessary for default deployment.

---

## 2. Trust boundaries

### Deployment modes & honesty boundary

| Mode | Role & Authority | Isolation |
|---|---|---|
| **A · Local** | Developer feedback and optional rollback. Zero trusted receipts, protected writes, or secrecy claims. | Tiers 0–1 (advisory only). Local Git objects, files, and caches are visible to the workspace owner. |
| **B1 · Observation & CI Pre-check** | Early CI diagnosis, ruleset inspection, and advisory/secondary gating on forges that cannot enforce exact `C` or serialize all required conditions. **Cannot replace an enforced exact-`C` publication path.** | Tier 2 preferred (any runner lacking verified Tier 2 isolation properties remains advisory). |
| **B2 · Protected CI Enforcement** | **Default enforced deployment** on a capable forge/writer. A protected workflow drives verification; a capable forge operation or a narrowly scoped trusted CI publisher installs exact `C` over `B`. No resident daemon. | Verified **Tier 2** minimum; **Tier 3** wherever held-out verification is required. |
| **C · Dedicated Service** | Optional single writer over a bare repository when B2 cannot supply required cross-resource serialization, Tier 3 controller hosting, or concurrency under measured load. | Same gate and evidence requirements as B2. Agents write only to an inbox; downstream mirrors follow accepted commits. |

The trusted computing base (TCB) comprises the protected policy source, review integration, identity provider, runner launcher, independent checkers, signing service, evidence store, and branch writer. Treat every candidate file, dependency, build step, test binary, emitted log, peer, and workspace as untrusted. A compromised trusted administrator or execution host lies outside these guarantees. A passing result covers only what its checker actually evaluated. No mechanism proves that a human or model specified every desired behavior.

### Three zones and authoritative protected view

| Zone | Contents | Controller |
|---|---|---|
| `spec_root` | Signed objectives, reference outputs, mandatory cases, proof statements, checker configuration, and minimum assurance | Protected maintainers under current policy |
| `code_root` | Candidate source, ordinary project tests, and application build inputs | Contributors inside candidate sandbox |
| Evidence | Trusted manifests, outcomes, decisions, next inventories, approval references, and audit records | Protected CI and designated auditors, outside candidate writes |

By default, track public policy in `.oath/policy.json`, trust roots in `.oath/allowed_signers` (and revocations where in-Git), and public spec content/lineage in `.oath/spec-chain/`. Resolve all active policy, spec, trust-root, regression-set, and inventory inputs from **one consistent authoritative protected view** `V` (`B` alone in pure-Git mode, or `(B, L, active_regression_rev)` when a protected ledger branch `L` or detached signed regression set is active — §6); candidate copies are proposals. Keep secret inputs and raw audit material in separate access-controlled storage. Reject ambiguous zone membership and path aliases.

> [!IMPORTANT]
> **Hosted Forge Ref Protection Rule:** GitHub Rulesets and Forgejo Branch/Tag Protection explicitly cover `refs/heads/*` and `refs/tags/*`, not arbitrary custom ref namespaces (`refs/oath/*`, `refs/spec/*`). Never store authoritative receipts, ledgers, or approvals under unprotected custom refs on hosted forges. Mode B2 uses either forward-only history on the protected target branch alone or one protected orphan ledger branch under `refs/heads/*` (e.g., `refs/heads/_oath/ledger`) guarded by branch-protection/ruleset controls.

### Execution isolation

- **Tier 0** (in-process) and **Tier 1** (subprocess) are **advisory only**. A subprocess alone provides no adversarial isolation.
- **Tier 2** requires **verified actual properties**: an ephemeral sandbox, read-only verified inputs, private writable outputs, clean `HOME` and `TMPDIR`, denied network access (after trusted dependency staging), enforced CPU/time/memory/process/output limits, and a trusted supervisor running **outside** the sandbox. A clean CI VM or container label alone without these verified properties is **advisory**, never equivalent Tier 2.
- **Tier 3** adds a separate trusted controller holding hidden cases, answer keys, and private diagnostics completely outside candidate access, revealing only one interaction input at a time.

Candidate execution receives **zero** signing keys, OIDC token permissions (`id-token: write` on GitHub Actions; `enable-openid-connect` on Forgejo), write tokens, privileged sockets, trusted output channels, or cross-job access. Pin launchers, tools, base images (by `@sha256` digest), and dependency sources.

**Strict minimal environment allowlist.** Start from an empty environment and allowlist only explicitly required variables plus an immutable absolute `PATH`. Explicitly control and record effective values for dynamic loader, runtime startup, compiler, toolchain, test-runner, and Git overrides — including `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONOPTIMIZE`, `PYTEST_ADDOPTS`, `PYTEST_PLUGINS`, `GOFLAGS`, `GOTOOLCHAIN` (set `GOTOOLCHAIN=local` whenever a pinned local Go toolchain is required), `GOEXPERIMENT`, `CC`/`CXX`/`CGO_CFLAGS`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_TARGET_*_RUNNER`, `CARGO_TARGET_*_LINKER`, `NEXTEST_PROFILE`, `CTEST_ARGS`, and `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`/`GIT_CONFIG_VALUE_*`. Disable unverified default CI action caches (`actions/setup-go@v5` enables caching by default). Never let a candidate-selected workflow or command decide the validity of its own evidence.

### Build artifacts at a trust boundary (`R31`)

**Same-job build + test is the clean default.** Fresh build artifacts confined to the same isolated job require no per-file signature: the trusted out-of-sandbox supervisor separates mutable build intermediates from test execution, passes only explicitly identified test inputs, and records the tested bytes.

Crossing a job boundary, later attempt, or trust boundary in Tiers 2–3 requires **valid signed provenance before consumption** (or rejecting cross-job imports outright until a qualified provenance producer exists):

- Verify a protected, authorized producer's signature over exact bytes by digest, **complete archive manifest coverage** with unique member paths and sizes (rejecting duplicate-path or symlink extraction differentials), build input identities, invocation, environment, actual isolation and trust domain, permitted purpose, project, profile, and validity conditions. **Authenticated transport, cache labels, checksums, or candidate signatures alone never establish provenance.** Maintain an explicit machine-verified field mapping per qualified producer (rather than trusting a standard name like SLSA v1.0 alone); if a provider cannot emit or protect required provenance without exposing signing credentials to candidate code, disallow that import path and keep build+test in one isolated job (or rebuild cold from source inside Tier 3 after independently resolving source, external content, toolchain, assignment, policy, and profile).
- Reject agent-writable caches and imports regardless of signature. Distinguish CI action caches, compiler caches, and result caches: Tier 2 allows only qualified, protected reuse; **Tier 3 preserves cold starts** or approved human-signed immutable base image layers only. Signed provenance never grants a cache exception.

### One contract across tools

Accept proposals from `µPi`, other tools, or direct edits through a versioned contract interface (`oath.spec-change.v1` for structured graph profiles; minimal clause/policy diffs suffice for projects without formal graphs). A proposal conveys zero authority; routine code fixes submit nothing; CI obtains the trusted parent independently.

| Field group | Required meaning |
|---|---|
| Identity | Stable project and target, parent spec digest, stable clause IDs, and explicit add, change, map, or retire operations |
| Meaning | Objective, applicable domain and exclusions, definitions, units, assumptions, guarantees, resolved decisions, relevant fact content, and pinned sources |
| Behavior | Public distinguishing cases, expected outcomes, and their authority (product decision, standard, or qualified reference) |
| Relationships | Typed nodes, containment, named dependencies, provider-consumer relationships, and links to the checked object |
| Verification | Applicable profiles, requested check kinds, approved checker references or proposed replacements, method, coverage, bounds, allowed assumptions, and required evidence quality |

CI resolves the complete applicable graph, including inherited requirements, rejecting unknown versions, duplicate IDs, dangling references, ambiguous mappings, malformed types, and containment cycles. Handle mutually dependent contracts as an explicit group with a justified composition rule. Disallow inline executable commands, self-certified verdicts, and hidden material. Solver/checker artifacts use typed, content-addressed references and authorized runners. Do not copy chats, board entries, plan steps, or entire session graphs into CI.

### The protected handoff (`R37–R42`)

The assignment is the existing unit of review or change tracked by the trusted integration (keyed by provider, project, target ref, and stable change ID; for plain Git submissions, a protected intake supplies the stable change ID and revision). Paths that cannot establish protected assignment context remain advisory. Commit messages, candidate-supplied IDs, or missing local attachments never decide which assignment applies.

1. **Draft.** Explore alternatives locally. Offline confirmations remain labeled local until durably acknowledged by the protected integration.
2. **Record (`R39`).** On declaring a binding spec change, persist state against the previous revision via a conditional write with unique `event_id` idempotency:
   - **Two permitted flows:** When registration and approval are separate operations, **persist `pending` durably first**, then record `approved` against that revision. When registration and approval are atomic, record `approved` directly (no artificial intermediate step).
   - *Replaying the same `event_id` with identical content* returns its recorded outcome (a lost acknowledgment costs no second human approval).
   - *Conflicting reuse of an `event_id`* is rejected.
   - *A delayed event* can never overwrite a newer revision.
   - Local UI displays binding approval **only** after durable acknowledgment and validation of the current revision.

| State | Required protected record |
|---|---|
| Every registered revision | Stable key, scope, revision, predecessor (if any), state, authenticated actor, unique `event_id`, and parent spec identity |
| `pending` | Proposal identity and authenticated registration only (approval proof is still outstanding) |
| `approved` | Immutable proposal as reviewed, exact canonical delta (including mappings and dependencies), resulting effective spec digest, required raw digests and lineage, plus original human decision (bound to the exact rendered revision, requirement mappings, and approved resolutions) and authorization proof (signer, role, policy, validity, revocation source, separation of duties) |
| `withdrawn`, `superseded`, or `returned_to_parent` | Affected revision, disposition, authorization proof, and optional successor reference (omitted when withdrawing without a successor; an explicit return is recorded under existing authority; deleting a record never resurrects an earlier approval) |

3. **Resolve.** At integration, fetch the complete contributing assignment set and current revisions (preserving continuity across squash, rebase, and batching). Distinguish authoritative absence from lookup loss via snapshot/version identity; unrelated comments/labels do not invalidate work when irrelevance is established.
   - *Confirmed absence or authorized return to parent:* contributes no spec delta; reject unapproved spec edits; with no other deltas, require effective spec == protected parent.
   - *Approved and current:* verify authority, scope, and parent; independently resolve both approved delta and actual proposal against protected parent and require exact match on authorized operations, resulting effective spec, mappings, and applicable lineage.
   - *Pending, withdrawn, expired, revoked, or superseded without valid replacement:* block.
   - *Missing association, incomplete lookup, unknown revision, conflicting records, or missing required content:* block — never infer an ordinary fix.
   - *Multiple assignments (`R40`):* validate every contribution independently; compose **only** when the protected rule permits it and either authorized independence or exact ordering and combined effect are established, then compare the recomputed combined expected spec against the complete candidate. Unresolved overlap or changed assumptions require an authorized joint resolution. Any deployment that does not yet implement multi-assignment composition MUST explicitly reject multi-assignment transitions.
   - *Rebase:* carries a valid decision forward only if parent, meaning, scope, and authority still match; a changed parent requires a validated successor binding under existing rules.
4. **Apply.** Protected policy chooses the authoritative source of candidate content in advance (tracked inputs by default, or an authenticated proposal attached to `C` by the protected integration). **If tracked and detached candidate representations conflict, halt admission** (selecting a primary source never resolves a contradiction). Never fill missing candidate content from the expected digest. Carry the assignment snapshot through admission and serialize it with publication (§6).

### Three distinct identities & dependency closure

| Identity | Scope | Permitted reuse |
|---|---|---|
| Approved meaning | Canonical normative content, definitions, domain, assumptions, public outcomes, subject mapping, checking requirements, dependencies, and authorization scope | Code-only revisions `C → C'` may keep a valid semantic decision while its full scope and authority remain valid. |
| Check input | Exact obligation revision, checked object, and all observable inputs (§5) | Reusable only under §§5 and 7. |
| Publication | Project, ref, `B`, exact `C`, `T`, contributing assignments & revisions, effective policy & spec, evidence, and approvals | Only this exact conditional transition consumes a transition-specific exception. |

Use SHA-256 over versioned RFC 8785 canonical JSON (§5). Reject duplicate keys before map decoding; encode 64-bit counters unambiguously as decimal strings. Keep signatures, approvals over `C`, and admission receipts outside the bytes they authorize.

**Dependency changes (`R05`, `R35`).** Compute affected closures from both old and proposed graphs (changed or removed facts, definitions, decisions, and mappings). Refinement depends on parent, exact participating children, their assumptions and guarantees, and domain facts; compatibility depends on both endpoints and the relationship; mutual dependencies are re-evaluated as a group. Whenever dependency coverage or independence is uncertain, widen to the entire affected domain or group (`R35`) — including when selectively reusing results within the same CI workflow without a general result cache.

---

## 3. Policy and exceptions

### Establish the first trusted contract & 3-path profile enrollment

A pre-existing protected project setting or named human owner establishes initial signers, separation of duties, policy, approved objectives, qualified oracles, and verifiers independently of the change under review. After enrollment, always read active policy, spec, trust roots, regression-set revision, and accepted inventory from the resolved authoritative protected view `V` (§2, §6). A **lost baseline** permits clean reconstruction only if continuity with the last trusted obligations and assurance levels is demonstrated; otherwise stop with `baseline_unavailable` — never treat a lost baseline as a greenfield empty profile.

When enrolling a new mandatory profile, apply exactly one of three paths without lowering protection:

| Situation | Required enrollment path |
|---|---|
| **1 · Executable on `B`** | Run a complete protected baseline with the approved runner on `B` (or reuse a matching complete trusted run). Reconcile all discovered and previously mandatory cases, including pre-existing red assertions. Require all applicable checks to pass at `C`. |
| **2 · Genuinely new area (absent on `B`)** | Absence of the profile root manifest in `git ls-tree B` is an indicator, not proof alone: verify no predecessor, rename/move, inherited obligations, or pre-existing signed requirements exist. Only when execution on `B` is demonstrably technically impossible may independent authorization establish the starting inventory. The historical subset may be provably empty (exempt from the zero-test rule on `B` only); new mandatory cases, oracle qualification, and floors still come from authorized sources, and full passing execution is required on `C`. |
| **3 · Incompatible toolchain / migration** | Test on `B` wherever possible. Only upon evidenced technical incompatibility (never a mere version number, timeout, temporary outage, or unclassified build failure) map every prior obligation and assurance dimension to its successor under existing authority, confirm continuity, and require full passing execution on `C`. |

### Approve meaning once

An agent may propose spec, proofs, tests, and code together. Present only changed meaning, exclusions, altered assumptions, verification methods, and distinguishing examples (separating observations of current code from authorized intent). **Reference the original requirements from the existing assignment by stable revision** (or display the concise requirement list during the first meaning decision for chat-only drafts) and verify that every original requirement is mapped or explicitly resolved; any missing clause, new exclusion, or materially different interpretation reopens only the affected items (the adapter computes the diff and surfaces only unresolved, dropped, or changed items). Bind the original human decision to the exact rendered content, mappings, resolutions, project, scope, signer, authority, and validity conditions. Changing a node type cannot downgrade the check depth required by the protected profile. A `µPi` confirmation supplies a human decision only through the authenticated protected handoff (§2).

### Preserve every obligation, subtest, and assurance dimension

Maintain the accepted inventory per platform, architecture, toolchain, and profile from authoritative view `V` — storing **commitments** separately from single-run observations (a voluntary deeper diagnostic never raises future floors; an accepted commitment increase does). Carry full per-case and per-subtest identity (suite, leaf, parameter identity, purpose, profile) and every assurance dimension: isolation & actual properties, oracle independence, coverage & `evidence_kind`, bounds, sampling constraints, replay, permitted assumptions, axiom limits, qualified checker or permitted equivalents, toolchain constraints, proof format, provenance, freshness, and required raw digests.

```text
step 1: inherited   = combine(accepted_inventory(V), signed_requirements(V))
        mapped_base = apply_authorized_renames(inherited)
                      # preserves original commitments for ALL inherited & renamed items until discovery completes

step 2: observed_id = map_observations_to_stable_ids(complete_discovery(C, protected_profiles))
        # for each case K in authorized_retirements:
        #   if K in observed_id AND authorized change mandates absence -> FAIL
        #   if K in observed_id AND absence not mandated               -> K remains active with its ORIGINAL commitment from mapped_base
        #                                                                 (retirement is a no-op; K is NEVER demoted to default floor!)
        #   if K not in observed_id                                    -> K is provably absent and may be removed

step 3: retained       = drop_only_provably_absent_authorized_retirements(mapped_base, observed_id)
        required       = combine(retained, approved_additions_and_replacements, hard_floors)
        new_cases      = observed_id \ dom(required)                  # true additions only
        must_pass      = combine(required, admit_new_cases(new_cases, protected_policy))
        next_inventory = commitments(must_pass)                       # stored ONLY in admission/v1 (& ledger), active only after B → C
```

**Normative `combine`, platform-skip & inventory rules:**
1. **Full `combine` semantics (`R07`):** `combine` is a keyed conjunction preserving all compatible constraints across every dimension. **Greater depth or coverage never compensates for weaker isolation.** An extra unproved assumption, narrower input domain, reduced verification bound, or downgrade from independent replay to self-checking is material even under identical IDs. A checker replacement requires authorized equivalence under policy in `V`. Materially different meanings under one ID require an explicit mapping; incomparable changes require authorized resolution. **Unclassifiable newly discovered cases block admission.**
2. **Full subtest preservation with zero `.oath/` churn (`R08`, `R21`, `R33`):** Capture all discovered and executed cases (including `t.Run` leaves and parameterized subtests) from the single qualified CI run (`go test -json`, etc.) and store `next_inventory` in the signed admission decision (and ledger when used). Never replace enforcement with a static top-level `func Test*` scan (which loses nested subtests and claim mappings; static AST scanning is an optional local/pre-check hint only). Agents never hand-edit inventory files on ordinary PRs.
3. **Exact-once execution & pre-declared platform applicability (`R21`, `R33`):** Every mandatory and newly discovered case applicable to the target platform must execute and finish cleanly exactly once in the selected execution for its profile and purpose. Pre-declared protected applicability rules assign required platforms per case (separating platform-specific cases via build tags or test partitioning where feasible — e.g., Windows-only UNC path checks vs. Linux-only raw-byte filename checks). Every observed skip stays visible; a skip never satisfies a required obligation; unexpected or unclassified skips block; **platform applicability is NEVER inferred post-hoc from a candidate's `t.Skip()` message**, and a Windows-required case requires genuine Windows execution. Fail on missing, suppressed, disabled, unexpected skipped, duplicate, incomplete, `xfail`, or `xpass` results. Zero tests never satisfy an expected suite.
4. **Clear rename & retirement ordering:** Normalize old and new IDs through authorized mappings before computing `new_cases`, rejecting collisions, missing mappings, or ambiguous renames. Transition history stores retirements (no second hand-maintained list).
5. **Dynamic discovery & sampled checks (`R09`, `R33`):** One qualified execution may discover and execute dynamic cases together when it attests complete discovery and every terminal result; empty/partial discovery never lowers protected minimums. For approved sampled checks, **fix the draw/sampling rule and any required seed before execution starts**, track stable generator identity, distribution, domain, minimum sample count, bounds, seed policy, and version, retain actual draws or reproducible seeds per run, retain failures (including on rejected candidates) in restricted storage for independent confirmation, and never automatically reclassify enumerated obligations as samples.
6. **Regression cases (`R10`):** A failure report alone never changes policy. After independent confirmation under the project's rule, add the stable case to signed requirements via forward-only protected history (or an explicitly versioned signed set whose active revision is bound into `V`, evidence, and `admission/v1`, and serialized through publication in §6).

Default `ratchet` enforces all of the above; `strict` additionally requires exact signed spec-commit lineage and signed raw SHA-256 digests (`R12`).

### What changes need a person?

Run the diff classifier as a **non-cancellable pre-flight step** over the complete integrated diff `B → T` (deletions, renames, symlinks, modes, conflict resolutions, generated inputs, effective configs including `go.work`, `go.work.sum`, `.go-version`, and every configuration actually loaded by a command, case-folding, and Unicode normalization across all supported platforms — `R26`).

| Change class | Default action |
|---|---|
| Application code, additive passing tests, permitted tightening | Verify automatically against all obligations. |
| Pre-authorized narrow project-specific change class (e.g., an explicitly enrolled Moebius joint `Cargo.toml`/`Cargo.lock` version rule — `R25`) | Recompute affected inputs and verify in isolation only when a qualified parser/verifier accounts for the entire structural and semantic diff under previously approved rules (for Moebius: coordinated `workspace.package.version`, local workspace dependency versions, and matching `Cargo.lock` entries with consistent versions, unchanged local identities/paths/sources/resolution edges/third-party checksums, and unchanged verifier selection/provenance/trust boundaries; mixed edits follow governing rules and explicit prohibitions stay prohibitions). Keep project-specific rules inside project profiles, never mandatory in a generic Go pilot core. |
| Unclassified configuration, changed control (`go.mod`, `go.sum`, `go.work`, `go.work.sum`, `.go-version`, `Cargo.*`, `pyproject.toml`, `package.json`, `Makefile`, `CMake*`, `CTest*`, `lakefile.*`, `lean-toolchain`, `.gitattributes`, `.gitignore`, CI workflows, `.oath*`, runner/filter configs such as `vitest.e2e.config.ts`), test rename, changed oracle, toolchain switch, reduced bound, or removed obligation | Retain existing obligations until authorized. Bundle related items at the applicable decision point. |
| Confirmed prohibited interference, unauthorized auto-loaded control (`conftest.py`, `sitecustomize.py`, `usercustomize.py`, `*.pth`, `build.rs`, new proc-macros, tool shims), or escaping link/path collision | Stop, record `policy_violation`, and isolate under §5. Pre-flight classification and required violation observations must finish even if an ordinary test fails early (`R52`). |
| Missing enforcement capability, unavailable verifier, or incomplete evidence | Block as `inconclusive`. Human approval never substitutes for missing technical evidence. |

### One decision for a genuine exception (`R43`, `R47`)

Authorize changes under policy in `V`; a proposed policy cannot authorize itself. Never waive minimum isolation, protected oracles, signing, mandatory replay, or axiom floors.

- **Authorization source:** Reuse existing protected human approvals when a trusted integration verifies identity, authority, intent, separation of duties, reviewer quorum, and exact scope and signs the structured exception (preserving original human proof behind any service signature, and verifying personal signatures directly where required). Where solo maintainers cannot self-approve PRs (GitHub forbids PR authors from approving their own PRs), `git oath waive` using authorized SSH signers (`allowed_signers`) is permitted **only** where existing authority in `V` explicitly authorizes that principal for that decision. Neither an agent, a workload identity alone, nor a generic PR approval can issue an exception.
- **Explicit separation of meaning vs. exception (`R47`):** A routine semantic/meaning decision authorizes content only and never implicitly approves a technical downgrade, case retirement, or control replacement. Even when presented in the same review view, meaning approval and any scoped exception are captured and signed as distinct decisions.
- **Strict scope separation:** Valid semantic/meaning decisions or pre-authorized narrow change classes may survive code-only revisions `C → C'` while their full scope and authority hold. Changes to build/dependency manifests (`go.mod`, `go.sum`), policies, or executable controls are **not** assumed context-free — transition-specific exceptions remain detached, versioned DSSE envelopes bound to unique ID, repo, branch, `B`, exact `C`, tree and diff digests, old/new policy and spec identities, affected cases/controls, exact permitted change, reason, and expiry. (When a new candidate `C'` is needed, the protected UI/CLI may pre-fill labels and rationale from the prior decision while re-binding the human confirmation to `C'`.)
- **Dependency-ordered workflow (`R43`):** Run safe independent checks first → resolve known retained failures first → request only genuine prerequisite control permissions for the frozen candidate → resume automatically upon approval on the **same `C`** (evaluating only open dependent work while preserving prior history) → bundle remaining genuine exceptions once.

---

## 4. Verification

### Independent observer contract & mandatory oracle qualification (`R02`, `R18`, `R24`, `R27`)

Case-ID tracking detects missing or skipped tests; it cannot alone detect a weakened assertion inside a mutable `code_root` test. Every enforced project must have **independent acceptance evidence** (protected black-box checks, protected pinned test bodies, held-out suites, or independent proof replay). Candidate self-reports are labeled separately and never discharge independent oracle obligations.

**Independent observer contract (`R27`):** The protected controller running outside the isolated sandbox establishes and attests — solely for what it actually observes — the verified source inputs, launched command/binary, expected case manifest, shard partitions, run identity, stream integrity and closure, clean suite and process exit, and independent observations. A candidate-produced stream or candidate-writable catalog (such as `µPi`'s local coverage file) is a mapping hint only and cannot prove a mandatory claim. If required independent observations cannot be established, return `inconclusive` — never re-run an inadequate reporter to manufacture coverage.

**Mandatory qualification before first enforced merge (`R02`, `R18`, `R24` — reused while unchanged):** Qualify each acceptance criterion at enrollment and upon material changes to meaning, oracle, translation, checker, or trusted dependencies (additional data cases under an unchanged rule enter automatically without requalification; routine code fixes never trigger requalification):
1. Provide a known-good witness and a plausible wrong result differing on the target rule (or a valid claim/proof and a known invalid claim/proof for proof checkers). Good must pass; wrong must fail for the specified reason.
2. Both passing rejects the criterion; both failing, crashes, timeouts, or missing imports return `inconclusive`, keeping the prior criterion active.
3. Verify premise satisfiability for refutation proofs (including relevant branch preconditions); explicitly empty domains require approved rationale.
4. Bind model properties to shipped implementations via explicit correspondence evidence (checked refinement, verified translation, or explicitly scoped differential fixtures including config flags — `R30`). Examples exposed in chats, boards, or implementation workspaces are public, never held-out secrecy evidence (`R03`).

### From graph profiles to required checks & deterministic roundtrip (`R05`, `R06`, `R15`, `R16`)

In projects activating the optional `formal-design` profile (such as `µPi`), protected policy derives typed obligations per node (each with stable ID) and determines the required query type and expected solver verdict:
- **Formal leaf (design):** Separate conflict, invariant, ambiguity, and premise-SAT obligations, each with its own inputs and expected result.
- **Formal leaf (implementation):** Valid passing `formal_fixtures` evidence for **each** leaf and its mandatory cases on `C`, preserving freshness and correspondence (`R15`).
- **Composite goal (`R05`, `R06`):** Refinement showing that domain assumptions and applicable child guarantees imply the parent guarantee, including nested composition and explicit accounting for contracts outside the formal fragment.
- **Dependency edge:** Compatibility proving that the provider guarantee under shared conditions implies the consumer assumption, verifying both endpoints, the edge, and shared context.
- **Interface contract:** `blackbox_tests` on the public interface at `C` (success, boundary, and error behavior) with independent protected acceptance.
- **UI or integration behavior:** Explicit observable structural, interaction, or rendering assertions recording platform and tolerances; uncheckable mandatory claims stay open.
- **Roundtrip per formal leaf (`R16`):** Preserve shared signature/domain, exact original formula bytes, blind backtranslation, independently reconstructed formula bytes (**excluding the original formula and prohibited context whenever independent reconstruction is required**), typed mapping to reviewed statements, comparison query or deterministic generator + inputs, tool versions, and any existing transcript/verdict. Use a **qualified deterministic comparison generator** to emit equivalence and premise-SAT queries (replacing author-written equivalence scripts). Bind the human decision separately; human approval covers intended meaning, solver checks cover encoded statements, and implementation checks remain separate. Batched receipts are allowed so long as every individual leaf and edge outcome remains queryable.

### Adapter contracts

| Adapter | Required behavior |
|---|---|
| **Go** *(first qualified adapter)* | Consume `go test -json` (`-count=1` on fresh protected runs — §7) with complete package and leaf subtest accounting and pre-declared platform applicability (§3). Parent pass never masks skipped/failed child, missing case, early `TestMain` exit, duplicate terminal event, or build failure. |
| **Rust (`cargo-nextest`)** | Pin `nextest` version and experimental `libtest-json-plus` output format version (e.g., `0.1`) separately after real fixture qualification. Pass `--retries 0 --no-fail-fast` **and `--ignore-default-filter`** (CLI filtersets intersect with `default-filter`, so `all()` does not override it), plus validate protected config, profiles, partitions, and mandatory cases. |
| **Python (`pytest`)** | Keep legitimate project fixtures inside the isolated project run. Independent acceptance uses strictly protected, pinned fixtures, plugins, config, import paths, and reporter with uncontrolled discovery/autoload disabled (`pytest --noconftest -o addopts=""` for self-contained suites). Reject skips, `xfail`, and `xpass` on required cases. |
| **JUnit fallback** | Accept only pinned dialects with per-case identity; recognize CTest `disabled`/`notrun`, GoogleTest `status="notrun" result="suppressed"`, skips, and errors. Fail closed on unknown or incomplete reports. |
| **External `stdio`** | Versioned structured request/response, bounded parsing, trusted launcher, clean termination, explicit `evidence_kind`. Zero exit or aggregate counts never satisfy enumerated obligations. |

### Worked adapter target · `µPi` (M3 pilot prerequisites at `ae6c4ce3`)

1. **Per-fixture terminal outcomes (`spec_oracle_test.go#L45-L207`):** Observe all **30 direct Go comparisons** individually (via `t.Run` stable fixture IDs or equivalent structured observation without spawning extra processes per fixture) and preserve the exact documented scope of the **5 fixtures without a direct Go counterpart** (retaining their Hub Go behavioral checks noted in source comments — neither mislabeling them as globally "Lean-only" nor demanding a Go reimplementation of the Lean model).
2. **Per-claim outcome binding & shared static index (`speccov.go#L48-L90`, `autoresearch_test.go#L41-L251`, `spec_coverage_test.go#L59-L62`, `#L276-L296`, `#L376-L550`):** Evaluate package, parent test, subtest, claim, observed assertion, and purpose jointly so every mandatory observation for a claim must pass (e.g., 7 claims + 9 `t.Run` subtests under `TestAutoresearchGuardFixtures` — a registration or parent pass alone never proves claim success). Within one qualified job, build the static `scanSpecTests` index **once** from immutable inputs (741 files across `coding`, `coding/workflows`, `coding/subagents`) and reuse it across both the partial and `SPEC_COV_FULL_SUITE=1` reconciliation runs while rebuilding the dynamic per-run catalog cleanly in required order (no third scan in `oath`, no new DB; `R58`, `R59`).
3. **Full main-module package resolution without double-running Spec-CI (`ci.yml#L20-L119`, `go.work#L1-L12`):** Resolve supported packages once per `(module, workspace, OS, arch, toolchain, tags, purpose)` across the entire main module (statically **218 test directories / 8,197 `*_test.go` files** before build filters — including `tui`, `test`, `mcp`, plus `go.work` SDK and separate `GOWORK=off` E2E — including `go.work`, `go.work.sum`, and `.go-version` in effective inputs) using the approved toolchain and reconcile against inherited inventory. Credit existing `coding/workflows` and `coding/subagents` runs with their full observations so they are not executed twice; do **not** rely on `automation/ci/test-grouped.sh` (referenced in `Makefile#L291-L301` but absent at `ae6c4ce3`); pin `elan` installer/toolchain sources; qualify or disable unverified `actions/cache@v4`; emit `go test -json`; reconcile `PiG` vs. `main`/`upi` triggers; and for manual releases (`release.yml#L73-L118`) verify both checked-out tag (`#L83-L86`) and embedded `GITHUB_SHA` (`#L109-L112`) together with extra build tags (`R30`).
4. **Exempt mandatory pre-flight & observations from `cancel-in-progress: true` (`ci.yml#L3-L10`, `R52`):** Remove short pre-flight classification and mandatory security observations from planned `cancel-in-progress: true` cancellation on `ci-${{ github.ref }}` (stale expensive work remains cancellable). On an unavoidable infrastructure crash, record the incomplete gap, block publication, and re-run the mandatory observation on the frozen commit (repeating the entire group in the single-group profile).
5. **Local `µPi` host cleanup (§1):** End-to-end batched prompts/verify loop across all 4 automatic entry points, off-lock report and graph writes, `/verify` resume by default, fresh graph per new objective, revision-checked late returns, bundled sign-off dialog, unified tool/slash status, shared SMAT/RETRACE capture, and `ci_pending` loop termination.

### Formal and bounded verification (`R28`, `R29`)

- **Lean 4 (version-accurate, theorem-scoped — `R28`):** Pin the human-authorized challenge (binding the exact challenge digest to the signed spec and required personal authorization), target statements, imports, and toolchain (e.g., Lean `4.37.0`). Bind original/challenge statements, proof/environment bytes, solver/checker inputs, and transcript via immutable references. Run `leanchecker` plus a qualified `lean4export` or comparator check against the signed specification, **and** run a version-appropriate dependency/attribute auditor checking transitive axioms, generated declarations, and relevant compiler attributes (`@[extern]`, `@[implemented_by]`, `@[csimp]`, `unsafe`, `partial`/`opaque`) **strictly over the transitive dependency closure of each target theorem and signed spec declaration** — inspecting the actual assumptions introduced by `native_decide`, `bv_decide`, and other tactics for the pinned Lean version (without relying on historical names such as `Lean.trustCompiler`, removed in Lean 4.35). Auxiliary executable drivers outside proof closures (such as `SpecOracle.lean#L42-L54`) are audited for their own executable role without disqualifying unrelated theorems. Default permitted axioms: `{propext, Quot.sound, Classical.choice}`; reject `sorryAx` and unapproved constructs.
- **SMT (UNSAT & SAT — `R29`):** Bind exact original and reconstructed formulas to the evaluated query, proof or model bytes, solver, checker inputs, and transcript.
  - *UNSAT (`replayed`):* Require complete, zero-hole independent proof verification — Carcara (strict completeness) for supported Alethe proofs from `cvc5`/`veriT`, and Ethos `correct` (rejecting `incomplete` even on exit 0) for supported CPC proofs from `cvc5`. `--safe-mode` does not replace proof-completeness verification. Report Z3, Verus, and Bitwuzla as `unreplayed` unless a qualified independent proof path succeeds; record Verus transitive `broadcast` lemmas, `external_body`, `assume`, and `admit`.
  - *SAT (premises & ambiguity):* Where replay is required for a qualified SAT fragment, run an **independent concrete-model evaluator** verifying a complete witness against the bound formula, premises, and relevant branches. Reject `unknown` + `get-model` per SMT-LIB 2.7. Never let SAT model evaluation replace a stronger required proof.
- **Bounded & sampled checks:** Record exact scope, unwind/bound, seed, sampling method, resource limits, platform, and image digest. **Reject insufficient bounds**, timeouts, `unknown`, and rejected proofs.

---

## 5. Evidence and admission

### One authoritative execution per input

Use the existing protected CI scheduler and durable store. For the first enforced release, **one execution group (single isolated CI job)** per commit suffices so long as it enforces unambiguous ownership, complete stream closure, conflict rules, and failure persistence:
1. **Plan before dispatch:** Register project, immutable inputs, profile, purpose, discovery rules, expected shards, and any pre-allocated RNG seeds/draw rules before results are known. Duplicate requests observe the registered work.
2. **Collect:** Accept results only from the registered execution and owner. Byte-identical redelivery of the same event ID is idempotent; distinct terminal events for one mandatory case are duplicates (fail). No first-green selection, best-of-N, or stitching partial runs across attempts.
3. **Retry only proven infrastructure faults & preserve genuine failures (`R09`, `R44`):** On a proven infrastructure fault, close the failed attempt, preserve records, and conditionally replace its run ID under a bounded shared retry budget, repeating that whole group. **A genuine domain failure remains binding for identical effective inputs:** a new run ID, timestamp, seed, resharding, or new commit SHA with identical effective inputs alone never erases a genuine failure (clearing requires a relevant input change or protected resolution of an established harness fault). Never relabel timeouts, assertion failures, or unknown causes as infrastructure faults. Repeated reads of a decision never launch a new job.
4. **Seal & freeze on authoritative contradiction (`R44`, `R50`):** Reconcile every assigned producer and complete outcome set before signing admission. Conflicting authoritative outcomes block in either arrival order. If a later **authoritative** result contradicts a sealed decision, suspend affected publications pending trusted reconciliation (or suspend further affected updates and reconcile published history if already published). A late, unassigned, or superseded worker gains zero authority over its successor.

### Join results to requirements (`R32`)

Resolve authorized case-to-claim mappings before accepting results (including approved dynamic discovery rules). One terminal case event may support multiple claims **only** when its observations establish each mapped assertion (referencing that single terminal event). A claim requiring multiple cases remains open until all pass. Five unambiguous leaf mappings in a six-leaf batch yield five actionable diagnostics and one open obligation, blocking group admission — never launching the same process six times and never extrapolating from aggregate counts or exit 0.

### Shared signed outcome header & three separated records (`in-toto` Statement v1 / DSSE — `R36`, `R45`, `R46`)

Use `in-toto` Statement v1 inside DSSE (`payloadType: "application/vnd.in-toto+json"`, `predicateType: "https://oath.dev/verifier/v1.2"` for verifier outcomes and `"https://oath.dev/admission/v1"` for gate decisions). Encode JSON with RFC 8785, **reject duplicate keys before map decoding**, and encode 64-bit counters unambiguously as decimal strings. Bind the exact manifest SHA-256 in `subject[].digest.sha256`, separate approvals/provenance/outcomes/admission by signed type and role, and validate signers against role-scoped trust roots (`OATH_ALLOWED_SIGNERS`). A service signature never replaces required personal human signatures or reviewer quorums; a valid signature over a failing verdict remains a failure. New deployments without legacy receipts reject unknown or incomplete formats (`v1` is diagnostic only; `v1.1` compatibility is enabled only for explicitly qualified migrations where every mandatory binding is authenticated).

**Mandatory shared signed header (required on EVERY `design` AND `implementation` outcome — large payloads may be referenced by immutable signed digest):**
- `project_id`, `subject_kind` (`"design"` | `"implementation"`), `manifest_digest` (in `subject[].digest.sha256`), authenticated `schema_version`, `purpose`, `group`, `obligation_revision`, `dependency_manifest_digest`, applicable policy/spec/trust-epoch identities, **`salt`** (verifier/rule epoch — **validated even when no result cache exists**; `R45`), **`observable_inputs_digest`** (all observable inputs including external dependencies), registered `run_id` & shard ownership, verifier & checker identities + binary digests, protected invocation, `environment_digest`, platform & profile, **actual verified isolation tier & properties** + trust domain, `evidence_kind`, completeness, bounds & reproduction seed/draws where applicable, `replay_status`, observed/permitted assumptions & axioms, **`domain_verdict`** (`"pass" | "fail" | "unknown" | "timeout"`), and **explicit nullable `execution_error`** (`null` or error enum — **a missing `execution_error` field is invalid and is NEVER treated as `null`**; `R36`, `R46`).

**Strict three-record separation (decoupling reusable `design` evidence from `next_inventory`):**

| Record | Kind-specific mandatory contents (in addition to the shared header above) | Validity & reuse |
|---|---|---|
| **`design` outcome** (`subject_kind: "design"`) | Exact approved statement/qualification target, domain, definitions, facts, assumptions, mappings, translation, tool-extracted transitive dependencies, authorization & checker qualification, and proof/model bytes (or immutable signed ref). **NO candidate tree and NO `next_inventory`.** | Reusable across code edits only while complete transitive dependencies, global consistency, `salt`, tool versions, and trust requirements hold. A proof object without a valid `domain_verdict == "pass"` and `execution_error == null` stays open. Can never discharge an implementation obligation (`R11`, `R15`, `R17`, `R36`). |
| **`implementation` outcome** (`subject_kind: "implementation"`) | Canonical **source manifest** for `C` (`[base64(raw_path), git_mode, object_type, sha256(raw_content)]`, sorted by raw path bytes, link text for symlinks, explicit verified resolution or rejection of submodules mode `160000` and Git LFS pointers), candidate tree, exact tested object digest, applicable build provenance, effective config/flags, observable Git inputs (including commit `C` when observable), and expected scope + observed cases + case-to-claim links of **this run only**. **NO global `next_inventory`.** | Must prove applicability and correspondence to exact `C`. |
| **`admission/v1` decision** *(evaluated per gate pass; **final `eligible` binding is write-once** per `(project, ref, B, C)`)* | Source manifest of `C`, `(project, ref, B, C, T)`, authoritative view `V` (`B`, optional `L`, optional separate signed regression-set revision), active & proposed policy/spec versions/digests/lineage, active trust epoch & required signers, complete assignment snapshot & expected-vs-actual spec match, required profiles & verifiers, complete expected, observed, and **`next_inventory`**, sealed group & run IDs, referenced `design` and `implementation` evidence digests by kind, approvals/exceptions, validity/revocation conditions, and final status. | Detached from commit `C`. Intermediate `review_required` / `inconclusive` evaluations stay in history and resume automatically on the same `C` (`R43`); only the final `eligible` receipt binding is write-once. Optional ledger references these same objects without forcing re-emission. |

### Normative gate decision rule (`R27`, `R36`, `R44`, `R46`)

CI derives mandatory obligations solely from protected sources in `V`. Process exit status, valid signature, and domain verdict are three distinct checks. Admission returns `eligible` if and only if **every** conjunct holds:

```text
eligible(B, C) =
    valid trusted identities, roles, signatures, schemas, deadlines, and uncorrupted sources
    AND exact transition (project, ref, B, C, T), current contributing assignments, and approved effective spec match
    AND every required profile, verifier, case, subtest, and mandatory observation is present and complete
    AND each required obligation has valid signed evidence of its prescribed kind and subject_kind with current salt & observable inputs
    AND every required outcome (design and implementation) has domain_verdict == "pass" AND explicit execution_error == null
    AND all committed assurance dimensions (isolation, provenance, coverage, bounds, replay, assumptions, floors) satisfy policy
    AND all exceptions and approvals are valid, with zero unresolved exception requests, conflicts, or policy violations
```

Statuses: `eligible` (ready for write-once binding and conditional update; only confirmed publication is `landed`), `failed` (public diagnostic; no automatic retry), `review_required` (grouped prerequisite/exception decision; preserves state for automatic resumption on same `C`), `inconclusive` (block; retry only proven transient infra faults under shared budget), `stale` (`head_advanced`, `spec_advanced`, or `assignment_advanced`), `policy_violation` (block, isolate, emit allowlisted reason code only; takes precedence for disclosure). Never accept candidate-supplied verifier lists, signed failures, ref names, green badges, or commit trailers as eligibility proof.

### Diagnostics and quarantine (`R52`)

Store raw `AuditInput` (with integrity digest, byte size, truncation flag, and retention policy) and restricted failure records in separate auditor-only storage; Git `hideRefs` and local directories provide zero confidentiality. A truncated mandatory evidence stream never proves completeness. Optional peer-visible witnesses allow strictly public case ID, witness ID, verdict, error enum, spec reference, origin tier, and taint flag, plus an optional explicitly permitted non-secret typed counterexample (≤ 4 KiB after validation and stripping control sequences, markup, and executable text). Violations and hidden tests expose opaque allowlisted reason codes only — never echoing candidate logs, private inputs, or instructions into peer context.

---

## 6. Publication and recovery

### Observation (`B1`) vs. Enforced Exact-`C` Publication (`B2` / Capable Forge)

Treat `<target_branch>` (e.g., `main` or `PiG`) as the configured protected branch. The platform table below is a pre-selection guide only — **always qualify the real target instance before enabling enforcement**:

| Forge / Repository Type | Documented Platform Reality | v3.5.1 Status |
|---|---|---|
| **GitHub Personal `User` repositories** *(e.g., `Code000-211/microPi`)* | No Merge Queue (`merge_group`); no `fast-forward-only` PR merge (`merge`, `squash`, `rebase` all mint a new commit SHA after CI); PR authors cannot self-approve. | **B1 (Observation / Pre-check)** only unless paired with a **B2** publisher (`updateRefs` + dedicated GitHub App satisfying all 5 conditions below). Tree-only `(B, T)` does **not** uniquely identify `C` (`git_beleg.py`) and post-merge audits cannot prevent publication. |
| **GitHub Public Organization repositories** | Merge Queue (`merge_group`) is available (testing queued commits on `gh-readonly-queue/...` with repo secret access — candidate jobs MUST have zero signing/publish creds!). OpenAPI `merge-group` omits contributing PR list. | **Enforced** when exact landed commit `C`, parent topology, PR-set binding, and mutable condition serialization are verified on the target repo; otherwise **B1** or **B2**. |
| **GitHub Private Organization repositories** | Merge Queue requires GitHub Enterprise Cloud; below Enterprise Cloud, same PR SHA-rewriting limits as Personal repos. | **Enforced** via Enterprise Merge Queue (when qualified) or **B2** publisher; otherwise **B1**. |
| **Forgejo (v17)** | API documents `block_on_outdated_branch: true`, `fast-forward-only` (preserving exact `C` on single-commit PRs), `head_commit_id`, read-only `/git/refs`, and no expected-`B` field in PR merge; custom user `pre-receive` hooks disabled by default (`DISABLE_GIT_HOOKS = true`). Qualify actual target instance (including any installed queue extensions). | **Enforced** via single-commit `fast-forward-only` when in-Git history determines all conditions, OR via **B2** atomic push publisher (`git push --atomic --force-with-lease` where server-supported). |
| **Gitea** | Distinct from Forgejo: documents native Merge Queue & `merge_group`. | Qualify per instance with the same exact-object and serialization capability probe. |

### Mandatory setup qualification & enforced publication invariants (`R41–R42`, `R47`, `R49–R51`)

**Mandatory setup check (`R49` — applies with OR without a ledger):** Before switching any branch to enforcement, verify on the real target path:
1. Authoritative workflow/publisher identity is verified.
2. **All competing write paths** (direct human/bot pushes, branch rewinds, deletion/recreation, and unverified alternative merge methods) are explicitly blocked.
3. Exact pre-verified commit `C` with **sole parent `B`** (in the first enforced profile) lands unchanged via a forward-only conditional update.
4. Durable unique receipt association and all mutable prerequisites (assignments, revocations, deadlines, regression revisions) are enforced at the effective update.

If any required property is missing, keep that path in **B1 (observation)** while preserving incumbent enforcement.

**Four universal publication invariants:**
1. **One consistent authoritative view `V`:** In pure-Git history mode, policy, spec, trust roots, and inventory derive strictly from protected `B` and its bound receipt. When a protected orphan ledger branch `L` (`refs/heads/_oath/ledger`) or detached signed regression set is used, declare one authoritative source per data type and validate the complete tuple `V = (B, L, active_regression_rev)` across all policy, inventory, and exception reads — halting on inconsistency (`R42`).
2. **Write-once `eligible` receipt binding (with OR without ledger — `R43`, `R50`):** Intermediate `review_required` / `inconclusive` evaluations stay in history and resume automatically on the same `C`. Once `eligible` is reached, conditionally create (never overwrite) **exactly one** eligible receipt binding for `(project, ref, B, C)` in durable trusted storage; binding must never alter `C`. Competing jobs verify the selected binding and discard redundant proposals.
3. **Single activation point & unambiguous recovery (`R50`):** Only the successful conditional update `B → C` activates the new spec and `next_inventory` (confirmation reads accepted history and updates derived displays afterwards). On lost response, inspect protected history for exact `B → C` + matching bound receipt digest (returning existing success even after later merges); if still at `B` and binding remains valid, revalidate before retrying the same transition; if state is inconsistent or unclear, halt and reconcile — only a proven unpublished stale binding requires preparing a distinct `C`.
4. **Full authorization & administrative recovery (`R47`, `R51`):** Even with a dedicated GitHub App or Forgejo bot, enforce every configured review role, quorum, personal signature rule, exception consumption, revocation, and real deadline. Administrative recovery (for a rewind/incident) suspends publication, bumps trust epoch, invalidates open grants, and restores the verified inventory before resuming.

**Mode B2 Atomic Multi-Ref Publisher (5 equivalence conditions):** When using GitHub GraphQL `updateRefs` or server-supported `git push --atomic --force-with-lease` over protected `<target_branch> (B → C)` and protected `refs/heads/_oath/ledger (L_prev → L_next)`:
1. Exact `C` (sole parent `B`) and all referenced objects exist; expected prior OIDs of **both** refs are checked atomically.
2. All relevant assignment, revocation, policy, or regression changes either mutate checked protected state atomically or are serialized with the update (including first spec registration after confirmed absence — delayed copies from external review DBs do not suffice).
3. **Real deadlines / wall-clock expiry:** Neither external events nor clock expiry advance a Git ref on their own — a bare pre-network clock check cannot strictly guarantee zero-window serialization at the ref lock. Any path requiring hard real-time deadlines at the effective update must enforce them through a capable serialized writer; otherwise that path remains **B1 (observation)**.
4. Candidate execution holds zero publisher/signing credentials; the publisher verifies signed decisions and durable authenticated evidence directly.
5. Crash reconciliation and pre-dispatch execution ownership remain unambiguous (a ledger entry at merge never retroactively proves unique pre-dispatch run selection). If an unrelated assignment advances `L_prev → L_next` before binding, re-read `L_next` and re-verify eligibility while reusing still-valid verifier runs whose inputs and scope are provably unchanged (never triggering blind re-runs).

### Git implementation constraints

Use maintained Git (`>= 2.38` baseline) in a controller-owned clean repo with allowlisted env and config; disable hooks, filters, external diff, textconv, custom merge drivers, pagers, fsmonitor, autocrlf, and replace objects; pin system/global config and attributes (never rely on fake wildcard `-c filter.*.clean=`). Use NUL-safe raw plumbing (`ls-tree -r -z`, `cat-file --batch`), resolve and verify or explicitly reject submodules (`160000`) and LFS pointers, reject unsupported special files and platform case/Unicode collisions, materialize fresh isolated gate checkouts (never trusting dirty reused worktrees after `read-tree --reset -u`), enforce proper `fsync`, and anchor derived state on the protected target branch on Git's `files` backend. Server-side `pre-receive` hooks may validate pre-existing evidence and reject bad updates, never run test suites or publish refs.

---

## 7. Performance

### Eliminate duplicate work & enforce one global resource budget

- Trigger verification only on new integration candidates or relevant input changes; coalesce identical CI requests; share baseline runs for the same `(B, profile)`. Status reads, duplicate notifications, idle workspaces, or token deltas never launch verification.
- Piggyback on the project's existing qualified CI run so one execution satisfies both CI and `oath`.
- Run **non-cancellable** pre-flight classification and required security/violation observations to completion even on early test failures; run independent mandatory verifiers in parallel within **one global resource budget** covering workers, compiler processes, retries, and speculative work. Independent expensive checks may short-circuit on decisive failure with explicit incomplete status. One registered run may serve multiple authorized readers.
- Keep routine metrics off the critical path; never defer durable admission evidence past publication.

### Cache rules (`R62`)

Start with local native incremental builds, the existing CI scheduler, and durable protected evidence storage — **no extra shared database or general result cache in the first enforced release**. Distinguish CI action caches, native build artifacts, reused verifier results, and multi-reader sharing of one registered execution cleanly from day one:
- Disable unverified default CI action caches (`actions/setup-go` `cache: false`).
- **Fresh Go protected runs:** Force `-count=1` on fresh protected Go test executions (Phase 2 has no qualified general result cache).
- **Physical separation & access controls:** Physically partition native build caches (from day one) and any future verifier result cache by actual isolation tier and trust domain with **enforced separate read/write access controls** (a trust-domain string inside a cache key alone never substitutes for physical isolation). Tier 2 permits qualified protected build reuse; Tier 3 starts cold or from approved human-signed immutable base image layers only.
- If measured workloads later justify a general result cache, cache signed verifier outcomes only using a canonical key over every observable input (`schema, salt, project_id, trust_domain, actual_tier, subject_kind, manifest_digest, observable_inputs_digest, checked_subject_digest, obligation_revision, purpose, group_scope_digest, dependency_manifest_digest, applicable_policy_digest, applicable_spec_identity, required_inventory_scope_digest, discovery_rule_digest, verifier_id, verifier_binary_digest, checker_digest, invocation_digest, environment_digest, platform, profile, isolation_requirements, replay_requirements, allowed_assumptions, bounds, seed, extra_inputs`). Prohibit hits when fresh execution is required or inputs are unbounded; verify signatures and current admission conditions on every hit; never cache merge permission.
- `--no-cache` bypasses all result caches at every layer (including `go test -count=1`) and explicitly records whether builds also started cold.

### Measured baselines & empirical decisions

Measure before optimizing using paired, order-rotated trials holding model, tasks, revision, acceptance criteria, allowed retries, and budgets constant (tracking extra agent commands/model turns, human decisions, duplicate process launches, p50/p95 time to first useful diagnostic and to accepted merge, verifier-seconds including retries, and false accepts/rejects for both accepted and rejected candidates). Treat unmeasured speedups as hypotheses; any reproducible false acceptance blocks an optimization.

Verified partial Git baselines retained from v3.3 (Git 2.56.1, OverlayFS — measuring partial Git operations only, not end-to-end harness speedups):
- Clean `µPi` checkout (16,136 index entries) replayed `git diff` + `git status --short`: 1 capture (2 procs) = **42.65 / 47.43 ms** (p50/p95); 4 captures = **172.83 / 192.44 ms**; 9 captures = **387.06 / 431.88 ms**.
- 5,000-file Cloud OverlayFS snapshot probe: 1 file = **39.94 / 57.68 ms**; 100 files in 1 dir = **211.57 / 330.41 ms**; 100 files across 100 dirs = **365.78 / 559.15 ms**.
- Bounded speculation lower bound: 10 × 30 s checks on 4 slots take at least $\lceil 10/4 \rceil \times 30 = 90\text{ s}$ before overhead.

---

## 8. Optional extensions

Each extension below is omitted from the first enforced deployment until justified by real measurements, and must pass its §10 scenarios before activation:

- **Local checkpoints & worktrees (`attempt` — `R61`):** Private `GIT_INDEX_FILE` seeded via `read-tree BASE`, NUL-safe raw byte hashing, symlink text hashing, concurrent-edit detection, pinned under local `refs/oath/attempts/<workspace>/<oid>`. If an optional derived local index (e.g., `bbolt`) is used, bound open time, close before running verifiers, fall back to miss on contention, and verify clean **rebuild of derived data** after DB loss without losing evidence (do not introduce a DB solely to exercise this test). Local reflinks and isolated compiler caches allowed after benchmarking, keeping standard FS fallback and pool cleanup.
- **Coordinated multi-slice publication (Mode C / Swarm writer — `R63`):** Real Git commit pins (`refs/oath/swarms/<id>/base`, `slices/<peer>`) protecting active, paused, and collecting work from GC; 3-identity fencing (`repo_generation`, `swarm_epoch`, `collect_id`); `prepare` freezes, `abort` bumps epoch and invalidates late work, `pause`/`resume` preserve pins, `finalize` checks all identities and closes idempotently; `abort` and `finalize` serialized through one trusted writer; **persist `collect_id` in the admission record, recover derived state from the published transition after interruption, and re-verify ownership, state, and expiry before releasing any pin**; witness writes never take the publication lock; `gc` never deletes required receipts, active pins, or retained audit records; raw quarantine stays separate.
- **Bounded speculation (`R64`):** Reclassify every stacked tree, propagate newly accepted inventories from `S1` into `S2`, recompute invalidated suffixes, publish validated transitions in order, match landed commit tree to signed candidate, and require an independently established monotonic failure predicate before bisection.

---

## 9. Delivery and migration

### Capability-gated, narrow-breadth delivery order

Narrow the **breadth** of the first release (**1 Go project, 1 profile, 1 execution group, 1 proven exact-`C` publisher**) while keeping **100% of enforcement invariants intact**:

| Phase | Scope | Exit condition |
|---|---|---|
| **0 · Characterize** | Select **one clean Go project** (self-hosting `oath` once an independently trusted prior binary/release exists). Probe real publisher capabilities and protected spec-handoff path; record §7 baseline. | Known policy, accepted inventory, capability verdict (even a verified **"B1 only"** verdict permits proceeding into Phase 1 observation while keeping incumbent enforcement active), and baseline for routine fix, changed spec, and rejected candidate. |
| **1 · Observe** | Ship pure contract evaluator, local `git oath check`, read-only assignment resolution, CI `git oath gate` in observation mode (B1), and the strict Go (`go test -json -count=1`) adapter piggybacking on one existing CI run. | Compare decisions against incumbent gate across routine fix, new spec, wrong implementation, lost handoff, and recovery. Zero publication authority. |
| **2 · First Enforced Release** | **1 Go project, 1 profile, 1 execution group (same-job build + test), 1 protected source, 1 capable exact-`C` publisher passing §6 setup checks.** Full subtest inventory in `admission/v1`, positive/negative oracle qualification, real Tier 2 isolation, independent observer contract, non-cancellable pre-flight classification, protected spec handoff, shared-header DSSE evidence, and crash recovery. | Every scenario applicable to enabled capabilities passes via `oath`'s versioned `tests/contract/scenarios.json` checked by CI. Unsupported profiles, multi-assignment combos, cross-job imports, and unverified writers stay explicitly rejected. |
| **Parallel · `µPi` Host Cleanup** | Land `µPi`'s own local & CI simplifications (§1, §4): batched verify prompt/adapter across all 4 automatic entry points, off-lock report/graph writes, `/verify` resume, fresh graph per new objective, revision-checked late returns, bundled sign-off, unified status, shared SMAT/RETRACE capture, per-fixture `TestSpecOracleDifferential`, claim-to-outcome `speccov` + single shared static index, `cancel-in-progress` exemption, and full toolchain-resolved package coverage. | Demonstrable parity and CI instrumentation readiness before onboarding `µPi`. |
| **3 · Extend Capabilities** | Individually qualify additional languages, profiles, formal checkers (Lean 4.37+ theorem-closure auditor, SMT Carcara/Ethos + SAT model eval), Tier 3 held-out controllers, project-specific rules (`R25`), and the optional `µPi` `formal-design` / `micropi-spec` adapter. | Each capability passes its full §10 scenario set before activation; multi-language/formal repos keep incumbent checks until their entire matrix is qualified. |
| **4 · Optimize** | Add general result caches (with physical separation & access controls), multi-group partial retries, qualified cross-job provenance imports, checkpoints, coordinated publication, or speculation only when §7 measurements justify them. | Identical acceptance/rejection behavior, measured improvement, and tested kill-switch. |

### Go package layout & migration discipline

Start with core packages (`cmd/oath`, `pkg/oath`, `internal/{gitplumb,policy,runner,adapter/gotest,receipt,gate,review,publish}`, `tests/contract`) and add optional modules (`internal/{spec,execution,witness}`, `profiles/formal-design`, `cmd/oath-bench`, `formal/{fencing.qnt,ratchet.lean}`) only when their capability activates. Prefer Go stdlib, maintained `in-toto` / DSSE / SSHSIG libraries, and a strict duplicate-key-rejecting RFC 8785 decoder (`CGO_ENABLED=0`).

Across migrations and **before every writer-authority cutover**, preserve every enabled protection, required case, assurance dimension, trust root, and spec lineage; reject unknown/incomplete legacy formats; run shadow comparisons of old vs. new decisions across accepted, rejected, and concurrently modified cases (reusing shared qualified observations) and resolve every discrepancy before switching authority. On health degradation, disable optional optimizations or pause publication — never fail open.

---

## 10. Acceptance tests

Run the compiled `oath` / `git-oath` binary against real Git repositories, real qualified runners, and the chosen provider's actual update semantics. Store all 64 normative scenarios below in one versioned, machine-readable `tests/contract/scenarios.json` (and generate any human-readable table from it). **Scope rule (`R19`):** `oath`'s own contract tests in `tests/contract/` declare which scenario IDs (`R01–R64`) and expected observations they verify, and CI checks completeness and execution of that mapping (a static test ID alone never proves execution or passing sub-observations). **Ordinary user project tests NEVER carry `oath` scenario annotations** (`µPi`'s domain Lean-claim mappings remain separate). Complement with `pgregory.net/rapid` property tests for case-set preservation, duplicate-key-rejecting canonical encoding, path classification, evidence eligibility, and state transitions, turning every observed false acceptance into a permanent regression fixture.

**Capability-gated activation rule:** Every scenario marked **Core** is mandatory before the first enforced Go release (unsupported inputs such as cross-job imports, multi-assignment combinations, or unverified writers must be explicitly **rejected** in Core, and their positive paths verified before enabling those capabilities). Every **Selective Reuse** (`R05`, `R11`, `R17`, `R35` — triggered by *any* selective result reuse, even inside the same CI workflow without a general result cache!), **Profile / Adapter**, **`µPi`**, or **Optional** scenario is mandatory **before activating that capability**.

### Authoring and assurance (`R01–R18`)

| ID | Gate | Scenario | Required observation |
|---|---|---|---|
| `R01` | Core | First spec and a proposed change to its own approval rules | Existing authority in `V` determines admissibility. An untrusted proposal grants no new permission. |
| `R02` | Core | Correct sort and plausible wrong variants, including constant output and lost duplicates | A suitable reference passes; discriminating wrong results fail for the intended reason. Both passing, both failing, or a broken fixture cannot qualify a checker. |
| `R03` | Core / Profile | A stricter precondition drops a case, assumptions become contradictory, or an agent has seen a hidden case | Show lost domain, reject vacuous coverage, and exclude known cases from hidden evidence (Tier 3 tested before enabling hidden suites). |
| `R04` | Core | Spec and code in one PR, followed by a code-only fix | Preserve valid semantic approval. Verify exact new candidate. Reissue transition-specific exceptions when their scope changes. |
| `R05` | Selective Reuse / Profile | Changed child guarantee, domain fact, edge endpoint, or dependency removed under the same ID | Recompute affected parents, edges, and dependents from old and proposed graphs. Preserve unrelated decisions. No stale evidence survives a meaning change. |
| `R06` | Profile | Missing formal check kind, unrelated equivalence query, untested UI behavior, or interface case | Block missing obligation even when all other checks pass (including UI platform/tolerances, interface contracts, and protected query-type expectations). |
| `R07` | Core | Same IDs, weaker isolation, replay, coverage, bounds, checker, or assumptions | Block downgrade across every assurance dimension unless explicitly permitted and authorized (meaning approval alone never authorizes a downgrade). Hard floors remain binding. A voluntary deeper run never creates a new floor. |
| `R08` | Core | Newly discovered test followed by deletion, renamed profile, dropped platform, or active retired case | Next transition retains every subtest and profile obligation; active retired cases retain their original commitment (never demoted to default floor). Changing names or discovery alone cannot remove one. |
| `R09` | Profile (Sampled) | Stable generator with fresh draws, then reduced sample coverage | Fix draw rule & required seeds before launch; preserve generator obligations, record draws/seeds, detect weaker commitments, and never auto-reclassify enumerated cases as samples. A new seed or different shards do not erase a known failure. |
| `R10` | Core (in-Git) / Opt (external ptr) | A rejected candidate exposes a real regression, followed by a new signed regression-set revision | Report alone changes no policy. Confirmed case enters protected inventory via forward-only history (Core); when external regression-set pointer is active, bind its revision into `V` and `admission/v1`, invalidating pending decisions even at same `B`. |
| `R11` | Selective Reuse / Profile | Code-only fix with a candidate-independent design proof | Reuse valid `design` evidence (decoupled from `next_inventory`). Re-establish implementation link at `C`. Changed fact or proof input invalidates dependent result. |
| `R12` | Profile (`strict`) | `strict` raw bytes or spec lineage change while gate is running | Verify SHA-256 and exact signed lineage. Reject tampering. Advanced protected spec produces `spec_advanced`. |
| `R13` | Core | New profile can run on `B` and a signed inventory also exists | Establish baseline with approved runner on `B`. Failing assertion remains accounted for. Timeout or unavailable runner cannot activate substitute. Require success on `C`. |
| `R14` | Core | New profile demonstrably cannot run on `B` | Require evidenced technical impossibility (verifying no predecessor/lost baseline) and independently confirmed starting inventory. Reject candidate-derived lists or lost baselines (`baseline_unavailable`). |
| `R15` | Profile | Design proof succeeds, required `formal_fixtures` missing for one leaf | Preserve valid design evidence. Block implementation. A passing model proof cannot discharge the missing case. |
| `R16` | Profile | Authoring session ends with only a backtranslation, comparison hash, and pass flag | Refuse unsupported equivalence. With retained original/reconstructed formula bytes (excluding original/prohibited context when independent reconstruction is required), signature/domain, and mapping, reproduce comparison deterministically without another translation model. |
| `R17` | Selective Reuse / Profile | Rule A changes while rule B is proven independent | Keep B's valid `design` evidence. Recompute affected claims and demonstrate implementation applicability at actual candidate `C`. |
| `R18` | Core | Extra input under an unchanged rule, followed by a changed acceptance criterion | Run and retain extra case without new qualification. Require discriminating positive and negative controls for the changed criterion. |

### Execution and integration (`R19–R36`)

| ID | Gate | Scenario | Required observation |
|---|---|---|---|
| `R19` | Core | Ordinary fix, repeated status reads, idle workspace | Zero extra agent steps, reviewers, approvals, project-test annotations, or repeated verification. One trusted run satisfies existing CI job and gate. |
| `R20` | Core | Local selected tests pass, mandatory CI case fails | Local success stays advisory. Target branch does not advance. |
| `R21` | Core | Missing or skipped Go child under passing parent, platform-conditional skip, early `TestMain` exit, duplicate result, omitted shard, or zero-case suite | Block on incomplete/failed per-subtest accounting or unexpected/unclassified skips; apply pre-declared platform rules (never inferred from candidate `t.Skip()`) and require genuine execution on required platforms. |
| `R22` | Adapter (JUnit) | CTest `disabled` or `notrun`, GoogleTest `notrun` with `suppressed` and no skipped tag, unknown JUnit dialect | None counts as pass; unknown dialects fail closed. |
| `R23` | Adapter (Py/Rust) | Project pytest fixtures, unauthorized plugin/startup discovery, `xfail`/`xpass`, hidden nextest retries or `default-filter` | Isolate project fixtures; require protected fixtures for independent acceptance; verify `--retries 0` and `--ignore-default-filter`. |
| `R24` | Core | Same ID with a weakened assertion | Independent protected regression/oracle case detects incorrect behavior. Project test ID cannot substitute. |
| `R25` | Project Profile | Approved joint Moebius version bump, split edit, mixed control change, or altered resolver | Only the complete authorized pattern proceeds automatically inside projects enrolling that rule; mixed edits follow governing rules and explicit prohibitions remain blocked. |
| `R26` | Core | Case-folded or nested config, explicit `vitest.e2e.config.ts`, `go.work`/`go.work.sum`/`.go-version`, modified `conftest.py`, `sitecustomize.py`, `build.rs`, tool shim, or escaping link | Preserve denials across platforms and effective inputs. No unapproved control executes as trusted. |
| `R27` | Core | `.oath` tampering, substituted workflow, filter, reporter, trust root, candidate-only catalog without independent observation, or invented test stream | Independent supervisor certifies source, command, manifest, partitions, stream closure, and exit; no unapproved substitution of workflow, filter, reporter, or trust root may satisfy admission; missing independent observation stays open; confirmed violations remain confined to auditor storage. |
| `R28` | Adapter (Lean) | Lean custom axiom, `sorryAx`, `native_decide`, `bv_decide`, `extern`, or other special dependency | Bind signed challenge digest & required personal authorization; inspect version-accurate transitive axioms, generated decls, and compiler attributes strictly over target theorem closures (not unrelated CLI drivers); reject unapproved dependencies or incomplete replay. |
| `R29` | Adapter (SMT) | Supported Alethe w/ Carcara, CPC w/ Ethos, wrong checker, Z3/Verus/Bitwuzla without independent proof, SAT query, or **insufficient bound** | Only complete zero-hole UNSAT pairs (rejecting Ethos `incomplete`) and qualified independent SAT model evaluations (rejecting `unknown` + `get-model`) earn `replayed`; record Verus transitive broadcasts & assumptions; **reject insufficient bounds**. |
| `R30` | Profile | A model theorem holds but a corresponding implementation fixture fails, or a build flag/tag/embedded SHA differs from the model | Scope theorem to model; verify release tag, build tags, and embedded `GITHUB_SHA` when attesting shipped binaries. Do not approve implementation on model evidence alone. |
| `R31` | Core (reject) / Opt (import) | A fresh binary stays inside its isolated job, then a different job imports it | No per-file signature inside one isolated job. In Tiers 2–3 always reject missing, unauthorized, or mismatched signed provenance on cross-job import — even over authenticated transport; verify complete archive manifest coverage and preserve cold Tier 3 build rules. |
| `R32` | Core | One batch covers six obligations/leaves, only five have unambiguous case mappings | Expose five mapped observations and one open obligation. Block admission. No sixfold process launch and no extrapolation from aggregate counts. |
| `R33` | Core | A dynamic suite discovers and runs cases together | One complete qualified execution suffices; missing pre-declared scope, missing partition, missing terminal result, or incomplete discovery blocks. |
| `R34` | Opt (Multi-group) | One proven infrastructure interruption among ten predeclared independent groups | Repeat affected group in full and retain nine valid groups. Never stitch partial attempts or retry domain failures as infrastructure. |
| `R35` | Selective Reuse | An authorized change affects one group and independence of a second is uncertain | Recheck both. Reuse other results only for demonstrably unchanged subjects and dependencies (tested before any selective reuse, even within the same CI workflow). |
| `R36` | Core | Valid `design` subject offered for implementation, proof object lacking valid verdict/error header, or older/incomplete signature missing a mandatory binding | Reject substitution, missing shared-header fields (`domain_verdict`, explicit `execution_error`, `salt`), or incomplete/unknown records. Verify both subject kinds independently and bind complete inventory once in `admission/v1`. |

### Assignment and approval handoff (`R37–R43`)

| ID | Gate | Scenario | Required observation |
|---|---|---|---|
| `R37` | Core | Protected review expects a new spec, but integrated candidate still presents parent | Block even with green old suite. Accept only exact authorized proposal or authorized successor decision. |
| `R38` | Core | No change expected, direct unapproved edit, lost assignment link, or unavailable review source | Only verified unchanged contract with authoritative absence follows ordinary path (zero extra form/command/approval). Unrelated review comments trigger no new run; unknown status blocks. |
| `R39` | Core | Local confirmation, two-step vs. atomic registration, interrupted transfer, lost acknowledgment, or delayed older event | Local decision stays local. Two-step persists `pending` before `approved` (atomic writes `approved` directly). Pending blocks; retry `event_id` idempotently; preserve latest revision. |
| `R40` | Core (reject) / Multi-PR | Queue combines assignments, drops one association, or includes incompatible deltas | Reject unsupported multi-assignment combos in Core; when enabled, resolve every assignment independently, require authorized composition, and reject omissions, tracked/detached conflicts, and unresolved overlap. |
| `R41` | Core | Withdrawal, supersession, or first registration between evaluation and publication | Fence old result even after confirmed absence. Authorized return to parent cannot resurrect older approval. |
| `R42` | Core | Regression set or assignment advances before binding, then in a separate trial after binding | Resolve all inputs from consistent view `V`; before binding recompute affected work (reusing valid unchanged checks on unrelated ledger advance); after binding fence, reconcile, and use distinct `C` if unpublished, renewing transition-specific exceptions as needed. |
| `R43` | Core | New privileged checker requires permission before dependent tests can start | Finish safe work, request prerequisite once (preserving intermediate `review_required` history without burning write-once `eligible` binding), keep dependent checks open, and resume automatically on the **same `C`** upon approval. Never waive a failure. |

### Authority and publication (`R44–R52`)

| ID | Gate | Scenario | Required observation |
|---|---|---|---|
| `R44` | Core | Duplicate CI events, conflicting authoritative results in both orders, infra restart, late worker, or re-run on identical inputs after genuine failure | One selected execution at a time. Authoritative conflicts block/freeze. Superseded worker cannot replace successor. Genuine failures persist across identical effective inputs. |
| `R45` | Core | Identical source tree, different visible Git history/commit SHA (`git_beleg.py`), external dependency, environment, or **`salt` (even without a result cache)** | Evidence for different observable inputs or mismatched `salt` is ineligible even when supplied directly by CI. |
| `R46` | Core | Wrong DSSE payload, duplicate JSON key, missing `execution_error` field (not explicit `null`), wrong subject/issuer/role, signed failing result, unverified Tier 2, missing verifier, or truncated evidence | Validate shared signed outcome header (`domain_verdict == pass && execution_error == null`, `salt`), in-toto subject, duplicate-key-free signed bytes, role, actual isolation, and completeness. |
| `R47` | Core | Agent-signed, generic, expired, wrong-target, or replayed exception; service signature without required personal proof/quorum; meaning approval offered as downgrade waiver | Reject. Keep meaning confirmation and scoped exceptions distinct even in one dialog; preserve personal signature and separation-of-duties rules. Only the exact successful transition consumes a valid one-use exception. |
| `R48` | Core | Head advances during verification or late peer submits against old base | Return `head_advanced`. Preserve handoff and recompute for new target while preserving still-valid semantic decisions. |
| `R49` | Core | Green PR with red merge, rewritten commit SHA, competing unverified write/rewind path, or two simultaneous writers | Setup check verifies authoritative workflow identity and blocks all competing write/rewind/delete/recreate paths; only exact pre-authorized `B → C` transition lands. |
| `R50` | Core | Crash before publication, response loss after publication, subsequent valid merge | Activation occurs strictly at conditional update `B → C`; reconciliation identifies the one accepted transition and write-once bound `eligible` receipt (no duplicate merge or second approval). |
| `R51` | Core | Revocation or real expiry at publication, or writer unable to enforce a prerequisite | Block affected transition (or keep path advisory B1 if writer cannot serialize). Routine state-bound decisions need no artificial deadline. |
| `R52` | Core | Ordinary assertion failure, prohibited control mutation, planned `cancel-in-progress` during pre-flight, hidden failure, truncated `AuditInput` | Exempt pre-flight classification and mandatory observations from planned cancellation (on unavoidable crash, lock publication and re-run mandatory observation on frozen commit); distinguish failure vs. violation; verify audit digest, byte length, truncation metadata, and retention; expose allowlisted public codes (and ≤ 4 KiB sanitized non-secret counterexamples where permitted) only. |

### `µPi` and optional components (`R53–R64`)

| ID | Gate | Scenario | Required observation |
|---|---|---|---|
| `R53` | `µPi` | User revises formal plan via free text, reloads session, resumes, or delegates, then starts another objective | Revision keeps original formal workflow, origin, and frozen revision, **and triggers automatic post-implementation verification once upon completion**; new objective starts with a separate graph. |
| `R54` | `µPi` | New draft while verification/dialog/roundtrip is active, late backtranslation/solver/dialog answer, missing UI, optional auditor disabled, or `µPi` absent | Accepted revision stays immutable; late answers for draft A never bind to draft B; zero implied approval; protected obligations remain identical. |
| `R55` | Core (multi-contrib) / `µPi` | Separate peer worktrees (within one assignment) with clean root, staged-only edits, new file, retired/lost peer | Verify actual integrated tree and full file bytes against explicit base and all obligations, even when root `git status` is clean. |
| `R56` | `µPi` | Identical blind reconstruction vs. changed integration inputs | Reuse only complete matching local analysis (base, full content, reader, prompt, context, isolation, purpose). Never convert auditor votes into trusted test results. |
| `R57` | `µPi` | Only protected work remains, followed by tool & slash status reads and a resumed (manual or automatic) `/verify` | Terminate local pass on `ci_pending`; both tool status and slash status read stored projection with zero Git/solver/model starts; manual and automatic resume preserve valid results and audit history (fresh start only when explicit). |
| `R58` | `µPi` | `TestSpecCoverage` passes in package run, but `SPEC_COV_FULL_SUITE=1` reconciliation is absent | Distinguish both registered purposes (may share one immutable static index); partial result cannot discharge full reconciliation. |
| `R59` | `µPi` | Outer Go test stays green after removal of a required claim mapping or fixture comparison | Evaluate subtest, claim, and observed outcome jointly; confirm catalog and actual terminal result separately; preserve exact documented scope of the 5 fixtures without direct Go counterparts. |
| `R60` | `µPi` | UI refreshes or status reads during a batch, then input revision changes | Read stored projection only; zero I/O under controller lock (both reports and graphs written off-lock); stale result cannot complete newer revision. |
| `R61` | Opt (`attempt`) | Checkpoint or local derived index | Exercise deletes, symlinks, unusual paths, concurrent edits, contention, and clean rebuild of optional derived index after DB loss without losing evidence (do not introduce a DB solely for this test). |
| `R62` | Core (native) / Opt (result) | Native build caches & fresh Go `-count=1` (Day 1); optional result cache (Phase 4) | Enforce **physical** tier & trust-domain separation with separate read/write access controls; force `-count=1` on fresh protected Go runs; reject local hits in CI; invalidate on `salt`; preserve cold Tier 3; `--no-cache` bypasses all result caches and records cold build status. |
| `R63` | Opt (Mode C / Swarm) | Coordinated publication with two slices, pause/resume, GC, late slice, abort racing finalize, unrelated witness writes | Keep active/paused pins reachable, enforce `repo_generation`/`swarm_epoch`/`collect_id`, persist `collect_id` in admission record, recover derived state from published transition, re-check ownership/state/expiry before pin release, isolate witness traffic, land one verified result, and finalize idempotently. |
| `R64` | Opt (Speculation) | Speculative sequence with added then removed case or non-monotonic failure | Propagate accepted inventories across prefixes, recheck changed suffixes, bind landed commit tree to signed candidate, and require proven monotonic failure predicate for bisection. |

---

## Freeze-Review Implementation Decisions (v3.5.1 Frozen Baseline)

The following binding implementation clarifications from the v3.5.1 freeze audit apply directly to the Go codebase without introducing a v3.6 spec round:

1. **Continuation vs. Retry (`R43`, `R44`):** `review_required` persists open obligations and resumes automatically on the same commit `C` upon valid approval (duplicate acknowledgments trigger no second run). `inconclusive` (missing evidence, unknown cause, inadequate observer) stays blocked with **no automatic retry**. Only proven transient infrastructure faults retry the full execution group within the shared global budget (never stitching partial runs). Genuine domain failures remain binding across identical effective inputs.
2. **Three Separated Go Types (`R36`, `R37`, `R45`, `R46`):**
   - `VerifierOutcome` (`https://oath.dev/verifier/v1.2`): shared mandatory signed header for `design` and `implementation` (`salt`, `observable_inputs_digest`, `domain_verdict`, explicit nullable `execution_error` where missing ≠ `null`, plus `producing_commit` on implementation outcomes).
   - `GateEvaluation` (`https://oath.dev/eval/v1`): intermediate/blocked record (`review_required`, `inconclusive`, `failed`, `stale`, `policy_violation`) preserving active inputs, existing evidence digests, open obligations, and reasons without inventing empty `next_inventory` or consuming the write-once publication binding.
   - `AdmissionReceipt` (`https://oath.dev/admission/v1`): authenticated `schema_version`, separate `expected_spec_digest` and `actual_spec_digest`, full `expected`/`observed`/`next_inventory`, bound write-once per `(project, ref, B, C)` **strictly when `status == "eligible"`**.
3. **Contract-Test Precision (`R14`, `R27`, `R33`, `R42`, `R06`/`R16`, `R59`):**
   - `R14`: distinguish greenfield enrollment (verifying no predecessor/lost baseline) from incompatible toolchain migration (blocked until explicitly mapped and authorized).
   - `R42`: test relevant assignment changes both before and after receipt binding in Core; ledger/external regression-pointer mutations before activating those features.
   - `R06`/`R16` & `R59` (Phase 3 `µPi` profile): verify pre-approval local checks stay blocking when missing/stale, and test missing claim mapping vs. missing fixture comparison as two distinct negative cases.

---

## Design references

- **Audit & Evidence Trail:** `oath` v3.3, v3.4, and v3.5 plans, SMAT red-team review, independent counter-reviews (`git_beleg.py` exact-`C` proof on Git 2.56.1; `statik.py` `TestAutoresearchGuardFixtures` 1-func/7-claim/9-`t.Run` & Moebius 250-commit path-hit recount; `mikro.py` full main-module 218-dir/8,197-file test inventory, 741-file `scanSpecTests` count, 4 automatic verify callers, real Windows/Linux platform-skip sites, and 100-commit first-parent path sample; `bericht.py` 64-scenario conformance audit).
- **`µPi` (`ae6c4ce3`):** [`formal_design.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/formal_design.go#L29-L221), [`hydra.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/hydra.go#L13-L145), [`plan.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/plan.go#L66-L616), [`state.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/state.go#L175-L183), [`goal.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/goal.go#L648-L735), [`teamwork_gates.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/teamwork_gates.go#L434-L530), [`formal_graph.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/formal_graph.go#L58-L436), [`formal_smt.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/formal_smt.go#L689-L953), [`verify.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/verify.go#L68-L821), [`swarm.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/swarm.go#L1410-L1524), [`retrace_tournament.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/retrace_tournament.go#L107-L157), [`autoresearch_test.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/autoresearch_test.go#L41-L251), [`spec_oracle_test.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/spec_oracle_test.go#L45-L207), [`spec_coverage_test.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/workflows/spec_coverage_test.go#L59-L550), [`speccov.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/internal/speccov/speccov.go#L48-L90), [`filter_members_test.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/packagecontent/filter_members_test.go#L66-L70), [`discover_extensions_invalid_utf8_test.go`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/coding/discover_extensions_invalid_utf8_test.go#L11-L17), [`SpecOracle.lean`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/formal/SpecOracle.lean#L42-L54), [`spec_manifest.csexp`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/formal/spec_manifest.csexp), [`go.work`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/go.work#L1-L12), [`ci.yml`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/.github/workflows/ci.yml#L3-L119), [`release.yml`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/.github/workflows/release.yml#L10-L118), [`Makefile`](https://github.com/Code000-211/microPi/blob/ae6c4ce3a77ee57f3426b7fccf1df57d6d0dd7a5/Makefile#L291-L301).
- **Platforms & Standards:** [GitHub Merge Queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue), [GitHub PR Merges](https://docs.github.com/en/pull-requests/reference/pull-request-merges), [GitHub Rulesets & Branch Rules API](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch), [GitHub GraphQL `updateRefs`](https://docs.github.com/en/graphql/reference/git#mutation-updaterefs), [GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc), [Forgejo v17 API](https://codeberg.org/forgejo/forgejo/raw/tag/v17.0.0/templates/swagger/v1_json.tmpl) & [Actions Reference](https://forgejo.org/docs/v17.0/user/actions/reference/), [Gitea Merge Queue](https://docs.gitea.com/usage/access-control/protected-branches/#merge-queue), [Git `push --atomic`](https://git-scm.com/docs/git-push), [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md#L34-L55), [SLSA Provenance v1.0](https://slsa.dev/spec/v1.0/provenance), [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.txt), [Lean 4.37.0 Proof Validation & Axioms](https://lean-lang.org/doc/reference/4.37.0/ValidatingProofs/), [cvc5 CPC/Alethe Docs](https://cvc5.github.io/docs/cvc5-1.5.0/proofs/output_cpc.html), [SMT-LIB 2.7](https://smt-lib.org/papers/smt-lib-reference-v2.7-r2025-07-07.pdf#page=70), [`cargo-nextest` Filtersets & JSON](https://nexte.st/docs/filtersets/#filtersets-with-the-default-set), [Go `test2json` & Toolchains](https://go.dev/doc/toolchain).
- **Historical & Empirical Context:** Go-Prove-It (`5f2155fb341d`), complexity-guard (`84c58f91af39`), bendlang/bend (`6dda2093ab08`), [Moebius `1a7c9ea2`](https://github.com/Code000-211/Moebius/commit/1a7c9ea212ad80d47001cf4b5035b894ba83d2a7), [Freehand](https://arxiv.org/pdf/2612.02442v2#page=23).
