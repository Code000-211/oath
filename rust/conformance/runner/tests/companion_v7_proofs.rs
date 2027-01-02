//! Oathbound v7.0 / Companion Rev 5.0 Gap 4 Proofs:
//! 1. Consumer dependency direction & negative forbidden-edge proof (`cargo metadata`)
//! 2. Instrumented R19 scheduler execution coalescing & zero-launch status queries
//! 3. Real R52 preflight crash / timeout cancellation injection & quarantine proof
//! 4. End-to-end v7 local evaluation with real two-member Cargo workspace + pinned `stdio/v1` verifier
//! 5. `oath-conformance` `Oath-Contracts.csv` / JSON exporter enforcing R19 completeness

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use git_core::{DiffBackendPolicy, DiffBackendUsed, GitSession};
use oath_core::{
    accept_locally, classify_change, compute_local_acceptance_digest, evaluate_local,
    sanitize_peer_finding, BehavioralObservation, BuiltManifest, CaseOutcomeStatus, ChangeClass,
    ChangeClassificationReport, ClassifyChangeOptions, Counter, DetectorCoverageEntry,
    DiagnosticFinding, DiffClassificationResult, GateStatus, Inventory, InventoryCase,
    IsolationProperties, IsolationTier, LocalAcceptanceAuthority, LocalDecisionStatus,
    LocalEvalInput, LocalSubject, NormalizedDiff, NullableError, ObservationOrigin,
    ObligationKind, ObligationStatus, ObservedCase, Policy, PolicyLoadStatus, PolicyResolutionMode,
    RequiredStructuralRule, RunResult, RunSpec, SourceManifest, StructuralMetricDelta,
    StructuralObservation, StructuralRuleKind, REASON_INCOMPLETE_EXECUTION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_POLICY_VIOLATION,
    REASON_REQUIRED_CASE_FAILED, SCHEMA_VERSION_LOCAL_ACCEPTANCE, SCHEMA_VERSION_POLICY,
    SCHEMA_VERSION_SOURCE_MANIFEST,
};
use oath_evidence::{read_audit_record, write_audit_entry};
use oath_runner::adapter::cargotest::{Adapter as CargoTestAdapter, CargoTestScope};
use oath_runner::adapter::stdio::{
    Adapter as StdioAdapter, LauncherConfig, Request as StdioRequest,
    SCHEMA_VERSION as STDIO_SCHEMA_VERSION,
};
use oath_runner::execution::{IndependentGroup, MultiGroupConfig, MultiGroupExecutor};
use oath_runner::scheduler::{GroupKey, GroupScheduler};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("conformance dir")
        .parent()
        .expect("rust dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn rust_manifest_path() -> PathBuf {
    repo_root().join("rust").join("Cargo.toml")
}

fn scenarios_json_path() -> PathBuf {
    repo_root()
        .join("tests")
        .join("contract")
        .join("scenarios.json")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn host_target_triple() -> String {
    let out = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("spawn rustc -vV");
    assert!(out.status.success(), "rustc -vV failed");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::trim))
        .filter(|s| !s.is_empty())
        .expect("parse host triple from rustc -vV")
        .to_string()
}

fn run_cargo_metadata(manifest: &Path, locked: bool) -> Value {
    let host = host_target_triple();
    let mut cmd = Command::new("cargo");
    cmd.args(["metadata", "--offline"]);
    if locked {
        cmd.arg("--locked");
    }
    cmd.args([
        "--format-version",
        "1",
        "--filter-platform",
        &host,
        "--manifest-path",
    ])
    .arg(manifest);
    let out = cmd.output().expect("spawn cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed for {}: {}",
        manifest.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse cargo metadata JSON")
}

fn pkg_by_name<'a>(meta: &'a Value, name: &str) -> &'a Value {
    meta["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .find(|p| p["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("package {name:?} missing from cargo metadata"))
}

fn normal_direct_deps(pkg: &Value) -> Vec<&Value> {
    pkg["dependencies"]
        .as_array()
        .expect("dependencies array")
        .iter()
        .filter(|d| d["kind"].is_null())
        .collect()
}

fn direct_dep_enables_feature(dep: &Value, feat: &str, default_includes: bool) -> bool {
    let uses_default = dep["uses_default_features"].as_bool().unwrap_or(true);
    let explicit = dep["features"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|f| f.as_str() == Some(feat)));
    explicit || (default_includes && uses_default)
}

fn normal_transitive_deps(meta: &Value, root_name: &str) -> BTreeSet<String> {
    let pkgs = meta["packages"].as_array().expect("packages");
    let id_to_name: BTreeMap<&str, &str> = pkgs
        .iter()
        .filter_map(|p| Some((p["id"].as_str()?, p["name"].as_str()?)))
        .collect();
    let root_id = pkgs
        .iter()
        .find(|p| p["name"].as_str() == Some(root_name))
        .and_then(|p| p["id"].as_str())
        .unwrap_or_else(|| panic!("root package {root_name:?} not found"));

    let nodes = meta["resolve"]["nodes"]
        .as_array()
        .expect("resolve.nodes array");
    let node_map: BTreeMap<&str, &Value> = nodes
        .iter()
        .filter_map(|n| Some((n["id"].as_str()?, n)))
        .collect();

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root_id);

    while let Some(cur) = queue.pop_front() {
        let Some(node) = node_map.get(cur) else {
            continue;
        };
        let Some(deps) = node["deps"].as_array() else {
            continue;
        };
        for dep in deps {
            let is_normal = dep["dep_kinds"]
                .as_array()
                .is_none_or(|ks| ks.is_empty() || ks.iter().any(|k| k["kind"].is_null()));
            if !is_normal {
                continue;
            }
            if let Some(pkg_id) = dep["pkg"].as_str()
                && let Some(&name) = id_to_name.get(pkg_id)
                && visited.insert(name.to_string())
            {
                queue.push_back(pkg_id);
            }
        }
    }
    visited
}

/// Validates workspace crate dependency directions and least-privilege feature boundaries.
fn validate_workspace_consumer_edges(meta: &Value) -> Vec<String> {
    let mut errs = Vec::new();

    // 1. oath-core: git-core(gitoxide, NO plumbing-write), zero forbidden crates.
    let core_pkg = pkg_by_name(meta, "oath-core");
    let core_deps = normal_direct_deps(core_pkg);
    match core_deps.iter().find(|d| d["name"].as_str() == Some("git-core")) {
        Some(dep) => {
            if !direct_dep_enables_feature(dep, "gitoxide", true) {
                errs.push("oath-core must enable git-core/gitoxide".to_string());
            }
            if direct_dep_enables_feature(dep, "plumbing-write", true) {
                errs.push("oath-core must NOT enable git-core/plumbing-write".to_string());
            }
        }
        None => errs.push("oath-core missing normal dependency on git-core".to_string()),
    }
    let core_trans = normal_transitive_deps(meta, "oath-core");
    for forbidden in [
        "oath-cli",
        "oath-verifier",
        "oath-gate",
        "oath-publish",
        "oath-evidence",
        "ed25519-dalek",
        "rand",
        "ureq",
    ] {
        if core_trans.contains(forbidden) {
            errs.push(format!("oath-core transitively depends on forbidden crate {forbidden}"));
        }
    }

    // 2. oath-runner: git-core(gitoxide, NO plumbing-write), oath-evidence(NO signing), zero forbidden crates.
    let runner_pkg = pkg_by_name(meta, "oath-runner");
    let runner_deps = normal_direct_deps(runner_pkg);
    match runner_deps.iter().find(|d| d["name"].as_str() == Some("git-core")) {
        Some(dep) => {
            if !direct_dep_enables_feature(dep, "gitoxide", true) {
                errs.push("oath-runner must enable git-core/gitoxide".to_string());
            }
            if direct_dep_enables_feature(dep, "plumbing-write", true) {
                errs.push("oath-runner must NOT enable git-core/plumbing-write".to_string());
            }
        }
        None => errs.push("oath-runner missing normal dependency on git-core".to_string()),
    }
    match runner_deps
        .iter()
        .find(|d| d["name"].as_str() == Some("oath-evidence"))
    {
        Some(dep) => {
            if direct_dep_enables_feature(dep, "signing", false) {
                errs.push("oath-runner must NOT enable oath-evidence/signing".to_string());
            }
        }
        None => errs.push("oath-runner missing normal dependency on oath-evidence".to_string()),
    }
    let runner_trans = normal_transitive_deps(meta, "oath-runner");
    for forbidden in ["oath-gate", "oath-verifier", "oath-publish", "oath-cli", "ureq"] {
        if runner_trans.contains(forbidden) {
            errs.push(format!(
                "oath-runner transitively depends on forbidden crate {forbidden}"
            ));
        }
    }

    // 3. oath-gate & oath-publish: verify-only oath-evidence (NO signing).
    for crate_name in ["oath-gate", "oath-publish"] {
        let pkg = pkg_by_name(meta, crate_name);
        let deps = normal_direct_deps(pkg);
        match deps
            .iter()
            .find(|d| d["name"].as_str() == Some("oath-evidence"))
        {
            Some(dep) => {
                if direct_dep_enables_feature(dep, "signing", false) {
                    errs.push(format!("{crate_name} must NOT enable oath-evidence/signing"));
                }
            }
            None => errs.push(format!("{crate_name} missing normal dependency on oath-evidence")),
        }
    }

    // 4. oath-verifier: read-only git-core (NO plumbing-write).
    let verifier_pkg = pkg_by_name(meta, "oath-verifier");
    let verifier_deps = normal_direct_deps(verifier_pkg);
    match verifier_deps
        .iter()
        .find(|d| d["name"].as_str() == Some("git-core"))
    {
        Some(dep) => {
            if direct_dep_enables_feature(dep, "plumbing-write", true) {
                errs.push("oath-verifier must NOT enable git-core/plumbing-write".to_string());
            }
        }
        None => errs.push("oath-verifier missing normal dependency on git-core".to_string()),
    }

    errs
}

/// Validates a local consumer crate against forbidden dependency & feature edges.
fn validate_local_consumer_metadata(meta: &Value, consumer_name: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let pkg = pkg_by_name(meta, consumer_name);
    for dep in normal_direct_deps(pkg) {
        let name = dep["name"].as_str().unwrap_or("");
        if matches!(name, "oath-publish" | "oath-gate" | "oath-verifier" | "oath-cli") {
            errs.push(format!("forbidden dependency edge: {name}"));
        }
        if name == "oath-evidence" && direct_dep_enables_feature(dep, "signing", false) {
            errs.push("forbidden feature edge: oath-evidence/signing".to_string());
        }
        if name == "git-core" && direct_dep_enables_feature(dep, "plumbing-write", true) {
            errs.push("forbidden feature edge: git-core/plumbing-write".to_string());
        }
    }
    errs
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Oath Test")
        .env("GIT_AUTHOR_EMAIL", "test@oath.local")
        .env("GIT_AUTHOR_DATE", "2027-01-01T00:00:00Z")
        .env("GIT_COMMITTER_NAME", "Oath Test")
        .env("GIT_COMMITTER_EMAIL", "test@oath.local")
        .env("GIT_COMMITTER_DATE", "2027-01-01T00:00:00Z")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

// =========================================================================
// Test 1: Consumer dependency direction + negative forbidden-edge proof
// =========================================================================

#[test]
fn consumer_dependency_direction_and_negative_forbidden_edge_proof() {
    let meta = run_cargo_metadata(&rust_manifest_path(), true);
    let errs = validate_workspace_consumer_edges(&meta);
    assert!(
        errs.is_empty(),
        "workspace consumer dependency violations:\n{}",
        errs.join("\n")
    );

    // Real negative fixture: standalone consumer crate with all 3 forbidden edges.
    let tmp = TempDir::new().unwrap();
    let crates_dir = repo_root().join("rust").join("crates");
    fs::create_dir_all(tmp.path().join("src")).unwrap();
    fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
    let bad_toml = format!(
        r#"[package]
name = "bad-local-consumer"
version = "0.1.0"
edition = "2024"

[dependencies]
oath-publish = {{ path = "{}/oath-publish" }}
oath-evidence = {{ path = "{}/oath-evidence", features = ["signing"] }}
git-core = {{ path = "{}/git-core", features = ["plumbing-write"] }}
"#,
        crates_dir.display(),
        crates_dir.display(),
        crates_dir.display()
    );
    let bad_manifest = tmp.path().join("Cargo.toml");
    fs::write(&bad_manifest, bad_toml).unwrap();
    fs::copy(repo_root().join("rust/Cargo.lock"), tmp.path().join("Cargo.lock")).unwrap();
    let bad_meta = run_cargo_metadata(&bad_manifest, false);
    let bad_errs = validate_local_consumer_metadata(&bad_meta, "bad-local-consumer");
    assert!(
        bad_errs.iter().any(|e| e.contains("oath-publish")),
        "expected oath-publish rejection, got {bad_errs:?}"
    );
    assert!(
        bad_errs.iter().any(|e| e.contains("oath-evidence/signing")),
        "expected oath-evidence/signing rejection, got {bad_errs:?}"
    );
    assert!(
        bad_errs.iter().any(|e| e.contains("git-core/plumbing-write")),
        "expected git-core/plumbing-write rejection, got {bad_errs:?}"
    );

    // Embedded classify_change runs purely in-process with zero Git / oath CLI dependency.
    let repo_tmp = TempDir::new().unwrap();
    let repo = repo_tmp.path();
    let init = Command::new("git")
        .args(["init", "-b", "main"])
        .arg(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(init.status.success());
    fs::write(repo.join("hello.txt"), "v1\n").unwrap();
    run_git(repo, &["add", "hello.txt"]);
    run_git(repo, &["commit", "-q", "-m", "base"]);
    let base = run_git(repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("hello.txt"), "v2\n").unwrap();
    run_git(repo, &["add", "hello.txt"]);
    run_git(repo, &["commit", "-q", "-m", "cand"]);
    let cand = run_git(repo, &["rev-parse", "HEAD"]);

    let sess = GitSession::open(repo).expect("open repo via gitoxide");
    let b_snap = sess.open_commit(sess.resolve_rev_cli(&base).unwrap()).unwrap();
    let c_snap = sess.open_commit(sess.resolve_rev_cli(&cand).unwrap()).unwrap();
    let report = classify_change(
        &sess,
        &b_snap,
        &c_snap,
        ClassifyChangeOptions {
            diff_backend: DiffBackendPolicy::NativeOnly,
            policy_mode: PolicyResolutionMode::ModeACompat,
        },
    )
    .expect("embedded NativeOnly classify_change must succeed without git or oath CLI");
    assert_eq!(report.diff_provenance.backend, DiffBackendUsed::Native);
    assert_eq!(report.diff_provenance.git_subprocesses, 0);

    // Also prove compiled oath-cli binary runs check --classify-only with PATH=/nonexistent.
    if let Some(oath_bin) = std::env::var_os("CARGO_BIN_EXE_oath") {
        let out = Command::new(oath_bin)
            .env("PATH", "/nonexistent")
            .args(["check", "--classify-only", "--repo"])
            .arg(repo)
            .args(["--base", &base, "--candidate", &cand, "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "oath --classify-only failed with PATH=/nonexistent: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// =========================================================================
// Test 2: Instrumented R19 scheduler execution coalescing & zero-launch status
// =========================================================================

fn passing_run_result(run_id: &str) -> RunResult {
    RunResult {
        run_id: run_id.to_string(),
        exit_code: 0,
        timed_out: false,
        stream_truncated: false,
        stream_closed_cleanly: true,
        infra_fault: false,
        infra_fault_reason: String::new(),
        environment_digest: "e".repeat(64),
        invocation_digest: "i".repeat(64),
        command_digest: "c".repeat(64),
        raw_stdout: Vec::new(),
        raw_stderr: Vec::new(),
        observed_cases: vec![ObservedCase {
            id: "pkg::test_ok".to_string(),
            package: "pkg".to_string(),
            test: "test_ok".to_string(),
            leaf: "test_ok".to_string(),
            purpose: "functional".to_string(),
            status: CaseOutcomeStatus::Pass,
            duration_ms: Counter(1),
            terminal_count: Counter(1),
            independent: true,
            platform: "linux-x86_64".to_string(),
            event_id: format!("{run_id}-ev-1"),
            diagnostic: String::new(),
        }],
        case_claim_links: Vec::new(),
        unmapped_claims: Vec::new(),
        execution_error: NullableError::null(),
        domain_verdict: oath_core::DomainVerdict::Pass,
    }
}

#[test]
fn r19_instrumented_scheduler_execution_coalescing_and_status_zero_launches() {
    let sched = Arc::new(GroupScheduler::new(1, 16));
    let exec_count = Arc::new(AtomicUsize::new(0));
    let spawn_count = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(10));

    let key_a = GroupKey {
        project_id: "proj/v7".to_string(),
        effective_input_digest: sha256_hex(b"input-flag=a"),
        profile: "default".to_string(),
        purpose: "functional".to_string(),
        group: "unit".to_string(),
    };

    let mut handles = Vec::new();
    for idx in 0..10usize {
        let sched_c = Arc::clone(&sched);
        let exec_c = Arc::clone(&exec_count);
        let spawn_c = Arc::clone(&spawn_count);
        let bar_c = Arc::clone(&barrier);
        let key_c = key_a.clone();
        handles.push(thread::spawn(move || {
            bar_c.wait();
            let run_id = format!("run-{idx}");
            let (registered_id, dup) = sched_c
                .plan(key_c.clone(), &run_id, "worker")
                .expect("plan succeeds");
            if !dup {
                exec_c.fetch_add(1, Ordering::SeqCst);
                let st = Command::new("/bin/true").status().expect("spawn /bin/true");
                assert!(st.success());
                spawn_c.fetch_add(1, Ordering::SeqCst);
                let res = passing_run_result(&registered_id);
                sched_c
                    .complete_attempt(&key_c, &registered_id, &res)
                    .expect("complete attempt");
            }
            dup
        }));
    }

    let mut non_dups = 0usize;
    let mut dups = 0usize;
    for h in handles {
        if h.join().unwrap() {
            dups += 1;
        } else {
            non_dups += 1;
        }
    }
    assert_eq!(non_dups, 1, "exactly 1 concurrent request must execute");
    assert_eq!(dups, 9, "9 duplicate concurrent requests must coalesce");
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);

    // 100 status/snapshot queries cause ZERO extra executions or spawns.
    for _ in 0..100 {
        let snap = sched.snapshot(&key_a);
        assert!(snap.is_some());
        let _ = sched.all_records();
        let (frozen, _) = sched.is_frozen(&key_a);
        assert!(!frozen);
    }
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);
    assert_eq!(spawn_count.load(Ordering::SeqCst), 1);

    // Changing 1 argument/flag yields a distinct digest and triggers a 2nd execution.
    let key_b = GroupKey {
        effective_input_digest: sha256_hex(b"input-flag=b"),
        ..key_a.clone()
    };
    let (run_b, dup_b) = sched
        .plan(key_b.clone(), "run-flag-b", "worker")
        .expect("plan key_b");
    assert!(!dup_b);
    exec_count.fetch_add(1, Ordering::SeqCst);
    let st = Command::new("/bin/true").status().expect("spawn /bin/true");
    assert!(st.success());
    spawn_count.fetch_add(1, Ordering::SeqCst);
    sched
        .complete_attempt(&key_b, &run_b, &passing_run_result(&run_b))
        .expect("complete key_b");
    assert_eq!(exec_count.load(Ordering::SeqCst), 2);
    assert_eq!(spawn_count.load(Ordering::SeqCst), 2);

    // Also prove MultiGroupExecutor coalesces duplicate requests and distinguishes changed input.
    let mg = MultiGroupExecutor::new(MultiGroupConfig {
        project_id: "proj/v7-mg".to_string(),
        max_workers: 4,
        max_total_infra_retries: 1,
        max_retries_per_group: 1,
        global_worker_budget: 8,
        persist_path: None,
    })
    .expect("MultiGroupExecutor::new");

    let mg_execs = AtomicUsize::new(0);
    let g1 = IndependentGroup {
        id: "unit-suite".to_string(),
        profile: "default".to_string(),
        purpose: "functional".to_string(),
        effective_input_digest: sha256_hex(b"mg-arg=1"),
        subject_ids: vec!["pkg::test_ok".to_string()],
        dependencies: Vec::new(),
    };
    let r1 = mg
        .run(std::slice::from_ref(&g1), |_, run_id, _| {
            mg_execs.fetch_add(1, Ordering::SeqCst);
            Ok(Some(passing_run_result(run_id)))
        })
        .expect("first MultiGroupExecutor run");
    assert!(r1.all_passed);
    assert_eq!(mg_execs.load(Ordering::SeqCst), 1);

    // Re-submitting identical group must NOT re-execute runner_fn.
    let r2 = mg
        .run(std::slice::from_ref(&g1), |_, run_id, _| {
            mg_execs.fetch_add(1, Ordering::SeqCst);
            Ok(Some(passing_run_result(run_id)))
        })
        .expect("duplicate MultiGroupExecutor run");
    assert!(r2.all_passed);
    assert_eq!(mg_execs.load(Ordering::SeqCst), 1);

    // Distinct group ID with changed argument digest runs a distinct 2nd execution.
    let g2 = IndependentGroup {
        id: "unit-suite-arg2".to_string(),
        effective_input_digest: sha256_hex(b"mg-arg=2"),
        ..g1
    };
    let r3 = mg
        .run(&[g2], |_, run_id, _| {
            mg_execs.fetch_add(1, Ordering::SeqCst);
            Ok(Some(passing_run_result(run_id)))
        })
        .expect("distinct MultiGroupExecutor run");
    assert!(r3.all_passed);
    assert_eq!(mg_execs.load(Ordering::SeqCst), 2);
}

// =========================================================================
// Test 3: Real R52 preflight crash / cancel injection & quarantine proof
// =========================================================================

fn write_executable_script(path: &Path, body: &str) -> String {
    fs::write(path, body).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod script");
    sha256_hex(body.as_bytes())
}

#[test]
fn r52_real_preflight_crash_and_cancel_injection_quarantine() {
    let tmp = TempDir::new().unwrap();
    let adapter = StdioAdapter::new();
    let req = StdioRequest {
        schema_version: STDIO_SCHEMA_VERSION.to_string(),
        run_id: "r52-fault".to_string(),
        ..Default::default()
    };

    let cases = [
        (
            "timeout_cancel",
            "SECRET_CANARY_TOKEN_R52_TIMEOUT_9a8b7c",
            "#!/bin/sh\necho '{\"partial\":\"SECRET_CANARY_TOKEN_R52_TIMEOUT_9a8b7c\"'\necho 'err:SECRET_CANARY_TOKEN_R52_TIMEOUT_9a8b7c' >&2\nexec sleep 30\n",
            Duration::from_millis(250),
            true,
        ),
        (
            "sigkill_crash",
            "SECRET_CANARY_TOKEN_R52_SIGKILL_1d2e3f",
            "#!/bin/sh\necho '{\"partial\":\"SECRET_CANARY_TOKEN_R52_SIGKILL_1d2e3f\"'\necho 'err:SECRET_CANARY_TOKEN_R52_SIGKILL_1d2e3f' >&2\nkill -9 $$\n",
            Duration::from_secs(5),
            false,
        ),
    ];

    for (name, canary, script_body, timeout, expect_timeout) in cases {
        let script_path = tmp.path().join(format!("{name}.sh"));
        let script_sha = write_executable_script(&script_path, script_body);
        let cfg = LauncherConfig {
            binary_path: script_path,
            expected_sha256: script_sha,
            timeout,
            independent_observer: true,
            ..Default::default()
        };

        let (run_res, exec_res) = adapter.execute(&cfg, &req);
        let err = exec_res.expect_err("injected crash/timeout MUST fail closed");
        let (gate_status, _, _) =
            err.gate_details(GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION);
        assert_ne!(
            gate_status,
            GateStatus::Eligible,
            "{name} must never be eligible"
        );
        if expect_timeout {
            assert!(run_res.timed_out, "{name} should report timed_out=true");
        } else {
            assert_ne!(run_res.exit_code, 0, "{name} should exit non-zero on SIGKILL");
        }

        let mut combined_raw = run_res.raw_stdout.clone();
        combined_raw.extend_from_slice(b"\n");
        combined_raw.extend_from_slice(&run_res.raw_stderr);
        let combined_str = String::from_utf8_lossy(&combined_raw);
        assert!(
            combined_str.contains(canary),
            "{name}: expected captured raw stream to contain canary; got {combined_str:?}"
        );

        let audit_dir = tmp.path().join(format!("audit_{name}"));
        let rec = write_audit_entry(
            &audit_dir,
            &combined_raw,
            None,
            REASON_INCOMPLETE_EXECUTION,
            "90d",
        )
        .expect("write_audit_entry");
        assert_eq!(rec.integrity_digest, sha256_hex(&combined_raw));
        assert_eq!(rec.byte_size, Counter(combined_raw.len() as u64));

        // Verify strict 0700 dir and 0600 file permissions.
        let dir_mode = fs::metadata(&audit_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "audit dir must be 0700");
        let blob_path = audit_dir.join(format!("{}.blob", rec.audit_id));
        let meta_path = audit_dir.join(format!("{}.meta.json", rec.audit_id));
        assert_eq!(fs::metadata(&blob_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&meta_path).unwrap().permissions().mode() & 0o777, 0o600);

        let (read_rec, read_blob) =
            read_audit_record(&audit_dir, &rec.audit_id).expect("read_audit_record");
        assert_eq!(read_rec.integrity_digest, rec.integrity_digest);
        assert_eq!(read_blob, combined_raw);

        // Public finding sanitization strips 100% of the secret canary.
        let raw_finding = DiagnosticFinding {
            reason_code: format!("CUSTOM_LEAK_{canary}"),
            case_id: format!("case_{canary}"),
            path: format!("secret/{canary}.txt"),
            retryable: false,
            counterexample: format!("raw={combined_str}"),
        };
        let pub_finding = sanitize_peer_finding(&raw_finding, true);
        let pub_json = serde_json::to_string(&pub_finding).unwrap();
        assert!(
            !pub_json.contains(canary),
            "secret canary leaked into public sanitized finding: {pub_json}"
        );
        assert_eq!(pub_finding.reason_code, REASON_POLICY_VIOLATION);
    }
}

// =========================================================================
// Test 4: End-to-end v7 local evaluation with two-member Cargo workspace
//         and real pinned stdio/v1 structural verifier
// =========================================================================

fn fixed_now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2027-01-02T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn sample_subject(cand_commit: &str) -> LocalSubject {
    LocalSubject {
        repo_id: "repo/two-member".to_string(),
        target_ref: "refs/heads/main".to_string(),
        base_commit: "b".repeat(40),
        candidate_commit: cand_commit.to_string(),
        candidate_tree: "t".repeat(40),
        source_manifest_digest: "m".repeat(64),
        selection_digest: "s".repeat(64),
        policy_digest: "p".repeat(64),
        requirements_revision: 1,
    }
}

fn sample_classification(subject: &LocalSubject) -> ChangeClassificationReport {
    let policy = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: subject.repo_id.clone(),
        target_ref: subject.target_ref.clone(),
        mode: "A".to_string(),
        strict_mode: false,
        trust_epoch: Counter(1),
        salt: "salt-v7".to_string(),
        spec_root_prefixes: None,
        evidence_prefixes: None,
        allow_submodules: false,
        allow_lfs: false,
        allow_multi_assignment: false,
        allow_cross_job_import: false,
        allow_selective_reuse: false,
        default_profile: "default".to_string(),
        required_profiles: None,
        required_verifiers: None,
        hard_floors: Default::default(),
        default_new_case_floor: Default::default(),
        allowed_env_vars: None,
        pre_declared_platform_map: None,
        control_patterns: None,
        required_review_quorum: Counter(1),
        require_personal_sig: false,
        max_infra_retries: Counter(1),
        global_worker_budget: Counter(4),
        allow_solo_maintainer: true,
        digest: subject.policy_digest.clone(),
    };
    ChangeClassificationReport {
        base_commit: subject.base_commit.clone(),
        base_tree: "a".repeat(40),
        candidate_commit: subject.candidate_commit.clone(),
        candidate_tree: subject.candidate_tree.clone(),
        policy_status: PolicyLoadStatus::Loaded(Box::new(policy)),
        manifest: BuiltManifest {
            manifest: SourceManifest {
                schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
                commit_oid: subject.candidate_commit.clone(),
                tree_oid: subject.candidate_tree.clone(),
                entries: Vec::new(),
                digest: subject.source_manifest_digest.clone(),
            },
            manifest_canonical_bytes: Vec::new(),
            manifest_digest: subject.source_manifest_digest.clone(),
            tree_content_canonical_bytes: Vec::new(),
            tree_content_digest: "d".repeat(64),
            symlink_targets: Default::default(),
        },
        diff: NormalizedDiff {
            entries: Vec::new(),
            wire_entries: Vec::new(),
            diff_canonical_bytes: Vec::new(),
            diff_digest: "f".repeat(64),
        },
        diff_provenance: git_core::DiffProvenance {
            backend: DiffBackendUsed::Native,
            fallback_reason: None,
            git_subprocesses: 0,
        },
        classification: DiffClassificationResult {
            class: ChangeClass::Ordinary,
            diff_digest: "f".repeat(64),
            touched_zones: None,
            spec_paths_touched: None,
            control_paths_touched: None,
            prohibited_findings: None,
            review_reasons: None,
            platform_collisions: None,
            escaping_symlinks: None,
        },
        status: GateStatus::Eligible,
        reason: REASON_OK.to_string(),
        sanitized_findings: Vec::new(),
    }
}

fn build_two_member_workspace(root: &Path, member_b_passes: bool) {
    fs::create_dir_all(root.join("member_a/src")).unwrap();
    fs::create_dir_all(root.join("member_b/src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"member_a\", \"member_b\"]\ndefault-members = [\"member_a\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("member_a/Cargo.toml"),
        "[package]\nname = \"member_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("member_a/src/lib.rs"),
        r#"/// Adds one.
/// ```
/// assert_eq!(member_a::add_one(1), 2);
/// ```
pub fn add_one(x: i32) -> i32 { x + 1 }

#[cfg(test)]
mod tests {
    #[test]
    fn unit_a_ok() {
        assert_eq!(super::add_one(2), 3);
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("member_b/Cargo.toml"),
        "[package]\nname = \"member_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let expected = if member_b_passes { 4 } else { 99 };
    fs::write(
        root.join("member_b/src/lib.rs"),
        format!(
            r#"pub fn double(x: i32) -> i32 {{ x * 2 }}

#[cfg(test)]
mod tests {{
    #[test]
    fn unit_b_ok() {{
        assert_eq!(super::double(2), {expected});
    }}
}}
"#
        ),
    )
    .unwrap();

    // Generate lockfile offline (pure-std, zero deps).
    let lock = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .expect("generate lockfile");
    assert!(
        lock.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&lock.stderr)
    );
}

fn make_run_spec(work_dir: &Path, run_id: &str) -> RunSpec {
    let mut allowed_env = BTreeMap::new();
    for var in ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME"] {
        if let Ok(v) = std::env::var(var) {
            allowed_env.insert(var.to_string(), v);
        }
    }
    RunSpec {
        project_id: "repo/two-member".to_string(),
        run_id: run_id.to_string(),
        shard_id: "s0".to_string(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        command: "cargo".to_string(),
        args: Vec::new(),
        allowed_env,
        platform: "linux-x86_64".to_string(),
        profile: "default".to_string(),
        purpose: "functional".to_string(),
        group: "unit".to_string(),
        trust_domain: "local".to_string(),
        isolation_tier: IsolationTier::Tier1,
        isolation_props: IsolationProperties {
            external_supervisor: true,
            ..Default::default()
        },
        no_cache: true,
        build_cache_dir: String::new(),
        timeout_ms: 60_000,
        max_output_bytes: 0,
        expected_packages: Vec::new(),
        expected_scope: Vec::new(),
        pre_declared_platforms: BTreeMap::new(),
        claim_mappings: BTreeMap::new(),
    }
}

fn make_behavior_obs(
    subject: &LocalSubject,
    cases: Vec<ObservedCase>,
    complete: bool,
) -> BehavioralObservation {
    BehavioralObservation {
        base_commit: subject.base_commit.clone(),
        candidate_commit: subject.candidate_commit.clone(),
        candidate_tree: subject.candidate_tree.clone(),
        source_manifest_digest: subject.source_manifest_digest.clone(),
        policy_digest: subject.policy_digest.clone(),
        observer_id: "cargo-test-runner".to_string(),
        adapter_id: "cargotest".to_string(),
        origin: ObservationOrigin::RegisteredQualified,
        complete,
        execution_error: NullableError::null(),
        observed_cases: cases,
        case_claim_links: Vec::new(),
        scope_summary: "scoped".to_string(),
    }
}

fn make_structural_obs(
    subject: &LocalSubject,
    analyzer_digest: &str,
    origin: ObservationOrigin,
    metric_deltas: Vec<StructuralMetricDelta>,
    coverage_entries: Vec<DetectorCoverageEntry>,
) -> StructuralObservation {
    StructuralObservation {
        base_commit: subject.base_commit.clone(),
        candidate_commit: subject.candidate_commit.clone(),
        candidate_tree: subject.candidate_tree.clone(),
        source_manifest_digest: subject.source_manifest_digest.clone(),
        policy_digest: subject.policy_digest.clone(),
        observer_id: "complexity-guard".to_string(),
        analyzer_digest: analyzer_digest.to_string(),
        origin,
        rule_ids_covered: vec!["complexity_ratchet".to_string()],
        complete: true,
        head_passes_policy: true,
        require_head_policy_pass: false,
        metric_deltas,
        coverage_entries,
        architecture_violations: Vec::new(),
        claim_links: Vec::new(),
        execution_error: NullableError::null(),
    }
}

fn make_eval_input(
    subject: &LocalSubject,
    mandatory_cases: Vec<InventoryCase>,
    required_rules: Vec<RequiredStructuralRule>,
    behavioral: Vec<BehavioralObservation>,
    structural: Vec<StructuralObservation>,
) -> LocalEvalInput {
    let inv = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: "default".to_string(),
        platform: "linux-x86_64".to_string(),
        cases: mandatory_cases,
    };
    let classification = sample_classification(subject);
    LocalEvalInput {
        subject: subject.clone(),
        policy_status: classification.policy_status.clone(),
        classification,
        accepted_inventory: inv.clone(),
        signed_requirements: inv,
        authorized_renames: BTreeMap::new(),
        authorized_retires: BTreeMap::new(),
        approved_additions: Vec::new(),
        target_platform: "linux-x86_64".to_string(),
        required_structural_rules: required_rules,
        required_reviews: Vec::new(),
        behavioral_observations: behavioral,
        structural_observations: structural,
        review_dispositions: Vec::new(),
        advisory_findings: Vec::new(),
        live_base_commit: Some(subject.base_commit.clone()),
        live_selection_digest: Some(subject.selection_digest.clone()),
        live_policy_digest: Some(subject.policy_digest.clone()),
        now: fixed_now(),
    }
}

fn inv_case(id: &str) -> InventoryCase {
    InventoryCase {
        id: id.to_string(),
        suite: "unit".to_string(),
        leaf: id.to_string(),
        profile: "default".to_string(),
        ..Default::default()
    }
}

#[test]
fn v7_end_to_end_local_eval_two_member_workspace_and_stdio_verifier() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    build_two_member_workspace(&ws, false);

    // Pinned executable stdio/v1 structural verifier script.
    let verifier_script = r#"#!/usr/bin/python3
import json, sys
req = json.loads(sys.stdin.read())
mode = req.get("params", {}).get("mode", "pass")
verdict = "pass" if mode == "pass" else "fail"
resp = {
    "schema_version": "oath.adapter.stdio/v1",
    "run_id": req["run_id"],
    "evidence_kind": "structural",
    "domain_verdict": verdict,
    "execution_error": None,
    "complete": True,
    "cases": [{
        "id": "complexity_ratchet",
        "package": "structural",
        "test": "complexity_ratchet",
        "leaf": "complexity_ratchet",
        "purpose": "structural",
        "status": "pass" if mode == "pass" else "fail",
        "duration_ms": "1",
        "terminal_count": "1",
        "independent": True
    }],
    "diagnostic": mode,
}
sys.stdout.write(json.dumps(resp))
"#;
    let verifier_path = tmp.path().join("structural_verifier.py");
    let verifier_sha = write_executable_script(&verifier_path, verifier_script);
    let stdio = StdioAdapter::new();

    let cargo_adapter = CargoTestAdapter::new();
    let c2_subject = sample_subject(&"2".repeat(40));
    let required_rules = vec![RequiredStructuralRule {
        rule_id: "complexity_ratchet".to_string(),
        kind: StructuralRuleKind::ComplexityRatchet,
        required_aspects: vec!["heap_alloc".to_string()],
        require_raw_head_pass: false,
    }];

    // 1. Default-member-only run exits 0 but misses member_b's mandatory case.
    let default_scope = CargoTestScope {
        packages: vec!["member_a".to_string()],
        offline: true,
        ..Default::default()
    };
    let res_default = cargo_adapter
        .run_cargo_test_scoped(&make_run_spec(&ws, "default-only"), &default_scope)
        .expect("default member cargo test runs");
    assert_eq!(res_default.exit_code, 0);
    assert!(
        res_default
            .observed_cases
            .iter()
            .any(|c| c.id.contains("unit_a_ok")),
        "expected member_a::unit_a_ok in {:?}",
        res_default.observed_cases
    );
    let b_case_id_hint = "member_b::tests::unit_b_ok";

    // Discover real case IDs via --workspace --doc run while member_b fails.
    let ws_scope = CargoTestScope {
        workspace: true,
        include_doctests: true,
        offline: true,
        ..Default::default()
    };
    let res_ws_fail = cargo_adapter
        .run_cargo_test_scoped(&make_run_spec(&ws, "ws-fail"), &ws_scope)
        .expect("workspace+doctest cargo test returns result even on failure");
    assert_ne!(res_ws_fail.exit_code, 0, "member_b failure must be caught");
    let unit_a_id = res_ws_fail
        .observed_cases
        .iter()
        .find(|c| c.id.contains("unit_a_ok"))
        .expect("unit_a_ok observed")
        .id
        .clone();
    let unit_b_id = res_ws_fail
        .observed_cases
        .iter()
        .find(|c| c.id.contains("unit_b_ok"))
        .expect("unit_b_ok observed")
        .id
        .clone();
    let doctest_id = res_ws_fail
        .observed_cases
        .iter()
        .find(|c| c.id.starts_with("doctest::"))
        .expect("doctest observed")
        .id
        .clone();
    assert!(b_case_id_hint.contains("unit_b_ok"));
    let mandatory = vec![
        inv_case(&unit_a_id),
        inv_case(&unit_b_id),
        inv_case(&doctest_id),
    ];

    // Verify default-member-only misses member_b mandatory case in evaluate_local.
    let d_missing = evaluate_local(&make_eval_input(
        &c2_subject,
        mandatory.clone(),
        Vec::new(),
        vec![make_behavior_obs(
            &c2_subject,
            res_default.observed_cases.clone(),
            true,
        )],
        Vec::new(),
    ));
    assert!(!d_missing.verified);
    assert!(
        d_missing
            .inventory_result
            .as_ref()
            .is_some_and(|ir| ir.missing_cases.contains(&unit_b_id)),
        "expected missing {unit_b_id}, got {:?}",
        d_missing.inventory_result
    );

    // 2. --workspace --doc catches member_b failure AND preserves structural dispositions.
    let pass_structural = make_structural_obs(
        &c2_subject,
        &verifier_sha,
        ObservationOrigin::RegisteredQualified,
        vec![StructuralMetricDelta {
            finding_id: "fn-1".to_string(),
            rule_id: "complexity_ratchet".to_string(),
            symbol_or_path: "member_a::add_one".to_string(),
            baseline_value: Some(2),
            candidate_value: 2,
            limit: 3,
            is_new_symbol: false,
            absolute_cap: None,
            waived_by_authority: false,
            waiver_expires_at: None,
        }],
        vec![DetectorCoverageEntry {
            detector_id: "heap-alloc-det".to_string(),
            path: "member_a/src/lib.rs".to_string(),
            protected_aspect: "heap_alloc".to_string(),
            baseline_covered: true,
            candidate_covered: true,
            reason: "ok".to_string(),
        }],
    );
    let d_ws_fail = evaluate_local(&make_eval_input(
        &c2_subject,
        mandatory.clone(),
        required_rules.clone(),
        vec![make_behavior_obs(
            &c2_subject,
            res_ws_fail.observed_cases.clone(),
            true,
        )],
        vec![pass_structural.clone()],
    ));
    assert_eq!(d_ws_fail.status, LocalDecisionStatus::Failed);
    assert!(
        d_ws_fail
            .dispositions
            .iter()
            .any(|d| d.kind == ObligationKind::StructuralRule),
        "structural dispositions must be preserved even when behavioral cases fail"
    );

    // 3. Fix member_b and re-run --workspace --doc -> behavioral cases all pass!
    build_two_member_workspace(&ws, true);
    let res_ws_pass = cargo_adapter
        .run_cargo_test_scoped(&make_run_spec(&ws, "ws-pass"), &ws_scope)
        .expect("fixed workspace cargo test");
    assert_eq!(res_ws_pass.exit_code, 0);
    let pass_beh = make_behavior_obs(&c2_subject, res_ws_pass.observed_cases.clone(), true);

    // 4. Minimal mode: no structural observation for required rule -> Unresolved while behavioral passed.
    let d_minimal = evaluate_local(&make_eval_input(
        &c2_subject,
        mandatory.clone(),
        required_rules.clone(),
        vec![pass_beh.clone()],
        Vec::new(),
    ));
    assert_eq!(d_minimal.status, LocalDecisionStatus::Unresolved);
    assert!(
        d_minimal
            .dispositions
            .iter()
            .filter(|d| d.kind == ObligationKind::BehavioralCase)
            .all(|d| d.status == ObligationStatus::Passed),
        "behavioral cases should show Passed in minimal mode: {:?}",
        d_minimal.dispositions
    );

    // 5. Reject editor advisory, unregistered external, and C1-on-C2 with identical tree_oid.
    for bad_origin in [
        ObservationOrigin::EditorAdvisory,
        ObservationOrigin::UnregisteredExternal,
    ] {
        let mut bad_obs = pass_structural.clone();
        bad_obs.origin = bad_origin;
        let d_bad = evaluate_local(&make_eval_input(
            &c2_subject,
            mandatory.clone(),
            required_rules.clone(),
            vec![pass_beh.clone()],
            vec![bad_obs],
        ));
        assert!(!d_bad.verified, "{bad_origin:?} must be rejected");
    }
    let mut c1_obs = pass_structural.clone();
    c1_obs.candidate_commit = "1".repeat(40); // different commit, IDENTICAL candidate_tree!
    assert_eq!(c1_obs.candidate_tree, c2_subject.candidate_tree);
    let d_c1_on_c2 = evaluate_local(&make_eval_input(
        &c2_subject,
        mandatory.clone(),
        required_rules.clone(),
        vec![pass_beh.clone()],
        vec![c1_obs],
    ));
    assert!(
        !d_c1_on_c2.verified,
        "C1 observation on C2 with identical tree_oid MUST be rejected"
    );

    // 6. Tamper with pinned stdio/v1 verifier binary -> rejected with REASON_INVALID_SIGNATURE_OR_SCHEMA.
    let tampered_path = tmp.path().join("tampered_verifier.py");
    write_executable_script(&tampered_path, &format!("{verifier_script}# tampered\n"));
    let (_, tamper_err) = stdio.execute(
        &LauncherConfig {
            binary_path: tampered_path,
            expected_sha256: verifier_sha.clone(),
            independent_observer: true,
            ..Default::default()
        },
        &StdioRequest {
            schema_version: STDIO_SCHEMA_VERSION.to_string(),
            run_id: "tamper-check".to_string(),
            expected_cases: vec!["complexity_ratchet".to_string()],
            ..Default::default()
        },
    );
    let (_, tamper_rc, _) = tamper_err
        .expect_err("tampered verifier must be rejected")
        .gate_details(GateStatus::PolicyViolation, REASON_REQUIRED_CASE_FAILED);
    assert_eq!(tamper_rc, REASON_INVALID_SIGNATURE_OR_SCHEMA);

    // 7a. Real stdio/v1 verifier returning regression (6 -> 15, limit 3) -> Failed.
    let (reg_run, _) = stdio.execute(
        &LauncherConfig {
            binary_path: verifier_path.clone(),
            expected_sha256: verifier_sha.clone(),
            independent_observer: true,
            ..Default::default()
        },
        &StdioRequest {
            schema_version: STDIO_SCHEMA_VERSION.to_string(),
            run_id: "reg-check".to_string(),
            expected_cases: vec!["complexity_ratchet".to_string()],
            params: BTreeMap::from([("mode".to_string(), "regression".to_string())]),
            ..Default::default()
        },
    );
    assert_eq!(
        reg_run
            .response
            .as_ref()
            .unwrap_or_else(|| panic!(
                "reg_run missing response: stream_error={} stderr={}",
                reg_run.stream_error,
                String::from_utf8_lossy(&reg_run.raw_stderr)
            ))
            .domain_verdict,
        oath_core::DomainVerdict::Fail
    );
    let reg_obs = make_structural_obs(
        &c2_subject,
        &verifier_sha,
        ObservationOrigin::RegisteredQualified,
        vec![StructuralMetricDelta {
            finding_id: "fn-reg".to_string(),
            rule_id: "complexity_ratchet".to_string(),
            symbol_or_path: "member_b::double".to_string(),
            baseline_value: Some(6),
            candidate_value: 15,
            limit: 3,
            is_new_symbol: false,
            absolute_cap: None,
            waived_by_authority: false,
            waiver_expires_at: None,
        }],
        pass_structural.coverage_entries.clone(),
    );
    let d_reg = evaluate_local(&make_eval_input(
        &c2_subject,
        mandatory.clone(),
        required_rules.clone(),
        vec![pass_beh.clone()],
        vec![reg_obs],
    ));
    assert_eq!(d_reg.status, LocalDecisionStatus::Failed);

    // 7b. Real stdio/v1 verifier returning Box -> Arc coverage loss -> Unresolved.
    let (cov_run, _) = stdio.execute(
        &LauncherConfig {
            binary_path: verifier_path.clone(),
            expected_sha256: verifier_sha.clone(),
            independent_observer: true,
            ..Default::default()
        },
        &StdioRequest {
            schema_version: STDIO_SCHEMA_VERSION.to_string(),
            run_id: "cov-check".to_string(),
            expected_cases: vec!["complexity_ratchet".to_string()],
            params: BTreeMap::from([("mode".to_string(), "coverage_loss".to_string())]),
            ..Default::default()
        },
    );
    assert_eq!(
        cov_run
            .response
            .as_ref()
            .unwrap_or_else(|| panic!(
                "cov_run missing response: stream_error={} stderr={}",
                cov_run.stream_error,
                String::from_utf8_lossy(&cov_run.raw_stderr)
            ))
            .diagnostic,
        "coverage_loss"
    );
    let cov_obs = make_structural_obs(
        &c2_subject,
        &verifier_sha,
        ObservationOrigin::RegisteredQualified,
        pass_structural.metric_deltas.clone(),
        vec![DetectorCoverageEntry {
            detector_id: "heap-alloc-det".to_string(),
            path: "member_a/src/lib.rs".to_string(),
            protected_aspect: "heap_alloc".to_string(),
            baseline_covered: true,
            candidate_covered: false,
            reason: "Box -> Arc excluded from detector".to_string(),
        }],
    );
    let d_cov = evaluate_local(&make_eval_input(
        &c2_subject,
        mandatory.clone(),
        required_rules.clone(),
        vec![pass_beh.clone()],
        vec![cov_obs],
    ));
    assert_eq!(d_cov.status, LocalDecisionStatus::Unresolved);

    // 7c. Real stdio/v1 verifier clean pass -> Verified -> LocalAcceptanceReceipt (publication_authority == false).
    let (clean_run, clean_err) = stdio.execute(
        &LauncherConfig {
            binary_path: verifier_path,
            expected_sha256: verifier_sha.clone(),
            independent_observer: true,
            ..Default::default()
        },
        &StdioRequest {
            schema_version: STDIO_SCHEMA_VERSION.to_string(),
            run_id: "clean-check".to_string(),
            expected_cases: vec!["complexity_ratchet".to_string()],
            params: BTreeMap::from([("mode".to_string(), "pass".to_string())]),
            ..Default::default()
        },
    );
    assert!(clean_err.is_ok(), "clean stdio verifier run failed: {clean_err:?}");
    assert!(clean_run.stream_valid);
    let d_ok = evaluate_local(&make_eval_input(
        &c2_subject,
        mandatory,
        required_rules,
        vec![pass_beh],
        vec![pass_structural],
    ));
    assert_eq!(d_ok.status, LocalDecisionStatus::Verified);
    assert!(d_ok.verified);
    assert!(!d_ok.publication_authority);

    let auth = LocalAcceptanceAuthority {
        actor: "local-dev".to_string(),
        selection_digest: c2_subject.selection_digest.clone(),
        expected_revision: c2_subject.requirements_revision,
        actual_revision: c2_subject.requirements_revision,
        base_commit: c2_subject.base_commit.clone(),
        candidate_commit: c2_subject.candidate_commit.clone(),
        policy_digest: c2_subject.policy_digest.clone(),
        expires_at: Some(fixed_now() + ChronoDuration::hours(1)),
        explicitly_authorized: true,
        now: fixed_now(),
    };
    let receipt = accept_locally(&d_ok, &auth).expect("accept_locally must succeed");
    assert_eq!(receipt.schema_version, SCHEMA_VERSION_LOCAL_ACCEPTANCE);
    assert!(!receipt.publication_authority);
    assert_eq!(
        receipt.receipt_digest,
        compute_local_acceptance_digest(&receipt).unwrap()
    );
}

// =========================================================================
// Test 5: Oath-Contracts.csv / JSON exporter enforces R19 completeness
// =========================================================================

fn write_ledger_from_catalog(
    path: &Path,
    omit_scenario: Option<&str>,
    omit_subcheck: Option<(&str, &str)>,
) {
    let raw = fs::read(scenarios_json_path()).expect("read scenarios.json");
    let cat: Value = serde_json::from_slice(&raw).expect("parse scenarios.json");
    let mut out = String::new();
    for s in cat["scenarios"].as_array().unwrap() {
        let id = s["id"].as_str().unwrap();
        if omit_scenario != Some(id) {
            out.push_str(&format!(
                "{{\"kind\":\"scenario\",\"id\":\"{id}\",\"detail\":\"passed\"}}\n"
            ));
        }
        if let Some(subs) = s["required_subchecks"].as_array() {
            for sub in subs {
                let sub_name = sub.as_str().unwrap();
                if omit_subcheck != Some((id, sub_name)) {
                    out.push_str(&format!(
                        "{{\"kind\":\"subcheck\",\"id\":\"{id}\",\"subcheck\":\"{sub_name}\",\"detail\":\"passed\"}}\n"
                    ));
                }
            }
        }
    }
    fs::write(path, out).expect("write ledger");
}

#[test]
fn contracts_csv_and_json_export_enforces_r19_completeness() {
    let bin = env!("CARGO_BIN_EXE_oath-conformance");
    let tmp = TempDir::new().unwrap();

    // Find a scenario that has at least one required subcheck.
    let cat: Value =
        serde_json::from_slice(&fs::read(scenarios_json_path()).unwrap()).unwrap();
    let sub_sc = cat["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            s["required_subchecks"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        })
        .expect("scenario with required_subchecks");
    let sub_id = sub_sc["id"].as_str().unwrap();
    let sub_name = sub_sc["required_subchecks"][0].as_str().unwrap();

    // A. Incomplete ledger: exit 1, still writes CSV & JSON with missing marked `unverified`.
    let inc_ledger = tmp.path().join("incomplete.jsonl");
    write_ledger_from_catalog(&inc_ledger, Some("R38"), Some((sub_id, sub_name)));
    let inc_csv = tmp.path().join("incomplete.csv");
    let inc_json = tmp.path().join("incomplete.json");
    let inc_out = Command::new(bin)
        .args([
            "--verify-r19-ledger",
            inc_ledger.to_str().unwrap(),
            "--export-contracts-csv",
            inc_csv.to_str().unwrap(),
            "--export-contracts-json",
            inc_json.to_str().unwrap(),
            "--revision",
            "deadbeef",
            "--profile",
            "rust-full",
            "--platform",
            "linux-x86_64",
            "--verifier",
            "oath-conformance",
        ])
        .output()
        .expect("run oath-conformance incomplete");
    assert_eq!(inc_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&inc_out.stderr);
    assert!(stderr.contains("R38"), "expected R38 in stderr: {stderr}");
    assert!(
        stderr.contains(&format!("{sub_id}.{sub_name}")),
        "expected {sub_id}.{sub_name} in stderr: {stderr}"
    );

    let inc_csv_text = fs::read_to_string(&inc_csv).expect("incomplete CSV must still be written");
    let inc_lines: Vec<&str> = inc_csv_text.lines().collect();
    assert_eq!(
        inc_lines[0],
        "scenario_id,gate,core_required,required_subchecks,rust_status,executed_observations,passed_subchecks,revision,profile,platform,verifier,evidence_detail"
    );
    assert_eq!(inc_lines.len(), 65, "header + 64 scenario rows");
    assert!(
        inc_lines.iter().any(|l| l.starts_with("R38,") && l.contains(",unverified,")),
        "R38 must be marked unverified in CSV"
    );
    assert!(
        inc_lines
            .iter()
            .any(|l| l.starts_with(&format!("{sub_id},")) && l.contains(",unverified,")),
        "{sub_id} must be marked unverified in CSV"
    );

    let inc_report: Value =
        serde_json::from_slice(&fs::read(&inc_json).expect("incomplete JSON must still be written"))
            .unwrap();
    assert_eq!(inc_report["schema_version"], "oath.contracts-evidence/v1");
    assert_eq!(inc_report["complete"], false);
    assert_eq!(inc_report["revision"], "deadbeef");
    assert_eq!(inc_report["executed_total"], 62);
    assert_eq!(inc_report["passed_subchecks"], 21);

    // B. Complete 64/64 + 22/22 synthetic ledger: exit 0, all 64 rows passed.
    let full_ledger = tmp.path().join("complete.jsonl");
    write_ledger_from_catalog(&full_ledger, None, None);
    let full_csv = tmp.path().join("complete.csv");
    let full_json = tmp.path().join("complete.json");
    let full_out = Command::new(bin)
        .args([
            "--verify-r19-ledger",
            full_ledger.to_str().unwrap(),
            "--export-contracts-csv",
            full_csv.to_str().unwrap(),
            "--export-contracts-json",
            full_json.to_str().unwrap(),
            "--revision",
            "cafebabe",
            "--profile",
            "rust-full",
            "--platform",
            "linux-x86_64",
            "--verifier",
            "oath-conformance",
        ])
        .output()
        .expect("run oath-conformance complete");
    assert_eq!(
        full_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&full_out.stderr)
    );
    let full_csv_text = fs::read_to_string(&full_csv).unwrap();
    let full_lines: Vec<&str> = full_csv_text.lines().collect();
    assert_eq!(full_lines.len(), 65);
    assert!(
        full_lines[1..].iter().all(|l| l.contains(",passed,")),
        "all 64 rows must be passed"
    );
    let full_report: Value = serde_json::from_slice(&fs::read(&full_json).unwrap()).unwrap();
    assert_eq!(full_report["schema_version"], "oath.contracts-evidence/v1");
    assert_eq!(full_report["complete"], true);
    assert_eq!(full_report["executed_total"], 64);
    assert_eq!(full_report["total"], 64);
    assert_eq!(full_report["executed_core"], 38);
    assert_eq!(full_report["core_total"], 38);
    assert_eq!(full_report["passed_subchecks"], 22);
    assert_eq!(full_report["total_subchecks"], 22);
    assert_eq!(full_report["scenarios"].as_array().unwrap().len(), 64);
}
