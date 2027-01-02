//! Integration tests ported faithfully from `cmd/oath/cli_test.go`.

use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use ed25519_dalek::SigningKey;
use git_core::{GitSession, Oid};
use oath_cli::{run, run_with_stdin};
use oath_core::{
    build_source_manifest, canonicalize_json, classify_diff, classify_zone, parse_policy,
    AssuranceDimensions, CLISummary, CaseOutcomeStatus, Counter, DeploymentMode, DomainVerdict,
    ExitCode, GateStatus, ImplOutcomePayload, InTotoStatement, InTotoSubject, IsolationProperties,
    IsolationTier, NullableError, ObservedCase, OracleControl, Policy, VerifierOutcome, Waiver,
    Zone, IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_VERIFIER_OUTCOME, PREDICATE_TYPE_WAIVER,
    REASON_ASSIGNMENT_MISSING, REASON_DUPLICATE_JSON_KEY, REASON_HEAD_ADVANCED,
    REASON_WAIVER_ALREADY_CONSUMED, SCHEMA_VERSION_POLICY, SCHEMA_VERSION_VERIFIER_OUTCOME,
    SCHEMA_VERSION_WAIVER, SSHSIG_NAMESPACE_VERIFIER, SSHSIG_NAMESPACE_WAIVER,
};
use oath_evidence::{
    generate_ed25519_keypair, parse_openssh_public_key, sign_statement,
    validate_admission_receipt,
};
use oath_gate::review::Store as ReviewStore;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

struct CliFixture {
    _repo_tmp: TempDir,
    _ext_tmp: TempDir,
    repo_dir: PathBuf,
    ext_dir: PathBuf,
    session: GitSession,
    base_oid: String,
    cand_oid: String,
    pol: Policy,
    ver_priv: SigningKey,
    ver_pub_line: String,
    ver_key_id: String,
    maint_priv: SigningKey,
    maint_key_id: String,
    signers_raw: Vec<u8>,
    platform: String,
}

fn default_platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    };
    format!("{os}/{arch}")
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, data).unwrap();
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

fn run_cli_stdin(args: &[&str], stdin_data: &str) -> (i32, String, String) {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut stdin = Cursor::new(stdin_data.as_bytes());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_stdin(&a, &mut stdin, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn must_decode_single_json<T: DeserializeOwned>(raw: &str) -> T {
    let mut stream = serde_json::Deserializer::from_str(raw).into_iter::<T>();
    let val = stream
        .next()
        .unwrap_or_else(|| panic!("stdout is empty, expected JSON\nraw: {raw:?}"))
        .unwrap_or_else(|e| panic!("stdout is not valid single JSON: {e}\nraw: {raw:?}"));
    let rest = raw[stream.byte_offset()..].trim();
    assert!(
        rest.is_empty(),
        "stdout contained trailing output after JSON object: {rest:?}\nraw: {raw:?}"
    );
    val
}

fn compute_spec_digest(pol: &Policy, manifest: &oath_core::SourceManifest) -> String {
    let mut entries: Vec<(&str, &str, &str, &str)> = Vec::new();
    for ent in &manifest.entries {
        if let Ok(raw_path) = base64::engine::general_purpose::STANDARD.decode(&ent.path_base64)
            && classify_zone(Some(pol), &String::from_utf8_lossy(&raw_path)) == Zone::SpecRoot
        {
            entries.push((&ent.path_base64, &ent.git_mode, &ent.object_type, &ent.sha256));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut h = Sha256::new();
    h.update(b"oath.spec-digest/v1\n");
    for (p, m, t, d) in entries {
        h.update(format!("{p}\t{m}\t{t}\t{d}\n").as_bytes());
    }
    hex::encode(h.finalize())
}

fn new_cli_fixture() -> CliFixture {
    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path().to_path_buf();
    let ext_dir = ext_tmp.path().to_path_buf();

    run_git(&repo_dir, &["init", "-b", "main"]);

    let (_ver_pub, ver_priv, ver_pub_line) = generate_ed25519_keypair();
    let (_, ver_key_id) = parse_openssh_public_key(&ver_pub_line).unwrap();
    let (_maint_pub, maint_priv, maint_pub_line) = generate_ed25519_keypair();
    let (_, maint_key_id) = parse_openssh_public_key(&maint_pub_line).unwrap();

    let signers_raw = format!(
        "verifier@example.com,role=verifier {ver_pub_line}\n\
         maint@example.com,role=maintainer {maint_pub_line}\n"
    )
    .into_bytes();

    let pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: "demo-proj".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: DeploymentMode::Observe.as_str().to_string(),
        strict_mode: false,
        trust_epoch: Counter(1),
        salt: "salt-test-001".to_string(),
        spec_root_prefixes: Some(vec![
            ".oath/spec-chain".to_string(),
            ".oath/policy.json".to_string(),
            ".oath/allowed_signers".to_string(),
            ".oath/revocations".to_string(),
        ]),
        evidence_prefixes: Some(vec![
            ".oath/evidence".to_string(),
            ".oath/receipts".to_string(),
            ".oath/audit".to_string(),
        ]),
        allow_submodules: false,
        allow_lfs: false,
        allow_multi_assignment: false,
        allow_cross_job_import: false,
        allow_selective_reuse: false,
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["go-test".to_string()]),
        hard_floors: AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier2 as i32,
            require_verified_tier2: true,
            oracle_independence: "protected_blackbox".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            min_bound: Counter(1),
            freshness_required: true,
            ..AssuranceDimensions::default()
        },
        default_new_case_floor: AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier2 as i32,
            require_verified_tier2: true,
            oracle_independence: "protected_blackbox".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            min_bound: Counter(1),
            freshness_required: true,
            ..AssuranceDimensions::default()
        },
        allowed_env_vars: None,
        pre_declared_platform_map: None,
        control_patterns: None,
        required_review_quorum: Counter(1),
        require_personal_sig: true,
        max_infra_retries: Counter(1),
        global_worker_budget: Counter(4),
        allow_solo_maintainer: false,
        digest: String::new(),
    };
    let pol_bytes = serde_json::to_vec_pretty(&pol).unwrap();

    write_file(&repo_dir.join(".oath/policy.json"), &pol_bytes);
    write_file(&repo_dir.join(".oath/allowed_signers"), &signers_raw);
    let oracles = vec![OracleControl {
        oracle_id: "orc-demo-1".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "assertion_failed".to_string(),
        expected_fail_reason: "assertion_failed".to_string(),
        premises_satisfiable: true,
        ..OracleControl::default()
    }];
    write_file(
        &repo_dir.join(".oath/oracles.json"),
        &serde_json::to_vec_pretty(&oracles).unwrap(),
    );
    write_file(&repo_dir.join("go.mod"), b"module example.com/demo\n\ngo 1.21\n");
    write_file(
        &repo_dir.join("demo.go"),
        b"package demo\n\nfunc Add(a, b int) int { return a + b }\n",
    );
    write_file(
        &repo_dir.join("demo_test.go"),
        b"package demo\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 { t.Fatal(\"bad\") }\n}\n",
    );

    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "base commit B"]);
    let base_oid = run_git(&repo_dir, &["rev-parse", "HEAD"]);

    run_git(&repo_dir, &["checkout", "-b", "cand"]);
    write_file(
        &repo_dir.join("demo.go"),
        b"package demo\n\nfunc Add(a, b int) int { return a + b + 0 }\n",
    );
    run_git(&repo_dir, &["add", "demo.go"]);
    run_git(&repo_dir, &["commit", "-m", "candidate commit C"]);
    let cand_oid = run_git(&repo_dir, &["rev-parse", "HEAD"]);

    let session = GitSession::open(&repo_dir).unwrap();
    let parsed_pol = parse_policy(&pol_bytes).unwrap();

    CliFixture {
        _repo_tmp: repo_tmp,
        _ext_tmp: ext_tmp,
        repo_dir,
        ext_dir,
        session,
        base_oid,
        cand_oid,
        pol: parsed_pol,
        ver_priv,
        ver_pub_line,
        ver_key_id,
        maint_priv,
        maint_key_id,
        signers_raw,
        platform: default_platform(),
    }
}

impl CliFixture {
    fn write_absent_assignments(&self, name: &str) -> PathBuf {
        let p = self.ext_dir.join(name);
        let store = ReviewStore::open(Some(&p)).unwrap();
        let snap = store.snapshot("snap-empty", &[]);
        write_file(&p, &serde_json::to_vec_pretty(&snap).unwrap());
        p
    }

    fn write_inventory(&self, name: &str, case_id: &str) -> PathBuf {
        let inv = oath_core::Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "go-core".to_string(),
            platform: self.platform.clone(),
            cases: vec![oath_core::InventoryCase {
                id: case_id.to_string(),
                suite: "example.com/demo".to_string(),
                leaf: "TestAdd".to_string(),
                purpose: "unit".to_string(),
                profile: "go-core".to_string(),
                commitment: AssuranceDimensions {
                    min_isolation_tier: IsolationTier::Tier2 as i32,
                    require_verified_tier2: true,
                    oracle_independence: "protected_blackbox".to_string(),
                    evidence_kind: "go_test_json".to_string(),
                    coverage_mode: "enumerated".to_string(),
                    min_bound: Counter(1),
                    freshness_required: true,
                    ..AssuranceDimensions::default()
                },
                ..oath_core::InventoryCase::default()
            }],
        };
        let p = self.ext_dir.join(name);
        write_file(&p, &serde_json::to_vec_pretty(&inv).unwrap());
        p
    }

    fn write_signed_outcome(
        &self,
        dir: &Path,
        filename: &str,
        cand_oid: &str,
        verdict: DomainVerdict,
        case_status: CaseOutcomeStatus,
    ) -> PathBuf {
        let oid = Oid::from_hex(cand_oid).unwrap();
        let snap = self.session.open_commit(oid).unwrap();
        let cand_manifest = build_source_manifest(&self.session, &snap, false, false)
            .unwrap()
            .manifest;
        let spec_digest = compute_spec_digest(&self.pol, &cand_manifest);
        let outcome = VerifierOutcome {
            schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
            project_id: self.pol.project_id.clone(),
            subject_kind: oath_core::SubjectKind::Implementation,
            manifest_digest: cand_manifest.digest.clone(),
            purpose: "unit".to_string(),
            group: "main-group".to_string(),
            obligation_revision: "rev-1".to_string(),
            dependency_manifest_digest: cand_manifest.digest.clone(),
            policy_digest: self.pol.digest.clone(),
            spec_identity: spec_digest,
            trust_epoch: self.pol.trust_epoch,
            salt: self.pol.salt.clone(),
            observable_inputs_digest: cand_manifest.digest.clone(),
            run_id: format!("run-{filename}"),
            shard_id: "shard-0".to_string(),
            verifier_id: "go-test".to_string(),
            verifier_binary_digest: "a".repeat(64),
            checker_id: "gotest".to_string(),
            checker_digest: "b".repeat(64),
            invocation_digest: "c".repeat(64),
            environment_digest: "d".repeat(64),
            platform: self.platform.clone(),
            profile: "go-core".to_string(),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: IsolationProperties {
                ephemeral_sandbox: true,
                read_only_inputs: true,
                private_writable_outputs: true,
                clean_home_tmp: true,
                network_denied: true,
                resource_limits_enforced: true,
                external_supervisor: true,
                ..IsolationProperties::default()
            },
            trust_domain: "ci-tier2".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: String::new(),
            toolchain_constraint: String::new(),
            proof_format: String::new(),
            oracle_independence: "protected_blackbox".to_string(),
            independent_observer: true,
            complete: true,
            bounds: Counter(1),
            seed: String::new(),
            replay_status: "not_applicable".to_string(),
            observed_assumptions: None,
            permitted_assumptions: None,
            observed_axioms: None,
            permitted_axioms: None,
            domain_verdict: verdict,
            execution_error: NullableError::null(),
            design: None,
            implementation: Some(ImplOutcomePayload {
                producing_commit: cand_oid.to_string(),
                candidate_tree: cand_manifest.tree_oid.clone(),
                source_manifest: cand_manifest.clone(),
                tested_object_digest: cand_manifest.digest.clone(),
                build_provenance_digest: String::new(),
                effective_config_digest: self.pol.digest.clone(),
                observable_git_inputs: None,
                expected_scope: Some(vec!["example.com/demo::TestAdd".to_string()]),
                observed_cases: Some(vec![ObservedCase {
                    id: "example.com/demo::TestAdd".to_string(),
                    package: "example.com/demo".to_string(),
                    test: "TestAdd".to_string(),
                    leaf: "TestAdd".to_string(),
                    purpose: "unit".to_string(),
                    status: case_status,
                    duration_ms: Counter(12),
                    terminal_count: Counter(1),
                    platform: self.platform.clone(),
                    independent: true,
                    event_id: "ev-1".to_string(),
                    diagnostic: String::new(),
                }]),
                case_claim_links: None,
            }),
        };
        let pred_raw = serde_json::to_vec(&outcome).unwrap();
        let pred_canon = canonicalize_json(&pred_raw).unwrap();
        let pred_val = serde_json::value::RawValue::from_string(String::from_utf8(pred_canon).unwrap()).unwrap();
        let mut digest = BTreeMap::new();
        digest.insert("sha256".to_string(), cand_manifest.digest.clone());
        let stmt = InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: cand_oid.to_string(),
                digest,
            }],
            predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
            predicate: pred_val,
        };
        let env = sign_statement(&stmt, SSHSIG_NAMESPACE_VERIFIER, &self.ver_key_id, &self.ver_priv)
            .unwrap();
        let p = dir.join(format!("{filename}.json"));
        write_file(&p, &serde_json::to_vec_pretty(&env).unwrap());
        p
    }
}

#[test]
fn version_and_help() {
    let (code, out, err) = run_cli(&["version"]);
    assert_eq!(code, 0, "err={err}");
    assert!(out.contains("oath "));

    let (code, out, _) = run_cli(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.contains("Usage:"));

    let (code, _, _) = run_cli(&["bogus"]);
    assert_eq!(code, ExitCode::Incomplete.as_i32());
}

#[test]
fn init_and_probe() {
    let f = new_cli_fixture();
    let init_path = f.ext_dir.join("starter-policy.json");

    let (code, out, err) = run_cli(&[
        "init",
        "--json",
        "--quiet",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--project",
        "demo",
        "--out",
        &init_path.to_string_lossy(),
    ]);
    assert_eq!(code, 0, "err={err}");
    assert!(err.is_empty(), "expected silent stderr with --quiet, got {err:?}");
    let isum: serde_json::Value = must_decode_single_json(&out);
    assert_eq!(isum["advisory"], true);
    assert_eq!(isum["trust_granted"], false);
    assert_eq!(isum["hooks_installed"], false);
    let raw = fs::read(&init_path).unwrap();
    parse_policy(&raw).expect("starter policy must parse cleanly");

    // Refuse overwrite -> exit 5.
    let (code, _, _) = run_cli(&["init", "--json", "--out", &init_path.to_string_lossy()]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32());

    // Probe.
    let (code, out, err) = run_cli(&[
        "probe",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--ref",
        "refs/heads/main",
    ]);
    assert_eq!(code, 0, "err={err}");
    let psum: serde_json::Value = must_decode_single_json(&out);
    assert_eq!(psum["scope"], "probe");
    assert_eq!(psum["git_meets_minimum"], true);
    assert_eq!(psum["mode"], "B1");
    assert_eq!(psum["qualified"], false);
}

#[test]
fn check_local_and_spec_proposal() {
    let f = new_cli_fixture();

    let (code, out, err) = run_cli(&[
        "check",
        "--json",
        "--quiet",
        "--no-cache",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--",
        "./...",
    ]);
    assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.scope, "check");
    assert_eq!(sum.mode, DeploymentMode::Local);
    assert_eq!(sum.status, GateStatus::Eligible);

    // --spec - valid proposal.
    let prop = r#"{"project_id":"demo-proj","clauses":[{"id":"C1","op":"add","summary":"new check"}],"affected_ids":["C1"]}"#;
    let (code, out, err) = run_cli_stdin(
        &[
            "check",
            "--spec",
            "-",
            "--json",
            "--repo",
            &f.repo_dir.to_string_lossy(),
        ],
        prop,
    );
    assert_eq!(code, 0, "out={out} err={err}");
    let ssum: serde_json::Value = must_decode_single_json(&out);
    assert_eq!(ssum["advisory"], true);
    assert_eq!(ssum["protected_status"], "ci_pending");
    assert!(!ssum["spec_revision"].as_str().unwrap_or("").is_empty());

    // --spec - duplicate JSON keys rejected with exit 5.
    let dup_prop = r#"{"project_id":"a","project_id":"b"}"#;
    let (code, out, _) = run_cli_stdin(&["check", "--spec", "-", "--json"], dup_prop);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.reason, REASON_DUPLICATE_JSON_KEY);

    // Failing test -> exit 1.
    run_git(&f.repo_dir, &["checkout", "-b", "fail-br", &f.cand_oid]);
    write_file(
        &f.repo_dir.join("demo.go"),
        b"package demo\n\nfunc Add(a, b int) int { return a - b }\n",
    );
    run_git(&f.repo_dir, &["add", "demo.go"]);
    run_git(&f.repo_dir, &["commit", "-m", "break add"]);
    let fail_oid = run_git(&f.repo_dir, &["rev-parse", "HEAD"]);

    let (code, out, err) = run_cli(&[
        "check",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &fail_oid,
        "--",
        "./...",
    ]);
    assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.status, GateStatus::Failed);
}

#[test]
fn gate_exit_codes_and_purity() {
    let f = new_cli_fixture();
    let inv_path = f.write_inventory("inv.json", "example.com/demo::TestAdd");
    let assign_path = f.write_absent_assignments("assignments.json");
    let pass_out_dir = f.ext_dir.join("outcomes-pass");
    f.write_signed_outcome(
        &pass_out_dir,
        "o1",
        &f.cand_oid,
        DomainVerdict::Pass,
        CaseOutcomeStatus::Pass,
    );

    // 1. Eligible (exit 0) -> writes valid receipt, does NOT write eval.
    let receipt_path = f.ext_dir.join("receipt.json");
    let eval_path = f.ext_dir.join("eval-eligible.json");
    let (code, out, err) = run_cli(&[
        "gate",
        "--json",
        "--quiet",
        "--mode",
        "B2",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--ref",
        "refs/heads/main",
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &pass_out_dir.to_string_lossy(),
        "--out-receipt",
        &receipt_path.to_string_lossy(),
        "--out-eval",
        &eval_path.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    assert!(err.is_empty(), "expected empty stderr with --quiet, got {err:?}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.scope, "gate");
    assert_eq!(sum.mode, DeploymentMode::Enforced);
    assert_eq!(sum.status, GateStatus::Eligible);
    assert!(!sum.receipt_hash.is_empty());
    let rec_raw = fs::read(&receipt_path).unwrap();
    validate_admission_receipt(&rec_raw).expect("receipt must pass strict validation");
    assert!(!eval_path.exists(), "eval file must NOT be written when eligible");

    // 2. Failed (exit 1) -> writes eval, does NOT write receipt.
    let fail_out_dir = f.ext_dir.join("outcomes-fail");
    f.write_signed_outcome(
        &fail_out_dir,
        "o1",
        &f.cand_oid,
        DomainVerdict::Fail,
        CaseOutcomeStatus::Fail,
    );
    let receipt_path2 = f.ext_dir.join("receipt-fail.json");
    let eval_path2 = f.ext_dir.join("eval-fail.json");
    let (code, out, err) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &fail_out_dir.to_string_lossy(),
        "--out-receipt",
        &receipt_path2.to_string_lossy(),
        "--out-eval",
        &eval_path2.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.status, GateStatus::Failed);
    assert!(!receipt_path2.exists());
    assert!(eval_path2.exists());

    // 3. Incomplete (exit 2) when --assignments omitted (R38).
    let (code, out, _) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--outcomes-dir",
        &pass_out_dir.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.reason, REASON_ASSIGNMENT_MISSING);

    // 4. Review required (exit 3) on control change, cleared with signed DSSE waiver (exit 0).
    run_git(&f.repo_dir, &["checkout", "-b", "ctrl-br", &f.base_oid]);
    write_file(&f.repo_dir.join("Makefile"), b"all:\n\t@true\n");
    run_git(&f.repo_dir, &["add", "Makefile"]);
    run_git(&f.repo_dir, &["commit", "-m", "touch control Makefile"]);
    let ctrl_oid = run_git(&f.repo_dir, &["rev-parse", "HEAD"]);

    let ctrl_out_dir = f.ext_dir.join("outcomes-ctrl");
    f.write_signed_outcome(
        &ctrl_out_dir,
        "o1",
        &ctrl_oid,
        DomainVerdict::Pass,
        CaseOutcomeStatus::Pass,
    );

    let (code, out, err) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &ctrl_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &ctrl_out_dir.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::ReviewRequired.as_i32(), "out={out} err={err}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.status, GateStatus::ReviewRequired);

    let ctrl_snap = f
        .session
        .open_commit(Oid::from_hex(&ctrl_oid).unwrap())
        .unwrap();
    let ctrl_manifest = build_source_manifest(&f.session, &ctrl_snap, false, false)
        .unwrap()
        .manifest;
    let base_snap = f
        .session
        .open_commit(Oid::from_hex(&f.base_oid).unwrap())
        .unwrap();
    let base_manifest = build_source_manifest(&f.session, &base_snap, false, false)
        .unwrap()
        .manifest;
    let diff_report = f
        .session
        .diff_trees(
            base_snap.tree_oid,
            ctrl_snap.tree_oid,
            git_core::DiffBackendPolicy::Auto,
        )
        .unwrap();
    let diff_entries = oath_core::normalize_diff(&diff_report.entries).unwrap();
    let diff_class = classify_diff(Some(&f.pol), &diff_entries, Some(&ctrl_manifest)).unwrap();

    let maint_key_path = f.ext_dir.join("maint.key");
    write_file(&maint_key_path, hex::encode(f.maint_priv.to_bytes()).as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&maint_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let waivers_dir = f.ext_dir.join("waivers");
    let waiver_file = waivers_dir.join("w1.json");
    let pol_file = f.ext_dir.join("pol.json");
    run_git(&f.repo_dir, &["checkout", "main"]);
    let pol_raw = fs::read(f.repo_dir.join(".oath/policy.json")).unwrap();
    write_file(&pol_file, &pol_raw);
    run_git(&f.repo_dir, &["checkout", "ctrl-br"]);

    let base_spec_digest = compute_spec_digest(&f.pol, &base_manifest);
    let ctrl_spec_digest = compute_spec_digest(&f.pol, &ctrl_manifest);
    let expires = (Utc::now() + ChronoDuration::hours(1)).to_rfc3339();

    let (code, out, err) = run_cli(&[
        "waive",
        "--create",
        "--json",
        "--key",
        &maint_key_path.to_string_lossy(),
        "--key-id",
        &f.maint_key_id,
        "--policy",
        &pol_file.to_string_lossy(),
        "--out",
        &waiver_file.to_string_lossy(),
        "--waiver-id",
        "w-ctrl-1",
        "--project",
        &f.pol.project_id,
        "--ref",
        &f.pol.target_ref,
        "--base",
        &f.base_oid,
        "--candidate",
        &ctrl_oid,
        "--tree",
        &ctrl_manifest.tree_oid,
        "--diff",
        &diff_class.diff_digest,
        "--old-policy",
        &f.pol.digest,
        "--new-policy",
        &f.pol.digest,
        "--old-spec",
        &base_spec_digest,
        "--new-spec",
        &ctrl_spec_digest,
        "--affected-control",
        "Makefile",
        "--permitted-change",
        "add_build_target",
        "--reason",
        "approved makefile target",
        "--signer-id",
        "maint@example.com",
        "--signer-role",
        "maintainer",
        "--personal-proof-ref",
        "ssh:maint-proof-1",
        "--expires",
        &expires,
    ]);
    assert_eq!(code, 0, "waive --create failed: out={out} err={err}");

    let signers_file = f.ext_dir.join("allowed_signers");
    write_file(&signers_file, &f.signers_raw);
    let (code, out, err) = run_cli(&[
        "waive",
        "--verify",
        &waiver_file.to_string_lossy(),
        "--json",
        "--allowed-signers",
        &signers_file.to_string_lossy(),
        "--policy",
        &pol_file.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &ctrl_oid,
        "--tree",
        &ctrl_manifest.tree_oid,
        "--diff",
        &diff_class.diff_digest,
    ]);
    assert_eq!(code, 0, "waive --verify failed: out={out} err={err}");

    let binding_store_path = f.ext_dir.join("bindings.json");
    let (code, out, err) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &ctrl_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &ctrl_out_dir.to_string_lossy(),
        "--waivers-dir",
        &waivers_dir.to_string_lossy(),
        "--binding-store",
        &binding_store_path.to_string_lossy(),
        "--consume-waivers",
    ]);
    assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");

    // Replaying consumed one-use waiver rejected (exit 3).
    let (code, out, err) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &ctrl_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &ctrl_out_dir.to_string_lossy(),
        "--waivers-dir",
        &waivers_dir.to_string_lossy(),
        "--binding-store",
        &binding_store_path.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::ReviewRequired.as_i32(), "out={out} err={err}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.reason, REASON_WAIVER_ALREADY_CONSUMED);

    // 5. Stale (exit 4) when live head moved.
    let (code, out, err) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--live-head",
        &ctrl_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &pass_out_dir.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::Stale.as_i32(), "out={out} err={err}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.reason, REASON_HEAD_ADVANCED);
    assert!(sum.retryable);

    // 6a. Prohibited file (conftest.py) -> exit 5.
    run_git(&f.repo_dir, &["checkout", "-b", "evil-br", &f.base_oid]);
    write_file(&f.repo_dir.join("conftest.py"), b"# evil\n");
    run_git(&f.repo_dir, &["add", "conftest.py"]);
    run_git(&f.repo_dir, &["commit", "-m", "add conftest.py"]);
    let evil_oid = run_git(&f.repo_dir, &["rev-parse", "HEAD"]);
    let (code, out, _) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &evil_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    let sum: CLISummary = must_decode_single_json(&out);
    assert_eq!(sum.status, GateStatus::PolicyViolation);

    // 6b. Weaker --policy rejected -> exit 5.
    let mut weak_pol = f.pol.clone();
    weak_pol.digest.clear();
    weak_pol.hard_floors.min_isolation_tier = IsolationTier::Tier0 as i32;
    weak_pol.hard_floors.require_verified_tier2 = false;
    let weak_path = f.ext_dir.join("weak-policy.json");
    write_file(&weak_path, &serde_json::to_vec_pretty(&weak_pol).unwrap());
    let (code, out, _) = run_cli(&[
        "gate",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--policy",
        &weak_path.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");

    // 6c. --gotest-json rejected in B2 mode -> exit 5.
    let gotest_file = f.ext_dir.join("gt.json");
    write_file(
        &gotest_file,
        b"{\"Action\":\"pass\",\"Package\":\"example.com/demo\",\"Test\":\"TestAdd\"}\n",
    );
    let (code, out, _) = run_cli(&[
        "gate",
        "--json",
        "--mode",
        "B2",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--gotest-json",
        &gotest_file.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
}

#[test]
fn waive_agent_role_rejected() {
    let (_, priv_key, _) = generate_ed25519_keypair();
    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("agent.key");
    fs::write(&key_path, hex::encode(priv_key.to_bytes())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (code, out, _) = run_cli(&[
        "waive",
        "--create",
        "--json",
        "--key",
        &key_path.to_string_lossy(),
        "--waiver-id",
        "w-agent",
        "--base",
        &"1".repeat(40),
        "--candidate",
        &"2".repeat(40),
        "--tree",
        &"3".repeat(40),
        "--diff",
        &"4".repeat(64),
        "--signer-role",
        "agent",
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
}

#[test]
fn git_oath_subcommand_dispatch() {
    let f = new_cli_fixture();
    let bin_dir = TempDir::new().unwrap();
    let oath_bin = Path::new(env!("CARGO_BIN_EXE_oath"));
    let git_oath_bin = bin_dir.path().join("git-oath");
    #[cfg(unix)]
    std::os::unix::fs::symlink(oath_bin, &git_oath_bin).unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new("git")
        .args([
            "oath",
            "probe",
            "--json",
            "--repo",
            &f.repo_dir.to_string_lossy(),
            "--ref",
            "refs/heads/main",
        ])
        .env("PATH", path_env)
        .output()
        .expect("run git oath probe");
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let psum: serde_json::Value = must_decode_single_json(&String::from_utf8(out.stdout).unwrap());
    assert_eq!(psum["scope"], "probe");
    assert_eq!(psum["git_meets_minimum"], true);
    assert_eq!(psum["mode"], "B1");
}

#[test]
fn cli_security_hardening_regressions() {
    let f = new_cli_fixture();
    let inv_path = f.write_inventory("inv.json", "example.com/demo::TestAdd");
    let assign_path = f.write_absent_assignments("assignments.json");
    let pass_out_dir = f.ext_dir.join("outcomes-sec-pass");
    f.write_signed_outcome(
        &pass_out_dir,
        "o1",
        &f.cand_oid,
        DomainVerdict::Pass,
        CaseOutcomeStatus::Pass,
    );

    // P0-01: --allowed-signers override forbidden in Mode B2 (exit 5).
    let atk_signers = f.ext_dir.join("atk_signers");
    write_file(&atk_signers, &f.signers_raw);
    let (code, out, _) = run_cli(&[
        "gate",
        "--json",
        "--mode",
        "B2",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--allowed-signers",
        &atk_signers.to_string_lossy(),
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &pass_out_dir.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P0-01: out={out}");

    // P0-01: .oath/revocations on protected base B revokes verifier key.
    run_git(&f.repo_dir, &["checkout", "main"]);
    write_file(
        &f.repo_dir.join(".oath/revocations"),
        format!("verifier@example.com,role=verifier {}\n", f.ver_pub_line).as_bytes(),
    );
    run_git(&f.repo_dir, &["add", ".oath/revocations"]);
    run_git(&f.repo_dir, &["commit", "-m", "revoke verifier"]);
    let rev_base_oid = run_git(&f.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&f.repo_dir, &["checkout", "cand"]);
    let (code, out, _) = run_cli(&[
        "gate",
        "--json",
        "--mode",
        "B2",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &rev_base_oid,
        "--candidate",
        &f.cand_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &pass_out_dir.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P0-01 rev: out={out}");

    // P2-04: positional arg starting with '-' rejected in check.
    let (code, out, _) = run_cli(&[
        "check",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--",
        "-count=0",
        "./...",
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P2-04: out={out}");

    // P1-02: check --candidate ignores dirty working tree.
    write_file(
        &f.repo_dir.join("demo.go"),
        b"package demo\n\nfunc Add(a, b int) int { return 999999 }\n",
    );
    let (code, out, err) = run_cli(&[
        "check",
        "--json",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--",
        "./...",
    ]);
    assert_eq!(code, ExitCode::Success.as_i32(), "P1-02: out={out} err={err}");

    // P1-17: live head == candOID != baseOID must report stale (exit 4).
    run_git(&f.repo_dir, &["checkout", "--force", "main"]);
    run_git(&f.repo_dir, &["reset", "--hard", &f.cand_oid]);
    let (code, out, _) = run_cli(&[
        "gate",
        "--json",
        "--mode",
        "B2",
        "--repo",
        &f.repo_dir.to_string_lossy(),
        "--ref",
        "refs/heads/main",
        "--base",
        &f.base_oid,
        "--candidate",
        &f.cand_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &pass_out_dir.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::Stale.as_i32(), "P1-17: out={out}");

    // P1-19: waive --verify rejects structural defects even without --policy.
    let bad_waiver = Waiver {
        schema_version: SCHEMA_VERSION_WAIVER.to_string(),
        waiver_id: "w-bad-generic".to_string(),
        project_id: "demo-proj".to_string(),
        target_ref: "refs/heads/main".to_string(),
        base_commit: f.base_oid.clone(),
        candidate_commit: f.cand_oid.clone(),
        tree_digest: "1".repeat(40),
        diff_digest: "2".repeat(64),
        old_policy_digest: f.pol.digest.clone(),
        new_policy_digest: f.pol.digest.clone(),
        old_spec_digest: "s1".to_string(),
        new_spec_digest: "s1".to_string(),
        affected_cases: None,
        affected_controls: Some(vec!["Makefile".to_string()]),
        permitted_change: "*".to_string(),
        reason: "generic bypass attempt".to_string(),
        signer_id: "maint@example.com".to_string(),
        signer_role: "maintainer".to_string(),
        personal_proof_ref: String::new(),
        quorum_signers: None,
        expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
        one_use: false,
        distinct_from_meaning: true,
    };
    let bw_raw = serde_json::to_vec(&bad_waiver).unwrap();
    let bw_canon = canonicalize_json(&bw_raw).unwrap();
    let bw_hex = hex::encode(Sha256::digest(&bw_canon));
    let bw_val = serde_json::value::RawValue::from_string(String::from_utf8(bw_canon).unwrap()).unwrap();
    let mut subj_digest = BTreeMap::new();
    subj_digest.insert("sha256".to_string(), bw_hex);
    let bw_stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: bad_waiver.waiver_id.clone(),
            digest: subj_digest,
        }],
        predicate_type: PREDICATE_TYPE_WAIVER.to_string(),
        predicate: bw_val,
    };
    let bw_env = sign_statement(
        &bw_stmt,
        SSHSIG_NAMESPACE_WAIVER,
        &f.maint_key_id,
        &f.maint_priv,
    )
    .unwrap();
    let bw_path = f.ext_dir.join("bad-waiver.json");
    write_file(&bw_path, &serde_json::to_vec(&bw_env).unwrap());
    let signers_file = f.ext_dir.join("sec-allowed_signers");
    write_file(&signers_file, &f.signers_raw);
    let (code, out, _) = run_cli(&[
        "waive",
        "--verify",
        &bw_path.to_string_lossy(),
        "--json",
        "--allowed-signers",
        &signers_file.to_string_lossy(),
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P1-19: out={out}");
}
