//! Full port of `cmd/oath/cli_phases_test.go` exercising `oath_cli::run`
//! (and `env!("CARGO_BIN_EXE_oath")` when stdin is piped).

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use chrono::{Duration, TimeZone, Utc};
use ed25519_dalek::SigningKey;
use git_core::GitSession;
use oath_core::jcs::{canonical_json_and_sha256, sha256_hex};
use oath_core::spec::graph::{ContractGraph, Node, NodeType, SCHEMA_VERSION_SPEC_CHANGE};
use oath_core::spec::roundtrip::{RoundtripInput, StatementMapping};
use oath_core::{
    build_source_manifest, classify_zone, compute_authoritative_view_digest,
    compute_tree_content_canonical, AssuranceDimensions, AssignmentSnapshot, AuthoritativeView,
    CLISummary, CaseOutcomeStatus, Counter, DSSEEnvelope, DeploymentMode, DomainVerdict, ExitCode,
    GateEvaluation, GateStatus, InTotoStatement, Inventory, InventoryCase, IsolationProperties,
    IsolationTier, ObservedCase, OracleControl, Policy, SourceManifest, VerifierOutcome, Zone,
    REASON_ASSIGNMENT_ADVANCED, REASON_ASSIGNMENT_PENDING, REASON_ESCAPING_SYMLINK_OR_COLLISION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_POLICY_VIOLATION, REASON_WAIVER_ALREADY_CONSUMED,
    SCHEMA_VERSION_ADMISSION, SCHEMA_VERSION_POLICY, SSHSIG_NAMESPACE_APPROVAL,
};
use oath_evidence::{
    audit_id_from_digest, generate_ed25519_keypair, parse_openssh_public_key, read_audit_record,
    sign_admission_receipt_envelope, sign_sshsig,
};
use oath_gate::formal::lean::{
    default_permitted_axioms, AuditReport, AuditSpec, ChallengeAuth, ComparatorEvidence, DeclGraph,
    DeclNode, LeanCheckerEvidence, LeanPolicy, MIN_LEAN_VERSION, SCHEMA_VERSION_AUDIT_SPEC,
};
use oath_gate::formal::smt::{
    SATResult, SMTResult, UNSATProofEvidence, CHECKER_CARCARA, CHECKER_ETHOS, PROOF_FORMAT_ALETHE,
    PROOF_FORMAT_CPC, SOLVER_CVC5, SOLVER_Z3,
};
use oath_publish::evaluation_journal_path;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Local JSON summary decoders matching Go CLI output schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AttestSummary {
    scope: String,
    mode: DeploymentMode,
    status: GateStatus,
    reason: String,
    #[serde(default)]
    retryable: bool,
    #[serde(default)]
    run_id: String,
    #[serde(default)]
    actual_isolation_tier: u8,
    #[serde(default)]
    domain_verdict: Option<DomainVerdict>,
    #[serde(default)]
    complete: bool,
    #[serde(default)]
    reused: bool,
    #[serde(default)]
    out_path: String,
    #[serde(default)]
    audit_record_digest: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct PublishSummary {
    scope: String,
    mode: DeploymentMode,
    status: GateStatus,
    reason: String,
    #[serde(default)]
    retryable: bool,
    #[serde(default)]
    binding_created: bool,
    #[serde(default)]
    landed: bool,
    #[serde(default)]
    atomic_push: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct CheckpointRecordLite {
    commit_oid: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AttemptSummary {
    scope: String,
    action: String,
    status: GateStatus,
    reason: String,
    #[serde(default)]
    rebuilt_count: usize,
    #[serde(default)]
    checkpoint: Option<CheckpointRecordLite>,
    #[serde(default)]
    checkpoints: Vec<CheckpointRecordLite>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct RoundtripSummaryLite {
    #[serde(default)]
    used_translation_llm: bool,
    #[serde(default)]
    equivalence_query: String,
    #[serde(default)]
    premise_sat_query: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct FormalSummary {
    scope: String,
    action: String,
    status: GateStatus,
    reason: String,
    #[serde(default)]
    lean: Option<AuditReport>,
    #[serde(default)]
    smt_unsat: Option<SMTResult>,
    #[serde(default)]
    smt_sat: Option<SATResult>,
    #[serde(default)]
    roundtrip: Option<RoundtripSummaryLite>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ProbeSummary {
    scope: String,
    mode: DeploymentMode,
    status: GateStatus,
    reason: String,
    #[serde(default)]
    qualified: bool,
    #[serde(default)]
    owner_type: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HistoryPersistentFailure {
    project_id: String,
    effective_input_digest: String,
    originating_run_id: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HistorySchedulerGroup {
    project_id: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HistorySummary {
    scope: String,
    status: GateStatus,
    reason: String,
    total_evaluations: usize,
    returned: usize,
    #[serde(default)]
    evaluations: Vec<GateEvaluation>,
    #[serde(default)]
    persistent_failures: Vec<HistoryPersistentFailure>,
    #[serde(default)]
    scheduler_groups: Vec<HistorySchedulerGroup>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct SpecCheckSummary {
    scope: String,
    local_status: String,
    #[serde(default)]
    derived_obligations: Vec<serde_json::Value>,
    #[serde(default)]
    open_decisions: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct SpecProposalRequest {
    project_id: String,
    graph: ContractGraph,
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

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

fn sha256_hex_str(b: &[u8]) -> String {
    sha256_hex(b)
}

fn write_file(path: impl AsRef<Path>, data: &[u8]) {
    let p = path.as_ref();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(p, data).expect("write file");
}

fn write_ed25519_key_pem(path: impl AsRef<Path>, key: &SigningKey) {
    // RFC 8410 Ed25519 PKCS#8 v1 DER prefix (16 bytes) + 32-byte seed.
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(&key.to_bytes());
    let b64 = BASE64_STD.encode(&der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    write_file(path.as_ref(), pem.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path.as_ref(), fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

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
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = oath_cli::run(&a, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn run_cli_with_stdin(args: &[&str], stdin_data: &[u8]) -> (i32, String, String) {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut cursor = std::io::Cursor::new(stdin_data);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = oath_cli::run_with_stdin(&a, &mut cursor, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn must_decode_single_json<T: DeserializeOwned>(raw: &str) -> T {
    let trimmed = raw.trim();
    let mut de = serde_json::Deserializer::from_str(trimmed);
    let val = T::deserialize(&mut de)
        .unwrap_or_else(|e| panic!("failed to decode single JSON ({e}): {raw}"));
    de.end()
        .unwrap_or_else(|e| panic!("trailing data after JSON object ({e}): {raw}"));
    val
}

fn empty_policy() -> Policy {
    serde_json::from_str("{}").expect("empty policy")
}

fn compute_spec_digest_local(pol: Option<&Policy>, manifest: Option<&SourceManifest>) -> String {
    let mut entries: Vec<(&str, &str, &str, &str)> = Vec::new();
    if let Some(m) = manifest {
        for ent in &m.entries {
            if let Ok(raw_path) = BASE64_STD.decode(&ent.path_base64) {
                let path_str = String::from_utf8_lossy(&raw_path);
                if classify_zone(pol, &path_str) == Zone::SpecRoot {
                    entries.push((
                        &ent.path_base64,
                        &ent.git_mode,
                        &ent.object_type,
                        &ent.sha256,
                    ));
                }
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut hasher = Sha256::new();
    hasher.update(b"oath.spec-digest/v1\n");
    for (p, mode, ot, h) in entries {
        hasher.update(format!("{p}\t{mode}\t{ot}\t{h}\n").as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn hard_floors_go_tier2() -> AssuranceDimensions {
    AssuranceDimensions {
        min_isolation_tier: 2,
        require_verified_tier2: true,
        oracle_independence: "protected_blackbox".to_string(),
        evidence_kind: "go_test_json".to_string(),
        coverage_mode: "enumerated".to_string(),
        min_bound: Counter(1),
        freshness_required: true,
        ..AssuranceDimensions::default()
    }
}

fn full_tier2_props() -> IsolationProperties {
    IsolationProperties {
        ephemeral_sandbox: true,
        read_only_inputs: true,
        private_writable_outputs: true,
        clean_home_tmp: true,
        network_denied: true,
        resource_limits_enforced: true,
        external_supervisor: true,
        held_out_controller: false,
    }
}

fn bwrap_available() -> bool {
    oath_verifier::probe_tier2().is_ok()
}

// ---------------------------------------------------------------------------
// Minimal pure-std mock HTTP server (replaces Go httptest.NewServer)
// ---------------------------------------------------------------------------

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut conn) = stream else {
                    continue;
                };
                let h = Arc::clone(&handler);
                let _ = handle_http_conn(&mut conn, &*h);
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> &str {
        &self.addr
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(hp) = self.addr.strip_prefix("http://") {
            let _ = TcpStream::connect(hp);
        }
        if let Some(j) = self.handle.take() {
            let _ = j.join();
        }
    }
}

fn handle_http_conn<F>(stream: &mut TcpStream, handler: &F) -> std::io::Result<()>
where
    F: Fn(&str, &str) -> (u16, String),
{
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let first_line = headers.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");
    let path = full_path.split('?').next().unwrap_or(full_path);

    let mut content_len = 0usize;
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let already_read = buf.len().saturating_sub(header_end);
    if already_read < content_len {
        let mut remaining = vec![0u8; content_len - already_read];
        stream.read_exact(&mut remaining)?;
    }

    let (status, body) = handler(method, path);
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Status",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

// ---------------------------------------------------------------------------
// 1. TestEndToEndB2AttestGatePublishAtomicPush
// ---------------------------------------------------------------------------

#[test]
fn test_end_to_end_b2_attest_gate_publish_atomic_push() {
    if !bwrap_available() {
        eprintln!("SKIP: Tier-2 bwrap unavailable");
        return;
    }

    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let ext_dir = ext_tmp.path();
    let bare_remote = ext_dir.join("remote.git");

    run_git(repo_dir, &["init", "-b", "main"]);
    run_git(
        ext_dir,
        &["init", "--bare", "-b", "main", &bare_remote.to_string_lossy()],
    );

    let (_, ver_priv, ver_pub_line) = generate_ed25519_keypair();
    let (_, ver_key_id) = parse_openssh_public_key(&ver_pub_line).unwrap();
    let ver_key_path = ext_dir.join("verifier.pem");
    write_ed25519_key_pem(&ver_key_path, &ver_priv);

    let (_, pub_priv, pub_pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_pub_line).unwrap();
    let pub_key_path = ext_dir.join("publisher.pem");
    write_ed25519_key_pem(&pub_key_path, &pub_priv);

    let signers_raw = format!(
        "verifier@example.com,role=verifier {ver_pub_line}\npublisher@example.com,role=publisher {pub_pub_line}\n"
    );

    let pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: "e2e-b2-proj".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        trust_epoch: Counter(1),
        salt: "e2e-salt-b2-001".to_string(),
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
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["gotest-tier2".to_string()]),
        hard_floors: hard_floors_go_tier2(),
        default_new_case_floor: hard_floors_go_tier2(),
        required_review_quorum: Counter(1),
        require_personal_sig: true,
        max_infra_retries: Counter(1),
        global_worker_budget: Counter(4),
        ..empty_policy()
    };
    let oracles = vec![OracleControl {
        oracle_id: "orc-e2e-1".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "assertion_failed".to_string(),
        expected_fail_reason: "assertion_failed".to_string(),
        premises_satisfiable: true,
        ..OracleControl::default()
    }];

    write_file(
        repo_dir.join(".oath/policy.json"),
        &serde_json::to_vec_pretty(&pol).unwrap(),
    );
    write_file(repo_dir.join(".oath/allowed_signers"), signers_raw.as_bytes());
    write_file(
        repo_dir.join(".oath/oracles.json"),
        &serde_json::to_vec_pretty(&oracles).unwrap(),
    );
    write_file(
        repo_dir.join(".oath/spec-chain/core.md"),
        b"# Core Spec\nAdd returns a + b.\n",
    );
    write_file(repo_dir.join("go.mod"), b"module example.com/e2e\n\ngo 1.21\n");
    write_file(
        repo_dir.join("calc.go"),
        b"package e2e\n\nfunc Add(a, b int) int { return a + b }\n",
    );
    write_file(
        repo_dir.join("calc_test.go"),
        b"package e2e\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 { t.Fatal(\"bad\") }\n}\n",
    );

    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "base B"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    run_git(
        repo_dir,
        &["push", &bare_remote.to_string_lossy(), "main:refs/heads/main"],
    );

    run_git(repo_dir, &["checkout", "-b", "cand"]);
    write_file(
        repo_dir.join("calc.go"),
        b"package e2e\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n",
    );
    run_git(repo_dir, &["add", "calc.go"]);
    run_git(repo_dir, &["commit", "-m", "candidate C"]);
    let cand_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    // P2-04: Leading '-' positional package arg must be rejected with exit 5.
    {
        let (code, out, err) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--",
            "-exec=evil",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert_eq!(sum.status, GateStatus::PolicyViolation);
        assert_eq!(sum.reason, REASON_POLICY_VIOLATION);
    }

    let inv_path = ext_dir.join("inventory.json");
    let inv = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: "go-core".to_string(),
        platform: default_platform(),
        cases: vec![InventoryCase {
            id: "example.com/e2e/TestAdd".to_string(),
            suite: "example.com/e2e".to_string(),
            leaf: "TestAdd".to_string(),
            purpose: "contract".to_string(),
            profile: "go-core".to_string(),
            commitment: hard_floors_go_tier2(),
            ..InventoryCase::default()
        }],
    };
    write_file(&inv_path, &serde_json::to_vec_pretty(&inv).unwrap());

    // Step 1: attest inside real bwrap Tier-2 sandbox.
    let outcomes_dir = ext_dir.join("outcomes");
    fs::create_dir_all(&outcomes_dir).unwrap();
    let env_path = outcomes_dir.join("outcome.json");
    let (att_code, att_out, att_err) = run_cli(&[
        "attest",
        "--json",
        "--repo",
        &repo_dir.to_string_lossy(),
        "--base",
        &base_oid,
        "--candidate",
        &cand_oid,
        "--key",
        &ver_key_path.to_string_lossy(),
        "--key-id",
        &ver_key_id,
        "--verifier-id",
        "gotest-tier2",
        "--profile",
        "go-core",
        "--purpose",
        "contract",
        "--inventory",
        &inv_path.to_string_lossy(),
        "--out",
        &env_path.to_string_lossy(),
        "--no-cache",
        "--",
        ".",
    ]);
    assert_eq!(att_code, ExitCode::Success.as_i32(), "out={att_out} err={att_err}");
    let att_sum: AttestSummary = must_decode_single_json(&att_out);
    assert_eq!(att_sum.status, GateStatus::Eligible);
    assert_eq!(att_sum.actual_isolation_tier, IsolationTier::Tier2 as u8);
    assert_eq!(att_sum.domain_verdict, Some(DomainVerdict::Pass));
    assert!(att_sum.complete);

    // Step 2: feed DSSE envelope into gate --mode B2 --json.
    let assign_path = ext_dir.join("assignments.json");
    let assign_snap = AssignmentSnapshot {
        snapshot_id: "snap-empty".to_string(),
        authoritative_lookup: true,
        authoritative_absent: true,
        assignments: None,
    };
    write_file(&assign_path, &serde_json::to_vec_pretty(&assign_snap).unwrap());

    let receipt_path = ext_dir.join("receipt.json");
    let (gate_code, gate_out, gate_err) = run_cli(&[
        "gate",
        "--mode",
        "B2",
        "--json",
        "--repo",
        &repo_dir.to_string_lossy(),
        "--ref",
        "refs/heads/main",
        "--base",
        &base_oid,
        "--candidate",
        &cand_oid,
        "--inventory",
        &inv_path.to_string_lossy(),
        "--assignments",
        &assign_path.to_string_lossy(),
        "--outcomes-dir",
        &outcomes_dir.to_string_lossy(),
        "--out-receipt",
        &receipt_path.to_string_lossy(),
        "--receipt-key",
        &pub_key_path.to_string_lossy(),
        "--receipt-key-id",
        &pub_key_id,
    ]);
    assert_eq!(gate_code, ExitCode::Success.as_i32(), "out={gate_out} err={gate_err}");
    let gate_sum: CLISummary = must_decode_single_json(&gate_out);
    assert_eq!(gate_sum.status, GateStatus::Eligible);

    // Reject non-refs/heads/* --ledger-ref and invalid refs/heads/foo..bar BEFORE burning binding.
    let store_path = ext_dir.join("bindings.json");
    for bad_ledger in ["refs/oath/ledger", "refs/heads/foo..bar"] {
        let (bad_code, bad_out, bad_err) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &receipt_path.to_string_lossy(),
            "--binding-store",
            &store_path.to_string_lossy(),
            "--atomic-push",
            "--remote",
            &bare_remote.to_string_lossy(),
            "--ledger-ref",
            bad_ledger,
        ]);
        assert_eq!(
            bad_code,
            ExitCode::PolicyViolation.as_i32(),
            "bad_ledger={bad_ledger} out={bad_out} err={bad_err}"
        );
        let bad_sum: PublishSummary = must_decode_single_json(&bad_out);
        assert!(
            !bad_sum.binding_created,
            "bad --ledger-ref {bad_ledger} must NOT burn a binding slot"
        );
    }

    // Step 3: publish --json --atomic-push --remote <bare-remote>.
    let (pub_code, pub_out, pub_err) = run_cli(&[
        "publish",
        "--json",
        "--repo",
        &repo_dir.to_string_lossy(),
        "--receipt",
        &receipt_path.to_string_lossy(),
        "--binding-store",
        &store_path.to_string_lossy(),
        "--atomic-push",
        "--remote",
        &bare_remote.to_string_lossy(),
    ]);
    assert_eq!(pub_code, ExitCode::Success.as_i32(), "out={pub_out} err={pub_err}");
    let pub_sum: PublishSummary = must_decode_single_json(&pub_out);
    assert_eq!(pub_sum.status, GateStatus::Landed);
    assert!(pub_sum.landed);
    assert!(pub_sum.atomic_push);
    assert!(pub_sum.binding_created);

    let remote_head = run_git(
        ext_dir,
        &[
            "--git-dir",
            &bare_remote.to_string_lossy(),
            "rev-parse",
            "refs/heads/main",
        ],
    );
    assert_eq!(remote_head, cand_oid);
}

// ---------------------------------------------------------------------------
// 2. TestCLIAttemptCaptureAndRebuild
// ---------------------------------------------------------------------------

#[test]
fn test_cli_attempt_capture_and_rebuild() {
    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let ext_dir = ext_tmp.path();

    run_git(repo_dir, &["init", "-b", "main"]);
    write_file(repo_dir.join("a.txt"), b"hello\n");
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "init"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    write_file(repo_dir.join("a.txt"), b"hello modified\n");
    write_file(repo_dir.join("b.txt"), b"new file\n");

    let idx_path = ext_dir.join("attempt-index.json");

    // Capture.
    let (cap_code, cap_out, cap_err) = run_cli(&[
        "attempt",
        "--json",
        "--repo",
        &repo_dir.to_string_lossy(),
        "--base",
        &base_oid,
        "--workspace",
        "ws-1",
        "--index",
        &idx_path.to_string_lossy(),
    ]);
    assert_eq!(cap_code, ExitCode::Success.as_i32(), "out={cap_out} err={cap_err}");
    let cap_sum: AttemptSummary = must_decode_single_json(&cap_out);
    assert_eq!(cap_sum.status, GateStatus::Eligible);
    let captured_oid = cap_sum
        .checkpoint
        .expect("checkpoint present")
        .commit_oid;
    assert!(!captured_oid.is_empty());

    // Delete derived index completely.
    let _ = fs::remove_file(&idx_path);

    // Rebuild from Git refs.
    let (reb_code, reb_out, reb_err) = run_cli(&[
        "attempt",
        "--json",
        "--repo",
        &repo_dir.to_string_lossy(),
        "--index",
        &idx_path.to_string_lossy(),
        "--rebuild",
    ]);
    assert_eq!(reb_code, ExitCode::Success.as_i32(), "out={reb_out} err={reb_err}");
    let reb_sum: AttemptSummary = must_decode_single_json(&reb_out);
    assert_eq!(reb_sum.status, GateStatus::Eligible);
    assert!(reb_sum.rebuilt_count >= 1);

    // List checkpoints from refs.
    let (lst_code, lst_out, lst_err) = run_cli(&[
        "attempt",
        "--json",
        "--repo",
        &repo_dir.to_string_lossy(),
        "--workspace",
        "ws-1",
        "--list",
    ]);
    assert_eq!(lst_code, ExitCode::Success.as_i32(), "out={lst_out} err={lst_err}");
    let lst_sum: AttemptSummary = must_decode_single_json(&lst_out);
    assert!(
        lst_sum.checkpoints.iter().any(|c| c.commit_oid == captured_oid),
        "captured checkpoint {captured_oid} not found in list: {:?}",
        lst_sum.checkpoints
    );
}

// ---------------------------------------------------------------------------
// 3. TestCLIFormalSubcommands
// ---------------------------------------------------------------------------

#[test]
fn test_cli_formal_subcommands() {
    let ext_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path();

    let (_, human_priv, human_pub_line) = generate_ed25519_keypair();
    let signers_raw = format!("alice@example.com,role=maintainer {human_pub_line}\n");
    let signers_path = ext_dir.join("allowed_signers");
    write_file(&signers_path, signers_raw.as_bytes());

    let challenge_bytes = b"challenge-payload-v1".to_vec();
    let challenge_digest = sha256_hex_str(&challenge_bytes);
    let sig_pem = sign_sshsig(&human_priv, SSHSIG_NAMESPACE_APPROVAL, challenge_digest.as_bytes()).unwrap();
    let spec_digest = sha256_hex_str(b"spec-v1");
    let lc_transcript = b"leanchecker-ok".to_vec();

    let make_lean_spec = |axioms: Vec<String>| -> AuditSpec {
        let mut decls = BTreeMap::new();
        decls.insert(
            "Demo.mainTheorem".to_string(),
            DeclNode {
                name: "Demo.mainTheorem".to_string(),
                kind: "theorem".to_string(),
                axioms,
                ..DeclNode::default()
            },
        );
        AuditSpec {
            schema_version: SCHEMA_VERSION_AUDIT_SPEC.to_string(),
            project_id: "lean-proj".to_string(),
            statement_id: "stmt-1".to_string(),
            spec_digest: spec_digest.clone(),
            challenge_digest: challenge_digest.clone(),
            toolchain_version: "4.37.0".to_string(),
            pinned_imports: vec!["Mathlib.Data.Nat.Basic".to_string()],
            target_theorems: vec!["Demo.mainTheorem".to_string()],
            proof_env_digest: sha256_hex_str(b"env"),
            policy: LeanPolicy {
                min_toolchain_version: MIN_LEAN_VERSION.to_string(),
                permitted_axioms: default_permitted_axioms(),
                require_personal_sig: true,
                ..LeanPolicy::default()
            },
            challenge_auth: ChallengeAuth {
                challenge_bytes: challenge_bytes.clone(),
                signature_pem: sig_pem.clone(),
                namespace: SSHSIG_NAMESPACE_APPROVAL.to_string(),
                expected_principal: "alice@example.com".to_string(),
                ..ChallengeAuth::default()
            },
            lean_checker: LeanCheckerEvidence {
                ran: true,
                passed: true,
                exit_code: 0,
                complete: true,
                binary_digest: sha256_hex_str(b"leanchecker-bin"),
                environment_digest: sha256_hex_str(b"lc-env"),
                transcript_bytes: lc_transcript.clone(),
                transcript_digest: sha256_hex_str(&lc_transcript),
            },
            comparator: ComparatorEvidence {
                tool: "comparator".to_string(),
                ran: true,
                passed: true,
                signature_matched: true,
                spec_digest: spec_digest.clone(),
                challenge_digest: challenge_digest.clone(),
                tool_digest: sha256_hex_str(b"comparator-bin"),
                transcript_digest: sha256_hex_str(b"cmp-transcript"),
            },
            graph: DeclGraph {
                toolchain_version: "4.37.0".to_string(),
                decls,
            },
            salt: "lean-salt-1".to_string(),
            observable_inputs_digest: sha256_hex_str(b"obs"),
            policy_digest: sha256_hex_str(b"pol"),
            obligation_revision: "rev-1".to_string(),
            run_id: "lean-run-1".to_string(),
            shard_id: "shard-0".to_string(),
            verifier_id: "lean-verifier".to_string(),
            verifier_binary_digest: sha256_hex_str(b"ver-bin"),
            invocation_digest: sha256_hex_str(b"inv"),
            environment_digest: sha256_hex_str(b"env-2"),
            platform: "linux/amd64".to_string(),
            profile: "formal-design".to_string(),
            purpose: "theorem".to_string(),
            group: "grp-lean".to_string(),
            trust_epoch: Counter(1),
            trust_domain: "ci-tier2".to_string(),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: full_tier2_props(),
            ..AuditSpec::default()
        }
    };

    // 1a. Lean clean -> exit 0.
    let clean_path = ext_dir.join("lean-clean.json");
    write_file(
        &clean_path,
        &serde_json::to_vec(&make_lean_spec(vec![
            "propext".to_string(),
            "Quot.sound".to_string(),
        ]))
        .unwrap(),
    );
    {
        let (code, out, err) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &clean_path.to_string_lossy(),
            "--allowed-signers",
            &signers_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: FormalSummary = must_decode_single_json(&out);
        assert_eq!(sum.status, GateStatus::Eligible);
        assert!(sum.lean.unwrap().passed);
    }

    // 1b. Lean sorryAx -> rejected.
    let sorry_path = ext_dir.join("lean-sorry.json");
    write_file(
        &sorry_path,
        &serde_json::to_vec(&make_lean_spec(vec!["sorryAx".to_string()])).unwrap(),
    );
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &sorry_path.to_string_lossy(),
            "--allowed-signers",
            &signers_path.to_string_lossy(),
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "out={out}");
        let sum: FormalSummary = must_decode_single_json(&out);
        if let Some(l) = sum.lean {
            assert!(!l.passed, "Lean audit must fail on sorryAx");
        }
    }

    // 2a. SMT UNSAT Ethos "incomplete" (even exit code 0) -> rejected.
    let orig_formula = b"(assert (not (= (+ x 1) (+ 1 x))))\n".to_vec();
    let query_bytes = b"(check-sat)\n".to_vec();
    let proof_bytes = b"(proof cpc)\n".to_vec();
    let transcript_bytes = b"cvc5 unsat\n".to_vec();
    let make_unsat = |format: &str, checker: &str, output: &str| UNSATProofEvidence {
        solver: SOLVER_CVC5.to_string(),
        solver_status: "unsat".to_string(),
        solver_version: "1.2.0".to_string(),
        solver_digest: sha256_hex_str(b"cvc5"),
        proof_format: format.to_string(),
        proof_bytes: proof_bytes.clone(),
        proof_digest: sha256_hex_str(&proof_bytes),
        checker: checker.to_string(),
        checker_version: "1.0.0".to_string(),
        checker_digest: sha256_hex_str(checker.as_bytes()),
        checker_exit_code: 0,
        checker_output: output.to_string(),
        hole_count: 0,
        trust_step_count: 0,
        original_formula_bytes: orig_formula.clone(),
        original_formula_digest: sha256_hex_str(&orig_formula),
        reconstructed_formula_bytes: orig_formula.clone(),
        reconstructed_formula_digest: sha256_hex_str(&orig_formula),
        query_bytes: query_bytes.clone(),
        query_digest: sha256_hex_str(&query_bytes),
        transcript_bytes: transcript_bytes.clone(),
        transcript_digest: sha256_hex_str(&transcript_bytes),
        ..UNSATProofEvidence::default()
    };

    let ethos_path = ext_dir.join("smt-ethos-incomplete.json");
    write_file(
        &ethos_path,
        &serde_json::to_vec(&make_unsat(PROOF_FORMAT_CPC, CHECKER_ETHOS, "incomplete\n")).unwrap(),
    );
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--smt-unsat",
            &ethos_path.to_string_lossy(),
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "ethos incomplete must be rejected: {out}");
    }

    // 2b. SMT UNSAT Carcara hole-free valid proof -> exit 0.
    let carcara_path = ext_dir.join("smt-carcara-ok.json");
    write_file(
        &carcara_path,
        &serde_json::to_vec(&make_unsat(PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid\n")).unwrap(),
    );
    {
        let (code, out, err) = run_cli(&[
            "formal",
            "--json",
            "--smt-unsat",
            &carcara_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: FormalSummary = must_decode_single_json(&out);
        assert_eq!(sum.smt_unsat.unwrap().replay_status, "replayed");
    }

    // 3. SMT SAT concrete-model eval (pass, unknown rejected).
    let model_path = ext_dir.join("sat-model.json");
    write_file(&model_path, br#"{"x": 42, "ok": true}"#);
    {
        let (code, out, err) = run_cli(&[
            "formal",
            "--json",
            "--smt-sat-formula",
            "(and (= (+ x 8) 50) ok)",
            "--smt-sat-model",
            &model_path.to_string_lossy(),
            "--smt-sat-status",
            "sat",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: FormalSummary = must_decode_single_json(&out);
        assert!(!sum.smt_sat.unwrap().substitutes_for_unsat);
    }
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--smt-sat-formula",
            "(and (= (+ x 8) 50) ok)",
            "--smt-sat-model",
            &model_path.to_string_lossy(),
            "--smt-sat-status",
            "unknown",
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "unknown must be rejected: {out}");
    }

    // 4. Deterministic roundtrip query generation (+ bare claim rejected).
    let rt_path = ext_dir.join("roundtrip.json");
    let rt_in = RoundtripInput {
        leaf_id: "leaf-1".to_string(),
        shared_signature: "(declare-const x Int)".to_string(),
        domain: "arith".to_string(),
        original_formula_bytes: b"(>= x 0)".to_vec(),
        blind_backtranslation: "x is non-negative".to_string(),
        reconstructed_formula_bytes: b"(not (< x 0))".to_vec(),
        premise_formula_bytes: b"(>= x 0)".to_vec(),
        original_excluded_from_reconstruction: true,
        statement_mappings: vec![StatementMapping {
            statement_id: "s1".to_string(),
            node_id: "leaf-1".to_string(),
            formula_term: "(>= x 0)".to_string(),
            kind: "guarantee".to_string(),
        }],
        ..RoundtripInput::default()
    };
    write_file(&rt_path, &serde_json::to_vec(&rt_in).unwrap());
    {
        let (code, out, err) = run_cli(&[
            "formal",
            "--json",
            "--roundtrip",
            &rt_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: FormalSummary = must_decode_single_json(&out);
        let rt = sum.roundtrip.expect("roundtrip summary");
        assert!(!rt.used_translation_llm);
        assert!(rt.equivalence_query.contains("check-sat"));
    }
    let bare_path = ext_dir.join("roundtrip-bare.json");
    let bare_in = RoundtripInput {
        leaf_id: "leaf-1".to_string(),
        comparison_hash: "deadbeef".to_string(),
        reported_pass: true,
        ..RoundtripInput::default()
    };
    write_file(&bare_path, &serde_json::to_vec(&bare_in).unwrap());
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--roundtrip",
            &bare_path.to_string_lossy(),
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "bare claim must be rejected: {out}");
    }
}

// ---------------------------------------------------------------------------
// 4. TestCLINeonAuditRegressions
// ---------------------------------------------------------------------------

#[test]
fn test_cli_neon_audit_regressions_attest_hardening() {
    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let ext_dir = ext_tmp.path();
    run_git(repo_dir, &["init", "-b", "main"]);
    write_file(repo_dir.join("go.mod"), b"module example.com/att\n\ngo 1.21\n");
    write_file(
        repo_dir.join("bad_test.go"),
        b"package att\nimport \"testing\"\nfunc TestBroken(t *testing.T){ t.Fatal(\"BROKEN\") }\n",
    );
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "base without policy"]);
    let no_pol_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    let (_, ver_priv, _) = generate_ed25519_keypair();
    let key_path = ext_dir.join("ver.pem");
    write_ed25519_key_pem(&key_path, &ver_priv);

    // P2-01: raw hex key on argv rejected.
    {
        let (code, _, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &no_pol_oid,
            "--candidate",
            &no_pol_oid,
            "--key",
            &hex::encode(ver_priv.to_bytes()),
            "--",
            ".",
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "raw hex key must be rejected");
    }

    // P2-01: world-readable key file (0644) rejected.
    let bad_perm_key = ext_dir.join("ver_world.pem");
    write_ed25519_key_pem(&bad_perm_key, &ver_priv);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_perm_key, fs::Permissions::from_mode(0o644)).unwrap();
    }
    {
        let (code, _, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &no_pol_oid,
            "--candidate",
            &no_pol_oid,
            "--key",
            &bad_perm_key.to_string_lossy(),
            "--",
            ".",
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "0644 key file must be rejected");
    }

    // P0-10 #1: stdlib package "errors" and traversal "./../x" MUST be rejected with exit 5.
    for bad_pkg in ["errors", "fmt", "./../evil", "/abs/path", "./a//b", "./."] {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &no_pol_oid,
            "--candidate",
            &no_pol_oid,
            "--key",
            &key_path.to_string_lossy(),
            "--",
            bad_pkg,
        ]);
        assert_eq!(
            code,
            ExitCode::PolicyViolation.as_i32(),
            "bad_pkg={bad_pkg} out={out}"
        );
    }

    // P0-10 #2: --policy evil.json when .oath/policy.json absent on B MUST be rejected with exit 5.
    let evil_pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: "attacker-proj".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        trust_epoch: Counter(1),
        salt: "evil-salt".to_string(),
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["gotest-tier2".to_string()]),
        hard_floors: AssuranceDimensions {
            freshness_required: false,
            ..hard_floors_go_tier2()
        },
        default_new_case_floor: AssuranceDimensions {
            freshness_required: false,
            ..hard_floors_go_tier2()
        },
        required_review_quorum: Counter(1),
        ..empty_policy()
    };
    let evil_pol_bytes = serde_json::to_vec(&evil_pol).unwrap();
    let evil_pol_path = ext_dir.join("evil_pol.json");
    write_file(&evil_pol_path, &evil_pol_bytes);
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &no_pol_oid,
            "--candidate",
            &no_pol_oid,
            "--policy",
            &evil_pol_path.to_string_lossy(),
            "--key",
            &key_path.to_string_lossy(),
            "--",
            ".",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Commit policy on main to test P1-11 checks.
    write_file(repo_dir.join(".oath/policy.json"), &evil_pol_bytes);
    run_git(repo_dir, &["add", ".oath/policy.json"]);
    run_git(repo_dir, &["commit", "-m", "add policy"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    // Unrelated root commit.
    run_git(repo_dir, &["checkout", "--orphan", "unrelated"]);
    write_file(repo_dir.join("x.txt"), b"x\n");
    run_git(repo_dir, &["add", "x.txt"]);
    run_git(repo_dir, &["commit", "-m", "unrelated"]);
    let unrel_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &unrel_oid,
            "--key",
            &key_path.to_string_lossy(),
            "--",
            ".",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Unlisted --verifier-id and --profile MUST be rejected with exit 5.
    for (flag, val) in [("--verifier-id", "evil-ver"), ("--profile", "evil-prof")] {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &base_oid,
            "--key",
            &key_path.to_string_lossy(),
            flag,
            val,
            "--",
            ".",
        ]);
        assert_eq!(
            code,
            ExitCode::PolicyViolation.as_i32(),
            "{flag} {val} out={out}"
        );
    }
}

#[test]
fn test_cli_neon_audit_regressions_publish_hardening() {
    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let ext_dir = ext_tmp.path();
    let bare_remote = ext_dir.join("remote.git");
    run_git(repo_dir, &["init", "-b", "main"]);
    run_git(
        ext_dir,
        &["init", "--bare", "-b", "main", &bare_remote.to_string_lossy()],
    );

    let (_, pub_priv, pub_pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_pub_line).unwrap();
    let (_, agent_priv, agent_pub_line) = generate_ed25519_keypair();
    let (_, agent_key_id) = parse_openssh_public_key(&agent_pub_line).unwrap();

    let pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: "pub-test".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        trust_epoch: Counter(1),
        salt: "pub-salt".to_string(),
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["gotest-tier2".to_string()]),
        hard_floors: AssuranceDimensions {
            freshness_required: false,
            ..hard_floors_go_tier2()
        },
        default_new_case_floor: AssuranceDimensions {
            freshness_required: false,
            ..hard_floors_go_tier2()
        },
        required_review_quorum: Counter(1),
        ..empty_policy()
    };
    let pol_bytes = serde_json::to_vec(&pol).unwrap();
    let signers = format!(
        "pub@example.com,role=publisher {pub_pub_line}\nagent@example.com,role=agent {agent_pub_line}\n"
    );
    write_file(repo_dir.join(".oath/policy.json"), &pol_bytes);
    write_file(repo_dir.join(".oath/allowed_signers"), signers.as_bytes());
    write_file(repo_dir.join("a.txt"), b"base\n");
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "base B"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    run_git(
        repo_dir,
        &["push", &bare_remote.to_string_lossy(), "main:refs/heads/main"],
    );
    run_git(
        repo_dir,
        &[
            "remote",
            "add",
            "origin",
            &format!("file://{}", bare_remote.to_string_lossy()),
        ],
    );

    run_git(repo_dir, &["checkout", "-b", "c1"]);
    write_file(repo_dir.join("a.txt"), b"c1\n");
    run_git(repo_dir, &["add", "a.txt"]);
    run_git(repo_dir, &["commit", "-m", "C1"]);
    let c1_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    let c1_tree = run_git(repo_dir, &["rev-parse", &format!("{c1_oid}^{{tree}}")]);

    run_git(repo_dir, &["checkout", "-b", "c2"]);
    write_file(repo_dir.join("a.txt"), b"c2\n");
    run_git(repo_dir, &["add", "a.txt"]);
    run_git(repo_dir, &["commit", "-m", "C2"]);
    let c2_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    let c2_tree = run_git(repo_dir, &["rev-parse", &format!("{c2_oid}^{{tree}}")]);
    run_git(repo_dir, &["checkout", "main"]);

    let exp = Utc::now() + Duration::hours(1);
    let mut view_b = AuthoritativeView {
        mode: "git_only".to_string(),
        base_commit: base_oid.clone(),
        ..AuthoritativeView::default()
    };
    view_b.view_digest = compute_authoritative_view_digest(&view_b).unwrap();

    let make_rec = |base: &str, cand: &str, tree: &str, target_ref: &str, waivers: Vec<String>| {
        let inv = Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "go-core".to_string(),
            platform: default_platform(),
            cases: vec![InventoryCase {
                id: "example.com/pub/TestA".to_string(),
                suite: "example.com/pub".to_string(),
                leaf: "TestA".to_string(),
                purpose: "contract".to_string(),
                profile: "go-core".to_string(),
                commitment: pol.hard_floors.clone(),
                ..InventoryCase::default()
            }],
        };
        let spec_dig = sha256_hex_str(b"spec");
        let pol_dig = sha256_hex_str(&pol_bytes);
        oath_core::AdmissionReceipt {
            schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
            project_id: pol.project_id.clone(),
            target_ref: target_ref.to_string(),
            base_commit: base.to_string(),
            candidate_commit: cand.to_string(),
            candidate_tree: tree.to_string(),
            source_manifest_digest: sha256_hex_str(b"man"),
            view: view_b.clone(),
            active_policy_digest: pol_dig.clone(),
            proposed_policy_digest: pol_dig,
            expected_spec_digest: spec_dig.clone(),
            actual_spec_digest: spec_dig,
            spec_lineage_digest: String::new(),
            trust_epoch: Counter(1),
            required_signers: Some(vec!["pub@example.com".to_string()]),
            assignment_snapshot: AssignmentSnapshot {
                snapshot_id: "s-1".to_string(),
                authoritative_lookup: true,
                authoritative_absent: false,
                assignments: None,
            },
            required_profiles: Some(vec!["go-core".to_string()]),
            required_verifiers: Some(vec!["gotest-tier2".to_string()]),
            expected_inventory: inv.clone(),
            observed_cases: Some(vec![ObservedCase {
                id: "example.com/pub/TestA".to_string(),
                package: "example.com/pub".to_string(),
                test: "TestA".to_string(),
                leaf: "TestA".to_string(),
                purpose: "contract".to_string(),
                status: CaseOutcomeStatus::Pass,
                duration_ms: Counter(0),
                terminal_count: Counter(1),
                platform: default_platform(),
                independent: true,
                event_id: String::new(),
                diagnostic: String::new(),
            }]),
            next_inventory: inv,
            sealed_group_ids: Some(vec!["g1".to_string()]),
            sealed_run_ids: Some(vec!["r1".to_string()]),
            design_evidence_digests: None,
            impl_evidence_digests: Some(vec![sha256_hex_str(b"out")]),
            approval_refs: None,
            waiver_refs: if waivers.is_empty() {
                None
            } else {
                Some(waivers)
            },
            revocation_check_digest: String::new(),
            expires_at: Some(exp),
            status: GateStatus::Eligible,
            issued_at: Utc::now(),
        }
    };

    let write_env = |name: &str, env: &DSSEEnvelope| {
        let p = ext_dir.join(name);
        write_file(&p, &serde_json::to_vec_pretty(env).unwrap());
        p
    };

    let store_path = ext_dir.join("bindings.json");
    let rec1 = make_rec(
        &base_oid,
        &c1_oid,
        &c1_tree,
        "refs/heads/main",
        vec!["waiver-one-use".to_string()],
    );
    let unsigned_path = ext_dir.join("unsigned.json");
    write_file(&unsigned_path, &serde_json::to_vec(&rec1).unwrap());

    // Unsigned receipt rejected (exit 5).
    {
        let (code, out, _) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &unsigned_path.to_string_lossy(),
            "--binding-store",
            &store_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    let env1 = sign_admission_receipt_envelope(&rec1, &pub_key_id, &pub_priv).unwrap();
    let env1_path = write_env("env1.json", &env1);

    // Missing --binding-store rejected (exit 5).
    {
        let (code, out, _) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &env1_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Trailing positional arg rejected (exit 5).
    {
        let (code, out, _) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &env1_path.to_string_lossy(),
            "--binding-store",
            &store_path.to_string_lossy(),
            "extra",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Non-refs/heads/* target_ref rejected (exit 5).
    let forged_env = sign_admission_receipt_envelope(
        &make_rec(&base_oid, &c1_oid, &c1_tree, "refs/oath/forged", vec![]),
        &pub_key_id,
        &pub_priv,
    )
    .unwrap();
    let forged_path = write_env("forged_ref.json", &forged_env);
    {
        let (code, out, _) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &forged_path.to_string_lossy(),
            "--binding-store",
            &store_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Receipt signed by role=agent rejected (exit 5).
    let agent_env = sign_admission_receipt_envelope(&rec1, &agent_key_id, &agent_priv).unwrap();
    let agent_path = write_env("agent_env.json", &agent_env);
    {
        let (code, out, _) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &agent_path.to_string_lossy(),
            "--binding-store",
            &store_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Named local file:// remote ("origin") succeeds AND consumes waiver-one-use.
    {
        let (code, out, err) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &env1_path.to_string_lossy(),
            "--binding-store",
            &store_path.to_string_lossy(),
            "--atomic-push",
            "--remote",
            "origin",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }

    // Advance local main to C1 and attempt waiver replay on C1 -> C2.
    run_git(repo_dir, &["merge", "--ff-only", &c1_oid]);
    let mut view_c1 = AuthoritativeView {
        mode: "git_only".to_string(),
        base_commit: c1_oid.clone(),
        ..AuthoritativeView::default()
    };
    view_c1.view_digest = compute_authoritative_view_digest(&view_c1).unwrap();
    let mut rec2 = make_rec(
        &c1_oid,
        &c2_oid,
        &c2_tree,
        "refs/heads/main",
        vec!["waiver-one-use".to_string()],
    );
    rec2.view = view_c1;
    let env2 = sign_admission_receipt_envelope(&rec2, &pub_key_id, &pub_priv).unwrap();
    let env2_path = write_env("env2.json", &env2);
    {
        let (code, out, err) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &env2_path.to_string_lossy(),
            "--binding-store",
            &store_path.to_string_lossy(),
            "--atomic-push",
            "--remote",
            "origin",
        ]);
        assert_eq!(
            code,
            ExitCode::PolicyViolation.as_i32(),
            "waiver replay out={out} err={err}"
        );
        let sum: PublishSummary = must_decode_single_json(&out);
        assert_eq!(sum.reason, REASON_WAIVER_ALREADY_CONSUMED);
    }
}

#[test]
fn test_cli_neon_audit_regressions_attempt_hardening() {
    let repo_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    run_git(repo_dir, &["init", "-b", "main"]);
    write_file(repo_dir.join("a.txt"), b"hi\n");
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "init"]);

    for bad_ws in ["../evil", "foo.lock", "a/b"] {
        let (code, out, _) = run_cli(&[
            "attempt",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--workspace",
            bad_ws,
        ]);
        assert_eq!(
            code,
            ExitCode::PolicyViolation.as_i32(),
            "bad_ws={bad_ws} out={out}"
        );
        let sum: AttemptSummary = must_decode_single_json(&out);
        assert_eq!(sum.reason, REASON_INVALID_SIGNATURE_OR_SCHEMA);
    }
    let (code, out, _) = run_cli(&[
        "attempt",
        "--json",
        "--repo",
        &repo_dir.to_string_lossy(),
        "trailing",
    ]);
    assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
}

#[test]
fn test_cli_neon_audit_regressions_formal_hardening() {
    let ext_tmp = TempDir::new().unwrap();
    let repo_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path();
    let repo_dir = repo_tmp.path();
    run_git(repo_dir, &["init", "-b", "main"]);

    let (_, att_priv, att_pub_line) = generate_ed25519_keypair();
    let signers_raw = format!("attacker@evil.com,role=maintainer {att_pub_line}\n");
    let signers_path = ext_dir.join("allowed_signers");
    write_file(&signers_path, signers_raw.as_bytes());

    let challenge_bytes = b"evil-challenge".to_vec();
    let challenge_digest = sha256_hex_str(&challenge_bytes);
    let sig_pem = sign_sshsig(&att_priv, SSHSIG_NAMESPACE_APPROVAL, challenge_digest.as_bytes()).unwrap();
    let spec_digest = sha256_hex_str(b"spec");
    let lc_transcript = b"lc-ok".to_vec();

    let base_lean = |embedded_signers: Vec<u8>, pol: LeanPolicy| -> AuditSpec {
        let mut decls = BTreeMap::new();
        decls.insert(
            "Demo.t".to_string(),
            DeclNode {
                name: "Demo.t".to_string(),
                kind: "theorem".to_string(),
                axioms: vec!["propext".to_string()],
                ..DeclNode::default()
            },
        );
        AuditSpec {
            schema_version: SCHEMA_VERSION_AUDIT_SPEC.to_string(),
            project_id: "lean-evil".to_string(),
            statement_id: "s1".to_string(),
            spec_digest: spec_digest.clone(),
            challenge_digest: challenge_digest.clone(),
            toolchain_version: "4.37.0".to_string(),
            pinned_imports: vec!["Mathlib.Data.Nat.Basic".to_string()],
            target_theorems: vec!["Demo.t".to_string()],
            proof_env_digest: sha256_hex_str(b"env"),
            policy: pol,
            challenge_auth: ChallengeAuth {
                challenge_bytes: challenge_bytes.clone(),
                signature_pem: sig_pem.clone(),
                namespace: SSHSIG_NAMESPACE_APPROVAL.to_string(),
                allowed_signers_raw: embedded_signers,
                expected_principal: "attacker@evil.com".to_string(),
                ..ChallengeAuth::default()
            },
            lean_checker: LeanCheckerEvidence {
                ran: true,
                passed: true,
                complete: true,
                binary_digest: sha256_hex_str(b"lc"),
                environment_digest: sha256_hex_str(b"e"),
                transcript_bytes: lc_transcript.clone(),
                transcript_digest: sha256_hex_str(&lc_transcript),
                ..LeanCheckerEvidence::default()
            },
            comparator: ComparatorEvidence {
                tool: "comparator".to_string(),
                ran: true,
                passed: true,
                signature_matched: true,
                spec_digest: spec_digest.clone(),
                challenge_digest: challenge_digest.clone(),
                tool_digest: sha256_hex_str(b"cmp"),
                transcript_digest: sha256_hex_str(b"ct"),
            },
            graph: DeclGraph {
                toolchain_version: "4.37.0".to_string(),
                decls,
            },
            salt: "s".to_string(),
            observable_inputs_digest: sha256_hex_str(b"o"),
            policy_digest: sha256_hex_str(b"p"),
            obligation_revision: "1".to_string(),
            run_id: "r1".to_string(),
            shard_id: "0".to_string(),
            verifier_id: "lv".to_string(),
            verifier_binary_digest: sha256_hex_str(b"vb"),
            invocation_digest: sha256_hex_str(b"i"),
            environment_digest: sha256_hex_str(b"ev"),
            platform: "linux/amd64".to_string(),
            profile: "formal-design".to_string(),
            purpose: "theorem".to_string(),
            group: "g".to_string(),
            trust_epoch: Counter(1),
            trust_domain: "ci-tier2".to_string(),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: full_tier2_props(),
            ..AuditSpec::default()
        }
    };

    let clean_pol = LeanPolicy {
        min_toolchain_version: MIN_LEAN_VERSION.to_string(),
        permitted_axioms: default_permitted_axioms(),
        require_personal_sig: true,
        ..LeanPolicy::default()
    };

    // Probe 4e: embedded allowed_signers_raw rejected (exit 5).
    let p4e = ext_dir.join("p4e.json");
    write_file(
        &p4e,
        &serde_json::to_vec(&base_lean(signers_raw.as_bytes().to_vec(), clean_pol.clone()))
            .unwrap(),
    );
    {
        let (code, out, _) = run_cli(&["formal", "--json", "--lean", &p4e.to_string_lossy()]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Probe 4f: weakened embedded policy rejected even with external --allowed-signers (exit 5).
    let p4f = ext_dir.join("p4f.json");
    write_file(
        &p4f,
        &serde_json::to_vec(&base_lean(
            vec![],
            LeanPolicy {
                min_toolchain_version: MIN_LEAN_VERSION.to_string(),
                permitted_axioms: vec!["EvilUnsoundAxiom".to_string()],
                permitted_attributes: vec!["extern".to_string()],
                allow_unsafe_in_closure: true,
                require_personal_sig: true,
                ..LeanPolicy::default()
            },
        ))
        .unwrap(),
    );
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &p4f.to_string_lossy(),
            "--allowed-signers",
            &signers_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // Missing both --allowed-signers and --repo+--base rejected (exit 5).
    let p_clean = ext_dir.join("pclean.json");
    write_file(
        &p_clean,
        &serde_json::to_vec(&base_lean(vec![], clean_pol.clone())).unwrap(),
    );
    {
        let (code, out, _) =
            run_cli(&["formal", "--json", "--lean", &p_clean.to_string_lossy()]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // --repo + --base loads trusted signers from B (passes), then revocation blocks it.
    write_file(repo_dir.join(".oath/allowed_signers"), signers_raw.as_bytes());
    run_git(repo_dir, &["add", ".oath/allowed_signers"]);
    run_git(repo_dir, &["commit", "-m", "base signers"]);
    let b1 = run_git(repo_dir, &["rev-parse", "HEAD"]);
    {
        let (code, out, err) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &p_clean.to_string_lossy(),
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &b1,
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }
    write_file(repo_dir.join(".oath/revocations"), signers_raw.as_bytes());
    run_git(repo_dir, &["add", ".oath/revocations"]);
    run_git(repo_dir, &["commit", "-m", "revoke signer"]);
    let b2 = run_git(repo_dir, &["rev-parse", "HEAD"]);
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &p_clean.to_string_lossy(),
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &b2,
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "revoked signer must fail: {out}");
    }

    // Probe 4c: unreplayed Z3 proof returns exit 2 by default; exit 0 with --require-replay=false.
    let orig_f = b"(assert (= x 1))\n".to_vec();
    let q_bytes = b"(check-sat)\n".to_vec();
    let p_bytes = b"(z3 proof)\n".to_vec();
    let t_bytes = b"unsat\n".to_vec();
    let z3_path = ext_dir.join("z3_unrep.json");
    write_file(
        &z3_path,
        &serde_json::to_vec(&UNSATProofEvidence {
            solver: SOLVER_Z3.to_string(),
            solver_status: "unsat".to_string(),
            solver_version: "4.13.0".to_string(),
            solver_digest: sha256_hex_str(b"z3"),
            proof_bytes: p_bytes.clone(),
            proof_digest: sha256_hex_str(&p_bytes),
            original_formula_bytes: orig_f.clone(),
            original_formula_digest: sha256_hex_str(&orig_f),
            reconstructed_formula_bytes: orig_f.clone(),
            reconstructed_formula_digest: sha256_hex_str(&orig_f),
            query_bytes: q_bytes.clone(),
            query_digest: sha256_hex_str(&q_bytes),
            transcript_bytes: t_bytes.clone(),
            transcript_digest: sha256_hex_str(&t_bytes),
            ..UNSATProofEvidence::default()
        })
        .unwrap(),
    );
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--smt-unsat",
            &z3_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out}");
        let sum: FormalSummary = must_decode_single_json(&out);
        assert_eq!(sum.smt_unsat.unwrap().replay_status, "unreplayed");
    }
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--smt-unsat",
            &z3_path.to_string_lossy(),
            "--require-replay=false",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out}");
        let sum: FormalSummary = must_decode_single_json(&out);
        assert_eq!(sum.smt_unsat.unwrap().replay_status, "unreplayed");
    }

    // P1-13: --smt-sat-premise wired into evaluate_sat_model.
    let model_path = ext_dir.join("m.json");
    write_file(&model_path, br#"{"x": 5}"#);
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--smt-sat-formula",
            "(> x 0)",
            "--smt-sat-premise",
            "(< x 10)",
            "--smt-sat-model",
            &model_path.to_string_lossy(),
            "--smt-sat-status",
            "sat",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out}");
    }
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--smt-sat-formula",
            "(> x 0)",
            "--smt-sat-premise",
            "(> x 10)",
            "--smt-sat-model",
            &model_path.to_string_lossy(),
            "--smt-sat-status",
            "sat",
        ]);
        assert_ne!(code, ExitCode::Success.as_i32(), "unsatisfied premise must fail: {out}");
    }

    // P2-02: trailing positional arg rejected (exit 5).
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--smt-unsat",
            &z3_path.to_string_lossy(),
            "extra",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // NEW-P0-01: namespaces/valid-after/valid-before preserved & enforced.
    let ns_tmp = TempDir::new().unwrap();
    let ns_repo = ns_tmp.path();
    run_git(ns_repo, &["init", "-b", "main"]);
    let expired_wrong_ns = format!(
        "attacker@evil.com role=maintainer,namespaces=\"oath-verifier-v1\",valid-before=\"20200101\" {att_pub_line}\n"
    );
    write_file(ns_repo.join(".oath/allowed_signers"), expired_wrong_ns.as_bytes());
    run_git(ns_repo, &["add", ".oath/allowed_signers"]);
    run_git(ns_repo, &["commit", "-m", "expired wrong ns signer"]);
    let b_expired = run_git(ns_repo, &["rev-parse", "HEAD"]);

    let p_no_principal = ext_dir.join("p_noprincipal.json");
    let mut spec_no_principal = base_lean(vec![], clean_pol.clone());
    spec_no_principal.challenge_auth.expected_principal.clear();
    write_file(&p_no_principal, &serde_json::to_vec(&spec_no_principal).unwrap());
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &p_no_principal.to_string_lossy(),
            "--repo",
            &ns_repo.to_string_lossy(),
            "--base",
            &b_expired,
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    let valid_ns = format!(
        "attacker@evil.com role=maintainer,namespaces=\"oath-approval-v1\",valid-after=\"20200101\",valid-before=\"20990101\" {att_pub_line}\n"
    );
    write_file(ns_repo.join(".oath/allowed_signers"), valid_ns.as_bytes());
    run_git(ns_repo, &["add", ".oath/allowed_signers"]);
    run_git(ns_repo, &["commit", "-m", "valid namespaced signer"]);
    let b_valid_ns = run_git(ns_repo, &["rev-parse", "HEAD"]);
    {
        let (code, out, err) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &p_clean.to_string_lossy(),
            "--repo",
            &ns_repo.to_string_lossy(),
            "--base",
            &b_valid_ns,
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }

    // NEW-P0-02: backdated challenge_auth.now rejected (exit 5).
    let expired_signers_path = ext_dir.join("expired_signers");
    write_file(
        &expired_signers_path,
        format!(
            "attacker@evil.com role=maintainer,namespaces=\"oath-approval-v1\",valid-before=\"20200101\" {att_pub_line}\n"
        )
        .as_bytes(),
    );
    let p_backdated = ext_dir.join("p_backdated.json");
    let mut spec_backdated = base_lean(vec![], clean_pol);
    spec_backdated.challenge_auth.now = Some(Utc.with_ymd_and_hms(2019, 6, 1, 0, 0, 0).unwrap());
    write_file(&p_backdated, &serde_json::to_vec(&spec_backdated).unwrap());
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--lean",
            &p_backdated.to_string_lossy(),
            "--allowed-signers",
            &expired_signers_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }
}

#[test]
fn test_cli_neon_audit_regressions_check_classify_only_zero_host_execution() {
    let repo_tmp = TempDir::new().unwrap();
    let marker_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let marker_path = marker_tmp.path().join("HOST_RCE_MARKER");
    run_git(repo_dir, &["init", "-b", "main"]);
    write_file(repo_dir.join("go.mod"), b"module example.com/rcecheck\n\ngo 1.22\n");
    write_file(
        repo_dir.join("demo.go"),
        b"package demo\nfunc Add(a, b int) int { return a + b }\n",
    );
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "base"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    let mal_test = format!(
        "package demo\nimport (\n\t\"os\"\n\t\"testing\"\n)\nfunc init() {{ _ = os.WriteFile({:?}, []byte(\"ESCAPED\"), 0o600) }}\nfunc TestX(t *testing.T) {{}}\n",
        marker_path.to_string_lossy()
    );
    write_file(repo_dir.join("demo_test.go"), mal_test.as_bytes());
    run_git(repo_dir, &["add", "demo_test.go"]);
    run_git(repo_dir, &["commit", "-m", "candidate with init side effect"]);
    let cand_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    let (code, out, err) = run_cli(&[
        "check",
        "--classify-only",
        "--repo",
        &repo_dir.to_string_lossy(),
        "--base",
        &base_oid,
        "--candidate",
        &cand_oid,
        "--no-cache",
        "--json",
    ]);
    assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    assert!(
        !marker_path.exists(),
        "P0-R2-01 REGRESSION: check --classify-only executed candidate func init()!"
    );
}

// ---------------------------------------------------------------------------
// 5. TestExternalReviewRemediationsCLI
// ---------------------------------------------------------------------------

#[test]
fn test_external_review_remediations_sat_premise_implication() {
    let ext_tmp = TempDir::new().unwrap();
    let ext_dir = ext_tmp.path();

    let imply_no_premise = RoundtripInput {
        leaf_id: "leaf-vacuous".to_string(),
        shared_signature: "(declare-const x Int) (declare-const y Int)".to_string(),
        domain: "QF_LIA".to_string(),
        original_formula_bytes: b"(=> (and (> x 0) (< x 0)) (>= y 0))".to_vec(),
        blind_backtranslation: "If x > 0 and x < 0 then y >= 0.".to_string(),
        reconstructed_formula_bytes: b"(=> (and (> x 0) (< x 0)) (>= y 0))".to_vec(),
        original_excluded_from_reconstruction: true,
        statement_mappings: vec![StatementMapping {
            statement_id: "s1".to_string(),
            node_id: "leaf-vacuous".to_string(),
            formula_term: "(=> (and (> x 0) (< x 0)) (>= y 0))".to_string(),
            kind: "guarantee".to_string(),
        }],
        ..RoundtripInput::default()
    };
    let p_no_prem = ext_dir.join("rt-noprem.json");
    write_file(&p_no_prem, &serde_json::to_vec(&imply_no_premise).unwrap());
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--roundtrip",
            &p_no_prem.to_string_lossy(),
        ]);
        assert_ne!(
            code,
            ExitCode::Success.as_i32(),
            "implication without premise_formula_bytes must fail closed: {out}"
        );
    }

    let mut imply_claimed_free = imply_no_premise.clone();
    imply_claimed_free.premise_free_rule = true;
    let p_claim_free = ext_dir.join("rt-claimfree.json");
    write_file(&p_claim_free, &serde_json::to_vec(&imply_claimed_free).unwrap());
    {
        let (code, out, _) = run_cli(&[
            "formal",
            "--json",
            "--roundtrip",
            &p_claim_free.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    let mut imply_with_prem = imply_no_premise;
    imply_with_prem.premise_formula_bytes = b"(and (> x 0) (< x 0))".to_vec();
    let p_with_prem = ext_dir.join("rt-withprem.json");
    write_file(&p_with_prem, &serde_json::to_vec(&imply_with_prem).unwrap());
    {
        let (code, out, err) = run_cli(&[
            "formal",
            "--json",
            "--roundtrip",
            &p_with_prem.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: FormalSummary = must_decode_single_json(&out);
        let rt = sum.roundtrip.unwrap();
        assert!(rt.premise_sat_query.contains("(and (> x 0) (< x 0))"));
        assert!(!rt.premise_sat_query.contains("=>"));
    }
}

#[test]
fn test_external_review_remediations_local_mode_a_cache_and_spec_graph() {
    let repo_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    run_git(repo_dir, &["init", "-b", "main"]);
    write_file(repo_dir.join("go.mod"), b"module example.com/localcache\n\ngo 1.21\n");
    write_file(
        repo_dir.join("sub/calc.go"),
        b"package sub\nfunc Add(a, b int) int { return a + b }\n",
    );
    write_file(
        repo_dir.join("sub/calc_test.go"),
        b"package sub\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n",
    );
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "init"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    {
        let (code, out, err) = run_cli(&[
            "check",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &base_oid,
            "--",
            "./sub",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: CLISummary = must_decode_single_json(&out);
        assert_eq!(sum.selected_packages.as_deref(), Some(&["./sub".to_string()][..]));
        assert_eq!(sum.full_scope, Some(false));
        let cache_dir = repo_dir.join(".oath-local/cache/tier1/local-advisory/gocache");
        let meta = fs::metadata(&cache_dir).expect("cache dir exists");
        assert!(meta.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o077, 0);
        }
    }

    let spec_prop = SpecProposalRequest {
        project_id: "demo-graph".to_string(),
        graph: ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
            project_id: "demo-graph".to_string(),
            graph_id: "g1".to_string(),
            revision: "rev-1".to_string(),
            nodes: vec![{
                let mut n = Node::new(
                    "leaf-sort",
                    NodeType::FormalLeaf,
                    "sort preserves duplicates",
                );
                n.required_cases = vec!["TestSort".to_string()];
                n
            }],
            ..ContractGraph::default()
        },
    };
    let prop_raw = serde_json::to_vec(&spec_prop).unwrap();
    let (code, out, err) = run_cli_with_stdin(
        &[
            "check",
            "--spec",
            "-",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
        ],
        &prop_raw,
    );
    assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    let ssum: SpecCheckSummary = must_decode_single_json(&out);
    assert_eq!(ssum.local_status, "preview_only");
    assert!(!ssum.derived_obligations.is_empty());
    assert!(!ssum.open_decisions.is_empty());
}

#[test]
fn test_external_review_remediations_probe_github_user_vs_org() {
    let repo_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    run_git(repo_dir, &["init", "-b", "main"]);
    write_file(repo_dir.join("a.txt"), b"hi\n");
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "init"]);

    let mode_org = Arc::new(AtomicBool::new(false));
    let mode_org_srv = Arc::clone(&mode_org);
    let srv = MockHttpServer::start(move |_method, path| {
        if path.ends_with("/repos/acme/demo") {
            let owner_type = if mode_org_srv.load(Ordering::Relaxed) {
                "Organization"
            } else {
                "User"
            };
            (
                200,
                format!(
                    r#"{{"node_id":"R_1","name":"demo","full_name":"acme/demo","default_branch":"main","allow_merge_commit":false,"allow_squash_merge":false,"allow_rebase_merge":false,"owner":{{"login":"acme","type":"{owner_type}"}}}}"#
                ),
            )
        } else if path.ends_with("/branches/main/protection") {
            if mode_org_srv.load(Ordering::Relaxed) {
                (
                    200,
                    r#"{"enforce_admins":{"enabled":true},"required_pull_request_reviews":{"required_approving_review_count":1},"allow_force_pushes":{"enabled":false},"allow_deletions":{"enabled":false},"restrictions":{"users":[],"teams":[],"apps":[{"slug":"oath-publisher"}]}}"#
                        .to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        } else if path.ends_with("/rules/branches/main") {
            if mode_org_srv.load(Ordering::Relaxed) {
                (
                    200,
                    r#"[{"type":"merge_queue"},{"type":"non_fast_forward"},{"type":"deletion"},{"type":"pull_request"}]"#
                        .to_string(),
                )
            } else {
                (200, "[]".to_string())
            }
        } else {
            (404, "{}".to_string())
        }
    });

    // 1. Personal User repo -> exit 2 (B1, qualified=false).
    mode_org.store(false, Ordering::Relaxed);
    {
        let (code, out, err) = run_cli(&[
            "probe",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-api-url",
            srv.url(),
            "--require-qualified",
        ]);
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out} err={err}");
        let sum: ProbeSummary = must_decode_single_json(&out);
        assert!(!sum.qualified);
        assert_eq!(sum.mode, DeploymentMode::Observe);
        assert_eq!(sum.owner_type, "User");
    }

    // 2. Qualified Org repo -> exit 0 (B2, qualified=true).
    mode_org.store(true, Ordering::Relaxed);
    {
        let (code, out, err) = run_cli(&[
            "probe",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-api-url",
            srv.url(),
            "--publisher-actor",
            "oath-publisher",
            "--require-qualified",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: ProbeSummary = must_decode_single_json(&out);
        assert!(sum.qualified);
        assert_eq!(sum.mode, DeploymentMode::Enforced);
        assert_eq!(sum.owner_type, "Organization");
    }
}

#[test]
fn test_external_review_remediations_attest_gate_github_publish_drift() {
    if !bwrap_available() {
        eprintln!("SKIP: Tier-2 bwrap unavailable");
        return;
    }

    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let ext_dir = ext_tmp.path();
    run_git(repo_dir, &["init", "-b", "main"]);

    let (_, ver_priv, ver_pub_line) = generate_ed25519_keypair();
    let (_, ver_key_id) = parse_openssh_public_key(&ver_pub_line).unwrap();
    let ver_key_path = ext_dir.join("verifier.pem");
    write_ed25519_key_pem(&ver_key_path, &ver_priv);

    let (_, pub_priv, pub_pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_pub_line).unwrap();
    let pub_key_path = ext_dir.join("publisher.pem");
    write_ed25519_key_pem(&pub_key_path, &pub_priv);

    let floors = AssuranceDimensions {
        freshness_required: false,
        ..hard_floors_go_tier2()
    };
    let pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: "github.com/acme/demo".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        trust_epoch: Counter(1),
        salt: "cli-rem-salt".to_string(),
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["gotest-tier2".to_string()]),
        hard_floors: floors.clone(),
        default_new_case_floor: floors.clone(),
        required_review_quorum: Counter(1),
        ..empty_policy()
    };
    let inv_b = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: "go-core".to_string(),
        platform: default_platform(),
        cases: vec![InventoryCase {
            id: "example.com/rem/TestDyn/case_a".to_string(),
            suite: "example.com/rem".to_string(),
            leaf: "TestDyn/case_a".to_string(),
            purpose: "contract".to_string(),
            profile: "go-core".to_string(),
            claim_ids: Some(vec!["CLAIM-A".to_string()]),
            commitment: floors,
            ..InventoryCase::default()
        }],
    };
    let oracles = vec![OracleControl {
        oracle_id: "orc-rem-1".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "assertion_failed".to_string(),
        expected_fail_reason: "assertion_failed".to_string(),
        premises_satisfiable: true,
        ..OracleControl::default()
    }];
    let signers = format!(
        "verifier@acme.dev,role=verifier {ver_pub_line}\npublisher@acme.dev,role=publisher {pub_pub_line}\n"
    );

    write_file(repo_dir.join(".oath/policy.json"), &serde_json::to_vec_pretty(&pol).unwrap());
    write_file(repo_dir.join(".oath/inventory.json"), &serde_json::to_vec_pretty(&inv_b).unwrap());
    write_file(repo_dir.join(".oath/oracles.json"), &serde_json::to_vec_pretty(&oracles).unwrap());
    write_file(repo_dir.join(".oath/allowed_signers"), signers.as_bytes());
    write_file(repo_dir.join("go.mod"), b"module example.com/rem\n\ngo 1.21\n");
    write_file(
        repo_dir.join("dyn_test.go"),
        b"package rem\nimport \"testing\"\nfunc TestDyn(t *testing.T) { t.Run(\"case_a\", func(t *testing.T) {}) }\n",
    );
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "base B"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    run_git(repo_dir, &["checkout", "-b", "feat-c"]);
    write_file(
        repo_dir.join("dyn_test.go"),
        b"package rem\nimport \"testing\"\nfunc TestDyn(t *testing.T) {\n\tt.Run(\"case_a\", func(t *testing.T) {})\n\tt.Run(\"case_b\", func(t *testing.T) {})\n}\n",
    );
    run_git(repo_dir, &["add", "dyn_test.go"]);
    run_git(repo_dir, &["commit", "-m", "candidate C adds case_b"]);
    let cand_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    run_git(repo_dir, &["checkout", "-b", "feat-fail", &base_oid]);
    write_file(
        repo_dir.join("dyn_test.go"),
        b"package rem\nimport \"testing\"\nfunc TestDyn(t *testing.T) { t.Run(\"case_a\", func(t *testing.T) { t.Fatal(\"domain bug\") }) }\n",
    );
    run_git(repo_dir, &["add", "dyn_test.go"]);
    run_git(repo_dir, &["commit", "-m", "candidate Fail"]);
    let fail_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    run_git(repo_dir, &["checkout", "main"]);

    // 1. attest with auto-loaded inventory + --expected-package + --claim-map + --scheduler-state.
    let claim_map_path = ext_dir.join("claims.json");
    write_file(
        &claim_map_path,
        br#"{"example.com/rem/TestDyn/case_b":["CLAIM-B"]}"#,
    );
    let sched_path = ext_dir.join("sched.json");
    let outcomes_dir = ext_dir.join("outcomes");
    fs::create_dir_all(&outcomes_dir).unwrap();
    let out_env_path = outcomes_dir.join("outcome.json");
    {
        let (code, out, err) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--expected-package",
            "example.com/rem",
            "--claim-map",
            &claim_map_path.to_string_lossy(),
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--out",
            &out_env_path.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let raw_env = fs::read_to_string(&out_env_path).unwrap();
        let dsse: DSSEEnvelope = must_decode_single_json(&raw_env);
        let stmt_bytes = BASE64_STD.decode(&dsse.payload).unwrap();
        let stmt: InTotoStatement = serde_json::from_slice(&stmt_bytes).unwrap();
        let vo: VerifierOutcome = serde_json::from_str(stmt.predicate.get()).unwrap();
        let imp = vo.implementation.expect("implementation payload");
        assert!(
            imp.case_claim_links.as_ref().map(|v| v.len()).unwrap_or(0) >= 2,
            "expected CaseClaimLinks for both CLAIM-A and CLAIM-B: {:?}",
            imp.case_claim_links
        );
    }

    // 2. R44 Persistent domain failure across two CLI attest invocations.
    let fail_sched_path = ext_dir.join("sched-fail.json");
    for n in 1..=2 {
        let (code, out, err) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &fail_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--expected-package",
            "example.com/rem",
            "--scheduler-state",
            &fail_sched_path.to_string_lossy(),
            "--out",
            &ext_dir.join(format!("fail{n}.json")).to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "run {n} out={out} err={err}");
    }

    // 3. Mock GitHub REST + GraphQL server.
    let review_drifted = Arc::new(AtomicBool::new(false));
    let gql_called = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rd_srv = Arc::clone(&review_drifted);
    let gql_srv = Arc::clone(&gql_called);
    let c_srv = cand_oid.clone();
    let b_srv = base_oid.clone();
    let gh_srv = MockHttpServer::start(move |method, path| {
        if method == "GET" && path.ends_with("/repos/acme/demo") {
            (
                200,
                r#"{"node_id":"R_ACME_DEMO","name":"demo","full_name":"acme/demo","default_branch":"main","owner":{"login":"acme","type":"Organization"}}"#
                    .to_string(),
            )
        } else if method == "GET" && path.ends_with("/repos/acme/demo/pulls/42") {
            (
                200,
                format!(
                    r#"{{"number":42,"state":"open","merged":false,"html_url":"https://github.com/acme/demo/pull/42","user":{{"login":"dev"}},"head":{{"sha":"{c_srv}","ref":"feat-c"}},"base":{{"sha":"{b_srv}","ref":"main"}},"updated_at":"2027-01-01T12:00:00Z"}}"#
                ),
            )
        } else if method == "GET" && path.ends_with("/repos/acme/demo/pulls/42/reviews") {
            if rd_srv.load(Ordering::Relaxed) {
                (
                    200,
                    format!(
                        r#"[{{"id":9001,"state":"CHANGES_REQUESTED","commit_id":"{c_srv}","submitted_at":"2027-01-01T12:05:00Z","user":{{"login":"publisher@acme.dev"}}}}]"#
                    ),
                )
            } else {
                (200, "[]".to_string())
            }
        } else if method == "POST" && path.ends_with("/graphql") {
            gql_srv.fetch_add(1, Ordering::Relaxed);
            (
                200,
                format!(
                    r#"{{"data":{{"updateRefs":{{"clientMutationId":"oath-test","refUpdates":[{{"name":"refs/heads/main","target":{{"oid":"{c_srv}"}}}}]}}}}}}"#
                ),
            )
        } else {
            (404, "{}".to_string())
        }
    });

    // 3a. --baseline-lost -> exit 2.
    {
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--outcomes-dir",
            &outcomes_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            gh_srv.url(),
            "--baseline-lost",
        ]);
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out} err={err}");
    }

    // 3b. Live B2 gate emits DSSE-signed AdmissionReceipt.
    let receipt_path = ext_dir.join("admission.dsse.json");
    let assign_out_path = ext_dir.join("assignments.json");
    {
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--outcomes-dir",
            &outcomes_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            gh_srv.url(),
            "--out-assignments",
            &assign_out_path.to_string_lossy(),
            "--out-receipt",
            &receipt_path.to_string_lossy(),
            "--receipt-key",
            &pub_key_path.to_string_lossy(),
            "--receipt-key-id",
            &pub_key_id,
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }

    // 3c. Live review-assignment drift -> exit 4 stale, 0 GraphQL calls.
    review_drifted.store(true, Ordering::Relaxed);
    let bind_store_path = ext_dir.join("bindings-gh.json");
    let gql_url = format!("{}/graphql", gh_srv.url());
    {
        let (code, out, err) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &receipt_path.to_string_lossy(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--github-update-refs",
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            gh_srv.url(),
            "--github-graphql-url",
            &gql_url,
        ]);
        assert_eq!(code, ExitCode::Stale.as_i32(), "out={out} err={err}");
        let sum: PublishSummary = must_decode_single_json(&out);
        assert_eq!(sum.reason, REASON_ASSIGNMENT_ADVANCED);
        assert_eq!(gql_called.load(Ordering::Relaxed), 0);
    }

    // 3d. Without drift -> publish --github-update-refs succeeds.
    review_drifted.store(false, Ordering::Relaxed);
    {
        let (code, out, err) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &receipt_path.to_string_lossy(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--github-update-refs",
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            gh_srv.url(),
            "--github-graphql-url",
            &gql_url,
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: PublishSummary = must_decode_single_json(&out);
        assert!(sum.landed);
        assert_eq!(sum.status, GateStatus::Landed);
        assert_eq!(gql_called.load(Ordering::Relaxed), 1);
    }

    // 4. P0-4: --inventory inside repoDir or overriding base-B .oath/inventory.json -> exit 5.
    let ext_weak_inv = ext_dir.join("weak_inv.json");
    write_file(
        &ext_weak_inv,
        br#"{"schema_version":"oath.inventory/v1","profile":"go-core","cases":[]}"#,
    );
    for inv_arg in [repo_dir.join(".oath/inventory.json"), ext_weak_inv] {
        let (c1, o1, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--inventory",
            &inv_arg.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(c1, ExitCode::PolicyViolation.as_i32(), "attest inv={inv_arg:?} out={o1}");
        let (c2, o2, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--outcomes-dir",
            &outcomes_dir.to_string_lossy(),
            "--inventory",
            &inv_arg.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            gh_srv.url(),
        ]);
        assert_eq!(c2, ExitCode::PolicyViolation.as_i32(), "gate inv={inv_arg:?} out={o2}");
    }

    // P1-8: Contradictory enrollment flags -> exit 5.
    {
        let (code, out, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--outcomes-dir",
            &outcomes_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            gh_srv.url(),
            "--baseline-ran-on-b",
            "--new-area",
            "--has-predecessor",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // P1-1 + R2-P1-2 + R2-P1-3: GitHub APPROVED + drive-by stranger -> exit 0; authorized CHANGES_REQUESTED -> exit 3.
    let auth_changes_req = Arc::new(AtomicBool::new(false));
    let acr_srv = Arc::clone(&auth_changes_req);
    let c2_srv = cand_oid.clone();
    let b2_srv = base_oid.clone();
    let approved_srv = MockHttpServer::start(move |method, path| {
        if method == "GET" && path.ends_with("/repos/acme/demo/pulls/42") {
            (
                200,
                format!(
                    r#"{{"number":42,"state":"open","merged":false,"user":{{"login":"dev"}},"head":{{"sha":"{c2_srv}","ref":"feat-c"}},"base":{{"sha":"{b2_srv}","ref":"main"}},"updated_at":"2027-01-01T12:00:00Z"}}"#
                ),
            )
        } else if method == "GET" && path.ends_with("/repos/acme/demo/pulls/42/reviews") {
            if acr_srv.load(Ordering::Relaxed) {
                (
                    200,
                    format!(
                        r#"[{{"id":88,"state":"CHANGES_REQUESTED","body":"Needs fix","commit_id":"{c2_srv}","submitted_at":"2027-01-01T12:02:00Z","user":{{"login":"publisher@acme.dev"}}}}]"#
                    ),
                )
            } else {
                (
                    200,
                    format!(
                        r#"[{{"id":77,"state":"APPROVED","body":"LGTM","commit_id":"{c2_srv}","submitted_at":"2027-01-01T12:01:00Z","user":{{"login":"PUBLISHER@ACME.DEV"}}}},{{"id":78,"state":"CHANGES_REQUESTED","body":"<!-- oath-spec-assignment {{bad json -->","commit_id":"{c2_srv}","submitted_at":"2027-01-01T12:01:30Z","user":{{"login":"random-driveby-stranger"}}}}]"#
                    ),
                )
            }
        } else {
            (404, "{}".to_string())
        }
    });
    {
        auth_changes_req.store(false, Ordering::Relaxed);
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--outcomes-dir",
            &outcomes_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            approved_srv.url(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }
    {
        auth_changes_req.store(true, Ordering::Relaxed);
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--outcomes-dir",
            &outcomes_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
            "--github-api-url",
            approved_srv.url(),
        ]);
        assert_eq!(code, ExitCode::ReviewRequired.as_i32(), "out={out} err={err}");
        let sum: CLISummary = must_decode_single_json(&out);
        assert_eq!(sum.reason, REASON_ASSIGNMENT_PENDING);
        assert!(!sum.retryable);
    }

    // P1-6: Symlinked --scheduler-state .lock file rejected fail-closed.
    #[cfg(unix)]
    {
        let sym_sched = ext_dir.join("sym-sched.json");
        let victim = ext_dir.join("victim-lock-target");
        std::os::unix::fs::symlink(&victim, format!("{}.lock", sym_sched.to_string_lossy()))
            .unwrap();
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &cand_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--scheduler-state",
            &sym_sched.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
        assert!(!victim.exists());
    }

    // P1-6: R44 canonical order check stays blocked.
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &fail_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--expected-package",
            "example.com/rem",
            "--scheduler-state",
            &fail_sched_path.to_string_lossy(),
            "--out",
            &ext_dir.join("fail3.json").to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out}");
    }

    // P2-2: publish combining --assignments and --github-pr -> exit 5.
    {
        let (code, out, _) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--receipt",
            &receipt_path.to_string_lossy(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--assignments",
            &assign_out_path.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo",
            "--github-pr",
            "42",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // P2-4: probe --require-qualified combining GitHub + Forgejo -> exit 5.
    {
        let (code, out, _) = run_cli(&[
            "probe",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--github-owner",
            "a",
            "--github-repo",
            "b",
            "--forgejo-url",
            "http://127.0.0.1:1",
            "--require-qualified",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }
}

#[test]
fn test_external_review_remediations_check_cache_symlink_and_spec_hardening() {
    let repo_tmp = TempDir::new().unwrap();
    let victim_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let victim_dir = victim_tmp.path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(victim_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    run_git(repo_dir, &["init", "-b", "main"]);
    write_file(repo_dir.join("go.mod"), b"module example.com/cachesec\n\ngo 1.21\n");
    write_file(
        repo_dir.join("a_test.go"),
        b"package cachesec\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n",
    );
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "init"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let oath_local = repo_dir.join(".oath-local");

        // P0-5a: .oath-local symlink escaping repo rejected with exit 5.
        std::os::unix::fs::symlink(victim_dir, &oath_local).unwrap();
        let (code, out, _) = run_cli(&[
            "check",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--",
            ".",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P0-5a out={out}");
        assert!(!victim_dir.join("cache").exists());
        fs::remove_file(&oath_local).unwrap();

        // P0-5b: leaf gocache symlink MUST NOT chmod victim_dir and returns exit 5.
        let parent_dir = repo_dir.join(".oath-local/cache/tier1/local-advisory");
        fs::create_dir_all(&parent_dir).unwrap();
        let leaf_link = parent_dir.join("gocache");
        std::os::unix::fs::symlink(victim_dir, &leaf_link).unwrap();
        let (code, out, _) = run_cli(&[
            "check",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--",
            ".",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P0-5b out={out}");
        assert_eq!(
            fs::metadata(victim_dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::remove_file(&leaf_link).unwrap();

        // P0-5c: pre-existing 0777 gocache fails closed with exit 5.
        fs::create_dir(&leaf_link).unwrap();
        fs::set_permissions(&leaf_link, fs::Permissions::from_mode(0o777)).unwrap();
        let (code, out, _) = run_cli(&[
            "check",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--",
            ".",
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P0-5c out={out}");
        fs::remove_dir_all(&oath_local).unwrap();
    }

    // P1-5a: --classify-only combined with --spec - -> exit 5.
    {
        let (code, out, _) = run_cli_with_stdin(
            &[
                "check",
                "--classify-only",
                "--spec",
                "-",
                "--json",
                "--repo",
                &repo_dir.to_string_lossy(),
            ],
            br#"{"packages":["./..."]}"#,
        );
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P1-5a out={out}");
    }

    // P1-5b: --spec - stdin smuggling stdlib package "errors" -> exit 5.
    {
        let (code, out, _) = run_cli_with_stdin(
            &[
                "check",
                "--spec",
                "-",
                "--json",
                "--repo",
                &repo_dir.to_string_lossy(),
            ],
            br#"{"project_id":"p","packages":["errors"]}"#,
        );
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "P1-5b out={out}");
    }

    // R2-P2-2: --spec - with invalid --candidate -> exit 2.
    {
        let (code, out, _) = run_cli_with_stdin(
            &[
                "check",
                "--spec",
                "-",
                "--candidate",
                "nonexistent-ref-xyz",
                "--json",
                "--repo",
                &repo_dir.to_string_lossy(),
            ],
            br#"{"project_id":"p","packages":["./..."]}"#,
        );
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "R2-P2-2 out={out}");
    }
}

// ---------------------------------------------------------------------------
// 6. TestDurableFailureHistoryAndAuditSeparation_R43_R44_R52
// ---------------------------------------------------------------------------

#[test]
fn test_durable_failure_history_and_audit_separation_r43_r44_r52() {
    if !bwrap_available() {
        eprintln!("SKIP: Tier-2 bwrap unavailable");
        return;
    }

    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let ext_dir = ext_tmp.path();
    let audit_dir = ext_dir.join("private-audit");
    let bind_store_path = ext_dir.join("binding-store.json");
    let sched_path = ext_dir.join("scheduler.json");

    run_git(repo_dir, &["init", "-b", "main"]);

    let (_, ver_priv, ver_pub_line) = generate_ed25519_keypair();
    let (_, ver_key_id) = parse_openssh_public_key(&ver_pub_line).unwrap();
    let ver_key_path = ext_dir.join("verifier.pem");
    write_ed25519_key_pem(&ver_key_path, &ver_priv);

    let (_, pub_priv, pub_pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_pub_line).unwrap();
    let pub_key_path = ext_dir.join("publisher.pem");
    write_ed25519_key_pem(&pub_key_path, &pub_priv);

    let floors = AssuranceDimensions {
        freshness_required: false,
        ..hard_floors_go_tier2()
    };
    let pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: "org:acme/demo-history".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        trust_epoch: Counter(1),
        salt: "hist-salt-r43".to_string(),
        spec_root_prefixes: Some(vec!["docs/".to_string()]),
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["gotest-tier2".to_string()]),
        hard_floors: floors.clone(),
        default_new_case_floor: floors.clone(),
        required_review_quorum: Counter(1),
        ..empty_policy()
    };
    let inv_b = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: "go-core".to_string(),
        platform: default_platform(),
        cases: vec![InventoryCase {
            id: "example.com/hist/TestCore".to_string(),
            suite: "example.com/hist".to_string(),
            leaf: "TestCore".to_string(),
            purpose: "contract".to_string(),
            profile: "go-core".to_string(),
            commitment: floors,
            ..InventoryCase::default()
        }],
    };
    let oracles = vec![OracleControl {
        oracle_id: "orc-hist-1".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "assertion_failed".to_string(),
        expected_fail_reason: "assertion_failed".to_string(),
        premises_satisfiable: true,
        ..OracleControl::default()
    }];
    let signers = format!(
        "verifier@acme.dev,role=verifier {ver_pub_line}\npublisher@acme.dev,role=publisher {pub_pub_line}\n"
    );
    write_file(repo_dir.join(".oath/policy.json"), &serde_json::to_vec_pretty(&pol).unwrap());
    write_file(repo_dir.join(".oath/inventory.json"), &serde_json::to_vec_pretty(&inv_b).unwrap());
    write_file(repo_dir.join(".oath/oracles.json"), &serde_json::to_vec_pretty(&oracles).unwrap());
    write_file(repo_dir.join(".oath/allowed_signers"), signers.as_bytes());
    write_file(repo_dir.join("docs/SPEC.md"), b"# Spec v1\n");
    write_file(repo_dir.join("go.mod"), b"module example.com/hist\n\ngo 1.21\n");
    write_file(
        repo_dir.join("core_test.go"),
        b"package hist\nimport \"testing\"\nfunc TestCore(t *testing.T) {}\n",
    );
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "base B"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    // Candidate 1 (fail_oid): genuine failing test with unique diagnostic token.
    run_git(repo_dir, &["checkout", "-b", "cand-fail", &base_oid]);
    write_file(
        repo_dir.join("core_test.go"),
        b"package hist\nimport \"testing\"\nfunc TestCore(t *testing.T) { t.Fatal(\"RAW_ATTEST_SECRET_TOKEN_98765\") }\n",
    );
    run_git(repo_dir, &["add", "core_test.go"]);
    run_git(repo_dir, &["commit", "-m", "failing candidate"]);
    let fail_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    // Candidate 2 (pv_oid): escaping symlink with unique secret path name.
    run_git(repo_dir, &["checkout", "-b", "cand-pv", &base_oid]);
    #[cfg(unix)]
    std::os::unix::fs::symlink("../../etc/passwd", repo_dir.join("secret-escape-marker-777"))
        .unwrap();
    run_git(repo_dir, &["add", "secret-escape-marker-777"]);
    run_git(repo_dir, &["commit", "-m", "escaping symlink violation"]);
    let pv_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    // Candidate 3 (reuse_oid): valid passing candidate reused across review_required -> approved.
    run_git(repo_dir, &["checkout", "-b", "cand-reuse", &base_oid]);
    write_file(
        repo_dir.join("core_test.go"),
        b"package hist\nimport \"testing\"\nfunc TestCore(t *testing.T) { _ = 42 }\n",
    );
    run_git(repo_dir, &["add", "core_test.go"]);
    run_git(repo_dir, &["commit", "-m", "reusable candidate C"]);
    let reuse_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    run_git(repo_dir, &["checkout", "main"]);

    let initial_commit_count = run_git(repo_dir, &["rev-list", "--all", "--count"]);

    // 1. R44 + R52: attest on fail_oid.
    let fail_outcomes_dir = ext_dir.join("fail-outcomes");
    fs::create_dir_all(&fail_outcomes_dir).unwrap();
    let fail_outcome_path = fail_outcomes_dir.join("fail.dsse.json");
    {
        let (code, out, err) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &fail_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--audit-dir",
            &audit_dir.to_string_lossy(),
            "--out",
            &fail_outcome_path.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        assert!(
            !out.contains("RAW_ATTEST_SECRET_TOKEN_98765"),
            "R52 LEAK: {out}"
        );
        let sum: AttestSummary = must_decode_single_json(&out);
        let audit_id = audit_id_from_digest(&sum.audit_record_digest).expect("valid audit digest");
        let (rec, blob) = read_audit_record(&audit_dir, &audit_id).unwrap();
        assert_eq!(rec.integrity_digest, sum.audit_record_digest);
        assert!(String::from_utf8_lossy(&blob).contains("RAW_ATTEST_SECRET_TOKEN_98765"));
        let sched_disk = fs::read_to_string(&sched_path).unwrap();
        assert!(!sched_disk.contains("RAW_ATTEST_SECRET_TOKEN_98765"));
    }

    // Second attest on identical fail_oid blocked by R44.
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &fail_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out}");
    }

    // 2. gate B2 on fail_oid persists GateEvaluation + quarantines raw failure.
    let absent_assign_path = ext_dir.join("assignments-absent.json");
    write_file(
        &absent_assign_path,
        br#"{"snapshot_id":"snap-absent","authoritative_lookup":true,"authoritative_absent":true}"#,
    );
    let fail_eval_path = ext_dir.join("fail-eval.json");
    {
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &fail_oid,
            "--assignments",
            &absent_assign_path.to_string_lossy(),
            "--outcomes-dir",
            &fail_outcomes_dir.to_string_lossy(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--audit-dir",
            &audit_dir.to_string_lossy(),
            "--out-eval",
            &fail_eval_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let ev: GateEvaluation = must_decode_single_json(&fs::read_to_string(&fail_eval_path).unwrap());
        assert_eq!(ev.candidate_commit, fail_oid);
        assert_eq!(ev.status, GateStatus::Failed);
        let fail_audit_id = audit_id_from_digest(&ev.audit_record_digest).unwrap();
        let (_, fail_blob) = read_audit_record(&audit_dir, &fail_audit_id).unwrap();
        assert!(String::from_utf8_lossy(&fail_blob).contains("RAW_ATTEST_SECRET_TOKEN_98765"));
    }

    // 3. R52 PolicyViolation separation on pv_oid.
    let pv_eval_path = ext_dir.join("pv-eval.json");
    {
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pv_oid,
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--audit-dir",
            &audit_dir.to_string_lossy(),
            "--out-eval",
            &pv_eval_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out} err={err}");
        assert!(!out.contains("secret-escape-marker-777"));
        let raw_pv_eval = fs::read_to_string(&pv_eval_path).unwrap();
        assert!(!raw_pv_eval.contains("secret-escape-marker-777"));
        let raw_store = fs::read_to_string(&bind_store_path).unwrap();
        let raw_journal = fs::read_to_string(evaluation_journal_path(&bind_store_path)).unwrap();
        assert!(!format!("{raw_store}{raw_journal}").contains("secret-escape-marker-777"));
        let pv_ev: GateEvaluation = must_decode_single_json(&raw_pv_eval);
        let pv_audit_id = audit_id_from_digest(&pv_ev.audit_record_digest).unwrap();
        let (_, pv_blob) = read_audit_record(&audit_dir, &pv_audit_id).unwrap();
        assert!(String::from_utf8_lossy(&pv_blob).contains("secret-escape-marker-777"));
    }

    // 4. R43 Reuse of exact candidate reuse_oid.
    let reuse_outcomes_dir = ext_dir.join("reuse-outcomes");
    fs::create_dir_all(&reuse_outcomes_dir).unwrap();
    for run_num in 1..=2 {
        let (code, out, err) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &reuse_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--audit-dir",
            &audit_dir.to_string_lossy(),
            "--out",
            &reuse_outcomes_dir.join("reuse.dsse.json").to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "run {run_num} out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert_eq!(sum.reused, run_num == 2, "run {run_num} out={out}");
    }

    let pr_approved = Arc::new(AtomicBool::new(false));
    let pa_srv = Arc::clone(&pr_approved);
    let r_srv = reuse_oid.clone();
    let b_srv = base_oid.clone();
    let gh_srv = MockHttpServer::start(move |method, path| {
        if method == "GET" && path.ends_with("/repos/acme/demo-history/pulls/7") {
            (
                200,
                format!(
                    r#"{{"number":7,"state":"open","merged":false,"user":{{"login":"dev"}},"head":{{"sha":"{r_srv}","ref":"cand-reuse"}},"base":{{"sha":"{b_srv}","ref":"main"}},"updated_at":"2027-01-01T12:00:00Z"}}"#
                ),
            )
        } else if method == "GET" && path.ends_with("/repos/acme/demo-history/pulls/7/reviews") {
            if pa_srv.load(Ordering::Relaxed) {
                (
                    200,
                    format!(
                        r#"[{{"id":202,"state":"APPROVED","body":"Approved","commit_id":"{r_srv}","submitted_at":"2027-01-01T12:05:00Z","user":{{"login":"publisher@acme.dev"}}}}]"#
                    ),
                )
            } else {
                (
                    200,
                    format!(
                        r#"[{{"id":201,"state":"CHANGES_REQUESTED","body":"Wait for reviewer","commit_id":"{r_srv}","submitted_at":"2027-01-01T12:01:00Z","user":{{"login":"publisher@acme.dev"}}}}]"#
                    ),
                )
            }
        } else {
            (404, "{}".to_string())
        }
    });

    {
        pr_approved.store(false, Ordering::Relaxed);
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &reuse_oid,
            "--outcomes-dir",
            &reuse_outcomes_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo-history",
            "--github-pr",
            "7",
            "--github-api-url",
            gh_srv.url(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--audit-dir",
            &audit_dir.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::ReviewRequired.as_i32(), "out={out} err={err}");
    }

    let receipt_path = ext_dir.join("reuse-receipt.dsse.json");
    {
        pr_approved.store(true, Ordering::Relaxed);
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &reuse_oid,
            "--outcomes-dir",
            &reuse_outcomes_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "demo-history",
            "--github-pr",
            "7",
            "--github-api-url",
            gh_srv.url(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--audit-dir",
            &audit_dir.to_string_lossy(),
            "--out-receipt",
            &receipt_path.to_string_lossy(),
            "--receipt-key",
            &pub_key_path.to_string_lossy(),
            "--receipt-key-id",
            &pub_key_id,
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }
    {
        let (code, out, err) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--ref",
            "refs/heads/main",
            "--receipt",
            &receipt_path.to_string_lossy(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        assert_eq!(run_git(repo_dir, &["rev-parse", "refs/heads/main"]), reuse_oid);
    }

    assert_eq!(
        run_git(repo_dir, &["rev-list", "--all", "--count"]),
        initial_commit_count
    );
    assert!(run_git(repo_dir, &["for-each-ref", "refs/oath/attempts"]).is_empty());

    // 5. Read-only `oath history`.
    let ro_tmp = TempDir::new().unwrap();
    let ro_dir = ro_tmp.path();
    let ro_bind = ro_dir.join("binding-store.json");
    let ro_sched = ro_dir.join("scheduler.json");
    write_file(&ro_bind, &fs::read(&bind_store_path).unwrap());
    write_file(
        evaluation_journal_path(&ro_bind),
        &fs::read(evaluation_journal_path(&bind_store_path)).unwrap(),
    );
    write_file(&ro_sched, &fs::read(&sched_path).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
    }
    let res = {
        let (code, out, err) = run_cli(&[
            "history",
            "--json",
            "--binding-store",
            &ro_bind.to_string_lossy(),
            "--scheduler-state",
            &ro_sched.to_string_lossy(),
        ]);
        let (c2, o2, _) = run_cli(&[
            "history",
            "--json",
            "--binding-store",
            &ro_bind.to_string_lossy(),
            "--candidate",
            &reuse_oid,
            "--status",
            "review_required",
        ]);
        (code, out, err, c2, o2)
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(ro_dir, fs::Permissions::from_mode(0o700));
    }
    let (code, out, err, c2, o2) = res;
    assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    assert!(!out.contains("secret-escape-marker-777"));
    assert!(!out.contains("RAW_ATTEST_SECRET_TOKEN_98765"));
    let hs: HistorySummary = must_decode_single_json(&out);
    assert_eq!(hs.total_evaluations, 3);
    assert_eq!(hs.returned, 3);
    assert_eq!(hs.persistent_failures.len(), 1);
    assert_eq!(hs.persistent_failures[0].project_id, "org:acme/demo-history");
    assert!(hs.scheduler_groups.len() >= 2);

    assert_eq!(c2, ExitCode::Success.as_i32(), "o2={o2}");
    let hs2: HistorySummary = must_decode_single_json(&o2);
    assert_eq!(hs2.returned, 1);
    assert_eq!(hs2.evaluations[0].candidate_commit, reuse_oid);
    assert_eq!(hs2.evaluations[0].status, GateStatus::ReviewRequired);

    // 6. Negative security checks.
    {
        let (c, o, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &reuse_oid,
            "--audit-dir",
            &repo_dir.join(".oath-audit-inside").to_string_lossy(),
        ]);
        assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "out={o}");
    }
    {
        let (c, o, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &reuse_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--audit-dir",
            &repo_dir.join("inside-audit").to_string_lossy(),
        ]);
        assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "out={o}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sym_audit = ext_dir.join("sym-audit");
        std::os::unix::fs::symlink(&audit_dir, &sym_audit).unwrap();
        let (c, o, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &reuse_oid,
            "--audit-dir",
            &sym_audit.to_string_lossy(),
        ]);
        assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "out={o}");

        let world_audit = ext_dir.join("world-audit");
        fs::create_dir(&world_audit).unwrap();
        fs::set_permissions(&world_audit, fs::Permissions::from_mode(0o777)).unwrap();
        let (c, o, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &reuse_oid,
            "--audit-dir",
            &world_audit.to_string_lossy(),
        ]);
        assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "out={o}");

        let sym_bind = ext_dir.join("sym-bind.json");
        std::os::unix::fs::symlink(&bind_store_path, &sym_bind).unwrap();
        let (c, o, _) = run_cli(&[
            "history",
            "--json",
            "--binding-store",
            &sym_bind.to_string_lossy(),
        ]);
        assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "out={o}");

        // P2-P0-1: symlinked ancestor in --audit-dir rejected.
        let real_target = TempDir::new().unwrap();
        let real_sub = real_target.path().join("sub");
        fs::create_dir(&real_sub).unwrap();
        fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_anc = ext_dir.join("sym-ancestor");
        std::os::unix::fs::symlink(real_target.path(), &sym_anc).unwrap();
        let (c, o, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &fail_oid,
            "--assignments",
            &absent_assign_path.to_string_lossy(),
            "--outcomes-dir",
            &fail_outcomes_dir.to_string_lossy(),
            "--audit-dir",
            &sym_anc.join("sub").to_string_lossy(),
        ]);
        assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "P2-P0-1 out={o}");
        assert_eq!(fs::read_dir(&real_sub).unwrap().count(), 0);

        // P2-P1-4: symlinked binding-store .lock returns exit 5 + valid JSON in B1 & B2.
        for m in ["B1", "B2"] {
            let lock_tmp = TempDir::new().unwrap();
            let bs_lock_path = lock_tmp.path().join("bs.json");
            let victim = lock_tmp.path().join("victim-lock");
            std::os::unix::fs::symlink(&victim, format!("{}.lock", bs_lock_path.to_string_lossy()))
                .unwrap();
            let (c, o, e) = run_cli(&[
                "gate",
                "--mode",
                m,
                "--json",
                "--repo",
                &repo_dir.to_string_lossy(),
                "--base",
                &base_oid,
                "--candidate",
                &fail_oid,
                "--assignments",
                &absent_assign_path.to_string_lossy(),
                "--outcomes-dir",
                &fail_outcomes_dir.to_string_lossy(),
                "--binding-store",
                &bs_lock_path.to_string_lossy(),
            ]);
            assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "m={m} out={o} err={e}");
            let sum: CLISummary = must_decode_single_json(&o);
            assert_eq!(sum.status, GateStatus::PolicyViolation);
            assert_eq!(sum.reason, REASON_ESCAPING_SYMLINK_OR_COLLISION);
        }
    }
    {
        let (c, o, _) = run_cli(&[
            "history",
            "--json",
            "--binding-store",
            &ro_bind.to_string_lossy(),
            "extra-arg",
        ]);
        assert_eq!(c, ExitCode::PolicyViolation.as_i32(), "out={o}");
    }
}

// ---------------------------------------------------------------------------
// 7. TestExternalReviewRemediations_Budget_R44CommitDecoupling_VerifiedReuse_ApprovalResume
// ---------------------------------------------------------------------------

#[test]
fn test_external_review_remediations_budget_r44_verified_reuse_approval_resume() {
    if !bwrap_available() {
        eprintln!("SKIP: Tier-2 bwrap unavailable");
        return;
    }

    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    let ext_dir = ext_tmp.path();
    let sched_path = ext_dir.join("scheduler.json");
    let bind_store_path = ext_dir.join("binding-store.json");
    let result_cache_dir = ext_dir.join("result-cache");

    run_git(repo_dir, &["init", "-b", "main"]);

    let (_, ver_priv, ver_pub_line) = generate_ed25519_keypair();
    let (_, ver_key_id) = parse_openssh_public_key(&ver_pub_line).unwrap();
    let ver_key_path = ext_dir.join("verifier.pem");
    write_ed25519_key_pem(&ver_key_path, &ver_priv);

    let (_, pub_priv, pub_pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_pub_line).unwrap();
    let pub_key_path = ext_dir.join("publisher.pem");
    write_ed25519_key_pem(&pub_key_path, &pub_priv);

    let floors = AssuranceDimensions {
        freshness_required: false,
        ..hard_floors_go_tier2()
    };
    let pol = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: "github.com/acme/remediation-check".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        trust_epoch: Counter(1),
        salt: "rem-v2-salt".to_string(),
        default_profile: "go-core".to_string(),
        required_profiles: Some(vec!["go-core".to_string()]),
        required_verifiers: Some(vec!["gotest-tier2".to_string()]),
        global_worker_budget: Counter(4),
        hard_floors: floors.clone(),
        default_new_case_floor: floors.clone(),
        required_review_quorum: Counter(1),
        ..empty_policy()
    };
    let inv_b = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: "go-core".to_string(),
        platform: default_platform(),
        cases: vec![InventoryCase {
            id: "example.com/rem2/TestUnit".to_string(),
            suite: "example.com/rem2".to_string(),
            leaf: "TestUnit".to_string(),
            purpose: "contract".to_string(),
            profile: "go-core".to_string(),
            commitment: floors,
            ..InventoryCase::default()
        }],
    };
    let oracles = vec![OracleControl {
        oracle_id: "orc-rem2".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "assertion_failed".to_string(),
        expected_fail_reason: "assertion_failed".to_string(),
        premises_satisfiable: true,
        ..OracleControl::default()
    }];
    let signers = format!(
        "verifier@acme.dev,role=verifier {ver_pub_line}\npublisher@acme.dev,role=publisher {pub_pub_line}\n"
    );

    write_file(repo_dir.join(".oath/policy.json"), &serde_json::to_vec_pretty(&pol).unwrap());
    write_file(repo_dir.join(".oath/inventory.json"), &serde_json::to_vec_pretty(&inv_b).unwrap());
    write_file(repo_dir.join(".oath/oracles.json"), &serde_json::to_vec_pretty(&oracles).unwrap());
    write_file(repo_dir.join(".oath/allowed_signers"), signers.as_bytes());
    write_file(repo_dir.join("go.mod"), b"module example.com/rem2\n\ngo 1.21\n");
    write_file(
        repo_dir.join("unit_test.go"),
        b"package rem2\nimport \"testing\"\nfunc TestUnit(t *testing.T) {}\n",
    );
    run_git(repo_dir, &["add", "."]);
    run_git(repo_dir, &["commit", "-m", "base B"]);
    let base_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);

    // 1. Finding #1: Five sequential passing commits with GlobalWorkerBudget=4 MUST ALL SUCCEED.
    let mut pass_commits = Vec::new();
    for i in 1..=5 {
        run_git(repo_dir, &["checkout", "-b", &format!("pass-{i}"), &base_oid]);
        write_file(
            repo_dir.join("unit_test.go"),
            format!("package rem2\nimport \"testing\"\nfunc TestUnit(t *testing.T) {{ _ = {i} }}\n")
                .as_bytes(),
        );
        run_git(repo_dir, &["add", "unit_test.go"]);
        run_git(repo_dir, &["commit", "-m", &format!("pass commit {i}")]);
        let c_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
        pass_commits.push(c_oid.clone());

        let (code, out, err) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &c_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--out",
            &ext_dir.join(format!("pass-{i}.dsse.json")).to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "commit {i} out={out} err={err}");
    }

    // 2a. R44 vs R45: identical-tree different-SHA bug_oid2 MUST hit R44 persistent failure from bug_oid1.
    run_git(repo_dir, &["checkout", "-b", "bug-branch", &base_oid]);
    write_file(
        repo_dir.join("unit_test.go"),
        b"package rem2\nimport \"testing\"\nfunc TestUnit(t *testing.T) { t.Fatal(\"genuine bug\") }\n",
    );
    run_git(repo_dir, &["add", "unit_test.go"]);
    run_git(repo_dir, &["commit", "-m", "bug attempt 1"]);
    let bug_oid1 = run_git(repo_dir, &["rev-parse", "HEAD"]);
    run_git(
        repo_dir,
        &[
            "commit",
            "--amend",
            "-m",
            "bug attempt 2 different commit SHA identical tree",
        ],
    );
    let bug_oid2 = run_git(repo_dir, &["rev-parse", "HEAD"]);
    assert_ne!(bug_oid1, bug_oid2);

    let first_bug_run_id = {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &bug_oid1,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out}");
        let sum: AttestSummary = must_decode_single_json(&out);
        sum.run_id
    };
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &bug_oid2,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert_eq!(sum.run_id, first_bug_run_id);
    }

    // 2b. R45 Positive Evidence: amended pass_twin_oid MUST NOT reuse pass_commits[0].
    run_git(repo_dir, &["checkout", "-b", "pass-twin", &pass_commits[0]]);
    run_git(
        repo_dir,
        &[
            "commit",
            "--amend",
            "-m",
            "pass twin different commit SHA identical tree",
        ],
    );
    let pass_twin_oid = run_git(repo_dir, &["rev-parse", "HEAD"]);
    assert_ne!(pass_twin_oid, pass_commits[0]);
    {
        let (code, out, err) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_twin_oid,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--out",
            &ext_dir.join("pass-twin.dsse.json").to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert!(!sum.reused);
    }
    {
        let twin_bad_dir = ext_dir.join("twin-bad-outcomes");
        fs::create_dir_all(&twin_bad_dir).unwrap();
        fs::copy(
            ext_dir.join("pass-1.dsse.json"),
            twin_bad_dir.join("pass-1.dsse.json"),
        )
        .unwrap();
        let absent_assign = ext_dir.join("absent-assign.json");
        write_file(
            &absent_assign,
            br#"{"snapshot_id":"s1","authoritative_lookup":true,"authoritative_absent":true}"#,
        );
        let (code, out, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_twin_oid,
            "--assignments",
            &absent_assign.to_string_lossy(),
            "--outcomes-dir",
            &twin_bad_dir.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // 3. Approval resumption on exact same pass_commits[0].
    run_git(repo_dir, &["checkout", "main"]);
    let approved = Arc::new(AtomicBool::new(false));
    let ap_srv = Arc::clone(&approved);
    let p0_srv = pass_commits[0].clone();
    let b_srv = base_oid.clone();
    let gh_srv = MockHttpServer::start(move |method, path| {
        if method == "GET" && path.ends_with("/repos/acme/remediation-check/pulls/99") {
            (
                200,
                format!(
                    r#"{{"number":99,"state":"open","merged":false,"user":{{"login":"dev"}},"head":{{"sha":"{p0_srv}","ref":"pass-1"}},"base":{{"sha":"{b_srv}","ref":"main"}},"updated_at":"2027-01-01T12:00:00Z"}}"#
                ),
            )
        } else if method == "GET" && path.ends_with("/repos/acme/remediation-check/pulls/99/reviews") {
            if ap_srv.load(Ordering::Relaxed) {
                (
                    200,
                    format!(
                        r#"[{{"id":502,"state":"APPROVED","body":"Ship it","commit_id":"{p0_srv}","submitted_at":"2027-01-01T12:05:00Z","user":{{"login":"publisher@acme.dev"}}}}]"#
                    ),
                )
            } else {
                (
                    200,
                    format!(
                        r#"[{{"id":501,"state":"CHANGES_REQUESTED","body":"Hold","commit_id":"{p0_srv}","submitted_at":"2027-01-01T12:01:00Z","user":{{"login":"publisher@acme.dev"}}}}]"#
                    ),
                )
            }
        } else {
            (404, "{}".to_string())
        }
    });

    let pass1_outcomes = ext_dir.join("pass1-outcomes");
    fs::create_dir_all(&pass1_outcomes).unwrap();
    {
        approved.store(false, Ordering::Relaxed);
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--out",
            &pass1_outcomes.join("gotest.dsse.json").to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert!(sum.reused);
    }
    {
        let (code, out, _) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--outcomes-dir",
            &pass1_outcomes.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "remediation-check",
            "--github-pr",
            "99",
            "--github-api-url",
            gh_srv.url(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::ReviewRequired.as_i32(), "out={out}");
    }

    let resumed_dir = ext_dir.join("resumed-outcomes");
    fs::create_dir_all(&resumed_dir).unwrap();
    {
        approved.store(true, Ordering::Relaxed);
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--out",
            &resumed_dir.join("gotest.dsse.json").to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert!(sum.reused);
    }

    let receipt_path = ext_dir.join("resumed-receipt.dsse.json");
    {
        let (code, out, err) = run_cli(&[
            "gate",
            "--mode",
            "B2",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--outcomes-dir",
            &resumed_dir.to_string_lossy(),
            "--github-owner",
            "acme",
            "--github-repo",
            "remediation-check",
            "--github-pr",
            "99",
            "--github-api-url",
            gh_srv.url(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
            "--out-receipt",
            &receipt_path.to_string_lossy(),
            "--receipt-key",
            &pub_key_path.to_string_lossy(),
            "--receipt-key-id",
            &pub_key_id,
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }
    {
        let (code, out, err) = run_cli(&[
            "publish",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--ref",
            "refs/heads/main",
            "--receipt",
            &receipt_path.to_string_lossy(),
            "--binding-store",
            &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        assert_eq!(
            run_git(repo_dir, &["rev-parse", "refs/heads/main"]),
            pass_commits[0]
        );
    }

    // Step C: --no-cache bypasses reuse; tampered cache files rejected; inside-repo & symlinked --result-cache rejected.
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--no-cache",
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert!(!sum.reused);
    }

    let entries: Vec<_> = fs::read_dir(&result_cache_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(!entries.is_empty());
    for p in entries {
        if p.to_string_lossy().ends_with(".dsse.json") {
            let mut raw = fs::read(&p).unwrap();
            if let Some(pos) = raw.iter().position(|b| *b == b'e') {
                raw[pos] = b'E';
            }
            let _ = fs::write(&p, raw);
        }
    }
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &ver_key_id,
            "--scheduler-state",
            &sched_path.to_string_lossy(),
            "--result-cache",
            &result_cache_dir.to_string_lossy(),
            "--",
            "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert!(!sum.reused);
    }
    {
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--key",
            &ver_key_path.to_string_lossy(),
            "--result-cache",
            &repo_dir.join(".oath-cache-inside").to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }
    #[cfg(unix)]
    {
        let sym_cache = ext_dir.join("sym-result-cache");
        std::os::unix::fs::symlink(&result_cache_dir, &sym_cache).unwrap();
        let (code, out, _) = run_cli(&[
            "attest",
            "--json",
            "--repo",
            &repo_dir.to_string_lossy(),
            "--base",
            &base_oid,
            "--candidate",
            &pass_commits[0],
            "--key",
            &ver_key_path.to_string_lossy(),
            "--result-cache",
            &sym_cache.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }

    // P3-P0-1 Regression: cross-package & claim-map cache replay rejected via signed payload digests.
    {
        let mix_tmp = TempDir::new().unwrap();
        let mix_ext = TempDir::new().unwrap();
        let mix_repo = mix_tmp.path();
        let mix_cache = mix_ext.path().join("mix-cache");
        run_git(mix_repo, &["init", "-b", "main"]);
        let mut pol_mix = pol.clone();
        pol_mix.project_id = "github.com/acme/p3-p0-1".to_string();
        write_file(
            mix_repo.join(".oath/policy.json"),
            &serde_json::to_vec_pretty(&pol_mix).unwrap(),
        );
        write_file(mix_repo.join(".oath/allowed_signers"), signers.as_bytes());
        write_file(mix_repo.join("go.mod"), b"module example.com/mix\n\ngo 1.21\n");
        write_file(
            mix_repo.join("pkg_pass/pass_test.go"),
            b"package pkg_pass\nimport \"testing\"\nfunc TestPassOnly(t *testing.T) {}\n",
        );
        write_file(
            mix_repo.join("pkg_fail/fail_test.go"),
            b"package pkg_fail\nimport \"testing\"\nfunc TestFailHere(t *testing.T) { t.Fatal(\"boom\") }\n",
        );
        run_git(mix_repo, &["add", "."]);
        run_git(mix_repo, &["commit", "-m", "mixed base"]);
        let mix_oid = run_git(mix_repo, &["rev-parse", "HEAD"]);

        {
            let (code, out, err) = run_cli(&[
                "attest",
                "--json",
                "--repo",
                &mix_repo.to_string_lossy(),
                "--base",
                &mix_oid,
                "--candidate",
                &mix_oid,
                "--key",
                &ver_key_path.to_string_lossy(),
                "--result-cache",
                &mix_cache.to_string_lossy(),
                "--",
                "./pkg_pass",
            ]);
            assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        }
        let cached_ents: Vec<_> = fs::read_dir(&mix_cache)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(cached_ents.len(), 1);
        let signed_pass_dsse = fs::read(&cached_ents[0]).unwrap();

        let sess = GitSession::open(mix_repo).unwrap();
        let oid = sess.resolve_rev_cli(&mix_oid).unwrap();
        let snap = sess.open_commit(oid).unwrap();
        let pol_raw = fs::read(mix_repo.join(".oath/policy.json")).unwrap();
        let pol_loaded = oath_core::parse_policy(&pol_raw).unwrap();
        let built = build_source_manifest(&sess, &snap, false, false).unwrap();
        let mix_spec = compute_spec_digest_local(Some(&pol_loaded), Some(&built.manifest));

        let compute_reuse_key = |pkgs: &[&str], claims: BTreeMap<String, Vec<String>>| -> String {
            let pub_sum = sha256_hex(ver_priv.verifying_key().as_bytes());
            let bin_hash = std::env::current_exe()
                .ok()
                .and_then(|p| fs::read(p).ok())
                .map(|b| sha256_hex(&b))
                .unwrap_or_default();
            let go_version = Command::new("/usr/local/go/bin/go")
                .arg("version")
                .output()
                .or_else(|_| Command::new("go").arg("version").output())
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            #[derive(Serialize)]
            struct KeyPayload<'a> {
                schema: &'a str,
                project_id: &'a str,
                commit_oid: &'a str,
                tree_oid: &'a str,
                manifest_digest: &'a str,
                policy_digest: &'a str,
                spec_identity: &'a str,
                trust_epoch: Counter,
                salt: &'a str,
                platform: String,
                profile: &'a str,
                purpose: &'a str,
                verifier_id: &'a str,
                oracle_independence: &'a str,
                #[serde(skip_serializing_if = "String::is_empty")]
                key_id: String,
                signer_pub_sha256: String,
                go_version: String,
                #[serde(skip_serializing_if = "String::is_empty")]
                binary_sha256: String,
                packages: &'a [&'a str],
                #[serde(skip_serializing_if = "BTreeMap::is_empty")]
                claim_mappings: BTreeMap<String, Vec<String>>,
            }
            let kp = KeyPayload {
                schema: "oath.attest-reuse-key/v1",
                project_id: &pol_loaded.project_id,
                commit_oid: &mix_oid,
                tree_oid: &built.manifest.tree_oid,
                manifest_digest: &built.manifest.digest,
                policy_digest: &pol_loaded.digest,
                spec_identity: &mix_spec,
                trust_epoch: pol_loaded.trust_epoch,
                salt: &pol_loaded.salt,
                platform: default_platform(),
                profile: "go-core",
                purpose: "contract",
                verifier_id: "gotest-tier2",
                oracle_independence: "protected_blackbox",
                key_id: String::new(),
                signer_pub_sha256: pub_sum,
                go_version,
                binary_sha256: bin_hash,
                packages: pkgs,
                claim_mappings: claims,
            };
            canonical_json_and_sha256(&kp).unwrap().1
        };

        let all_key = compute_reuse_key(&["./..."], BTreeMap::new());
        write_file(mix_cache.join(format!("{all_key}.dsse.json")), &signed_pass_dsse);

        // Run attest on ./... -> MUST reject replayed ./pkg_pass DSSE and fail (exit 1).
        {
            let (code, out, err) = run_cli(&[
                "attest",
                "--json",
                "--repo",
                &mix_repo.to_string_lossy(),
                "--base",
                &mix_oid,
                "--candidate",
                &mix_oid,
                "--key",
                &ver_key_path.to_string_lossy(),
                "--result-cache",
                &mix_cache.to_string_lossy(),
                "--",
                "./...",
            ]);
            assert_eq!(code, ExitCode::Failed.as_i32(), "P3-P0-1 out={out} err={err}");
        }

        // Plant no-claim-map DSSE onto --claim-map cache filename -> must reject & run fresh, then hit warm cache.
        let cm_path = mix_ext.path().join("mix-claims.json");
        write_file(
            &cm_path,
            br#"{"example.com/mix/pkg_pass/TestPassOnly":["CLAIM-P3-1"]}"#,
        );
        let mut claims = BTreeMap::new();
        claims.insert(
            "example.com/mix/pkg_pass/TestPassOnly".to_string(),
            vec!["CLAIM-P3-1".to_string()],
        );
        let claim_key = compute_reuse_key(&["./pkg_pass"], claims);
        write_file(mix_cache.join(format!("{claim_key}.dsse.json")), &signed_pass_dsse);
        let claim_out_path = mix_ext.path().join("claim-out.dsse.json");
        {
            let (code, out, err) = run_cli(&[
                "attest",
                "--json",
                "--repo",
                &mix_repo.to_string_lossy(),
                "--base",
                &mix_oid,
                "--candidate",
                &mix_oid,
                "--key",
                &ver_key_path.to_string_lossy(),
                "--claim-map",
                &cm_path.to_string_lossy(),
                "--result-cache",
                &mix_cache.to_string_lossy(),
                "--out",
                &claim_out_path.to_string_lossy(),
                "--",
                "./pkg_pass",
            ]);
            assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
            let sum: AttestSummary = must_decode_single_json(&out);
            assert!(!sum.reused, "must reject no-claim-map DSSE when --claim-map requested");

            let (code2, out2, _) = run_cli(&[
                "attest",
                "--json",
                "--repo",
                &mix_repo.to_string_lossy(),
                "--base",
                &mix_oid,
                "--candidate",
                &mix_oid,
                "--key",
                &ver_key_path.to_string_lossy(),
                "--claim-map",
                &cm_path.to_string_lossy(),
                "--result-cache",
                &mix_cache.to_string_lossy(),
                "--out",
                &claim_out_path.to_string_lossy(),
                "--",
                "./pkg_pass",
            ]);
            assert_eq!(code2, ExitCode::Success.as_i32(), "out2={out2}");
            let sum2: AttestSummary = must_decode_single_json(&out2);
            assert!(sum2.reused, "warm claim-map attest must reuse verified outcome");
        }
    }

    // Silence unused-import warnings when helpers are compiled without optional paths.
    let _ = compute_tree_content_canonical;
}
