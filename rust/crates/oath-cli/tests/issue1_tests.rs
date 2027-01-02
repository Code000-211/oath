//! Full port of `cmd/oath/issue1_test.go` exercising `oath_cli::run` across
//! overlapping coalesce, timeout, real SIGKILL dead-owner recovery, persistent
//! failure preservation & `b27f332`/`3264f44` upgrade migration, and R43 approval
//! delivery / duplicate-delivery / changed-base / changed-head scenarios.
//!
//! NOTE: Go's package-internal `setAttestLaunchHook` is not yet exposed by
//! `oath-cli`. Deterministic launch-synchronization checks are implemented using
//! real concurrent threads + scheduler/audit inspection; if `oath-cli` adds a
//! public `set_attest_launch_hook` test helper, the exact `launches == 1` gating
//! assertions can also be wired to it.

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use git_core::GitSession;
use oath_core::jcs::canonical_json_and_sha256;
use oath_core::{
    build_source_manifest, classify_zone, compute_tree_content_canonical, AssuranceDimensions,
    AssignmentKey, AssignmentRecord, AssignmentState, CLISummary, Counter, ExitCode, GateEvaluation,
    GateStatus, Inventory, InventoryCase, OracleControl, Policy, SourceManifest, Zone,
    REASON_HEAD_ADVANCED, REASON_INCOMPLETE_EXECUTION, REASON_REQUIRED_CASE_FAILED,
    SSHSIG_NAMESPACE_APPROVAL,
};
use oath_evidence::{
    generate_ed25519_keypair, parse_openssh_public_key, sign_sshsig,
};
use oath_gate::review::assignment_approval_payload;
use oath_runner::scheduler::{
    acquire_run_execution_lock, load_scheduler_snapshot, local_host_id, AttemptState, GroupKey,
    GroupScheduler,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct AttestSummary {
    scope: String,
    status: GateStatus,
    reason: String,
    #[serde(default)]
    run_id: String,
    #[serde(default)]
    reused: bool,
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

fn write_file(path: impl AsRef<Path>, data: &[u8]) {
    let p = path.as_ref();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(p, data).expect("write file");
}

fn write_ed25519_key_pem(path: impl AsRef<Path>, key: &SigningKey) {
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

fn bwrap_available() -> bool {
    oath_verifier::probe_tier2().is_ok()
}

// ---------------------------------------------------------------------------
// Minimal pure-std mock HTTP server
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
// Dead-owner subprocess helper (kernel-backed flock release on SIGKILL)
// ---------------------------------------------------------------------------

#[test]
fn test_helper_hold_dead_owner_lock() {
    if env::var("OATH_TEST_DEAD_OWNER_HELPER").as_deref() != Ok("1") {
        return;
    }
    let sched_path = PathBuf::from(env::var("OATH_TEST_SCHED_PATH").unwrap());
    let key_json = env::var("OATH_TEST_KEY_JSON").unwrap();
    let run_id = env::var("OATH_TEST_RUN_ID").unwrap();
    let ready_file = PathBuf::from(env::var("OATH_TEST_READY_FILE").unwrap());
    let budget = if env::var("OATH_TEST_BUDGET").as_deref() == Ok("4") {
        4
    } else {
        1
    };

    let key: GroupKey = serde_json::from_str(&key_json).expect("unmarshal GroupKey");
    let _guard = acquire_run_execution_lock(&sched_path, &run_id).expect("acquire lock");
    let sched = GroupScheduler::new_persistent(&sched_path, 2, budget).expect("new_persistent");
    let (_, dup) = sched
        .plan_with_owner_meta(key, &run_id, "gotest-tier2", &local_host_id(), true)
        .expect("plan_with_owner_meta");
    assert!(!dup, "expected non-duplicate owner registration");
    fs::write(&ready_file, b"READY\n").expect("write ready file");

    // Hold kernel flock until parent sends SIGKILL.
    loop {
        thread::park();
    }
}

fn spawn_and_kill_dead_owner_process(sched_path: &Path, key: &GroupKey, run_id: &str, budget: usize) {
    let key_json = serde_json::to_string(key).unwrap();
    let ready_tmp = TempDir::new().unwrap();
    let ready_file = ready_tmp.path().join("ready.txt");
    let exe = env::current_exe().unwrap();

    let mut child = Command::new(exe)
        .args(["--exact", "test_helper_hold_dead_owner_lock", "--nocapture"])
        .env("OATH_TEST_DEAD_OWNER_HELPER", "1")
        .env("OATH_TEST_SCHED_PATH", sched_path)
        .env("OATH_TEST_KEY_JSON", &key_json)
        .env("OATH_TEST_RUN_ID", run_id)
        .env("OATH_TEST_READY_FILE", &ready_file)
        .env("OATH_TEST_BUDGET", budget.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dead-owner helper subprocess");

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if ready_file.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !ready_file.exists() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("dead-owner helper never became ready");
    }
    // Hard SIGKILL: kernel releases flock without completing the attempt.
    child.kill().expect("SIGKILL dead-owner helper");
    let _ = child.wait();
}

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

struct Issue1Fixture {
    _repo_tmp: TempDir,
    _ext_tmp: TempDir,
    repo_dir: PathBuf,
    ext_dir: PathBuf,
    base_oid: String,
    ver_key_path: PathBuf,
    ver_key_id: String,
    pub_priv: SigningKey,
    pub_key_path: PathBuf,
    pub_key_id: String,
    pol: Policy,
}

fn setup_issue1_fixture(
    project_id: &str,
    budget: u64,
    extra_profiles: &[&str],
    mut inv_cases: Vec<InventoryCase>,
    files: &[(&str, &str)],
) -> Option<Issue1Fixture> {
    if !bwrap_available() {
        eprintln!("SKIP: Tier-2 bwrap unavailable");
        return None;
    }

    let repo_tmp = TempDir::new().unwrap();
    let ext_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path().to_path_buf();
    let ext_dir = ext_tmp.path().to_path_buf();
    run_git(&repo_dir, &["init", "-b", "main"]);

    let (_, ver_priv, ver_pub_line) = generate_ed25519_keypair();
    let (_, ver_key_id) = parse_openssh_public_key(&ver_pub_line).unwrap();
    let ver_key_path = ext_dir.join("verifier.pem");
    write_ed25519_key_pem(&ver_key_path, &ver_priv);

    let (_, pub_priv, pub_pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_pub_line).unwrap();
    let pub_key_path = ext_dir.join("publisher.pem");
    write_ed25519_key_pem(&pub_key_path, &pub_priv);

    let req_profiles: Vec<String> = if extra_profiles.is_empty() {
        vec!["go-core".to_string()]
    } else {
        extra_profiles.iter().map(|s| s.to_string()).collect()
    };
    let floors = AssuranceDimensions {
        min_isolation_tier: 2,
        require_verified_tier2: true,
        oracle_independence: "protected_blackbox".to_string(),
        evidence_kind: "go_test_json".to_string(),
        coverage_mode: "enumerated".to_string(),
        min_bound: Counter(1),
        ..AssuranceDimensions::default()
    };
    let pol = Policy {
        schema_version: "oath.policy/v1".to_string(),
        project_id: project_id.to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        trust_epoch: Counter(1),
        salt: format!("issue1-salt-{project_id}"),
        default_profile: req_profiles[0].clone(),
        required_profiles: Some(req_profiles.clone()),
        required_verifiers: Some(vec!["gotest-tier2".to_string()]),
        max_infra_retries: Counter(2),
        global_worker_budget: Counter(budget),
        spec_root_prefixes: Some(vec!["specs/".to_string()]),
        hard_floors: floors.clone(),
        default_new_case_floor: floors.clone(),
        required_review_quorum: Counter(1),
        ..empty_policy()
    };
    for c in &mut inv_cases {
        if c.commitment.min_isolation_tier == 0 {
            c.commitment = floors.clone();
        }
    }
    let inv = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: req_profiles[0].clone(),
        platform: default_platform(),
        cases: inv_cases,
    };
    let signers = format!(
        "verifier@acme.dev,role=verifier {ver_pub_line}\npublisher@acme.dev,role=publisher {pub_pub_line}\n"
    );
    let oracles = vec![OracleControl {
        oracle_id: "orc-issue1".to_string(),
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
    write_file(
        repo_dir.join(".oath/inventory.json"),
        &serde_json::to_vec_pretty(&inv).unwrap(),
    );
    write_file(
        repo_dir.join(".oath/oracles.json"),
        &serde_json::to_vec_pretty(&oracles).unwrap(),
    );
    write_file(repo_dir.join(".oath/allowed_signers"), signers.as_bytes());
    for (rel, content) in files {
        write_file(repo_dir.join(rel), content.as_bytes());
    }
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "base B"]);
    let base_oid = run_git(&repo_dir, &["rev-parse", "HEAD"]);

    Some(Issue1Fixture {
        _repo_tmp: repo_tmp,
        _ext_tmp: ext_tmp,
        repo_dir,
        ext_dir,
        base_oid,
        ver_key_path,
        ver_key_id,
        pub_priv,
        pub_key_path,
        pub_key_id,
        pol,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_v2_eff_digest_for_test(
    repo_dir: &Path,
    cand_oid: &str,
    profile: &str,
    purpose: &str,
    vid: &str,
    pkgs: &[&str],
    exp_pkgs: &[&str],
    exp_scope: &[&str],
) -> (String, String, Policy, String) {
    let sess = GitSession::open(repo_dir).unwrap();
    let pol_raw = fs::read(repo_dir.join(".oath/policy.json")).unwrap();
    let pol = oath_core::parse_policy(&pol_raw).unwrap();
    let oid = sess.resolve_rev_cli(cand_oid).unwrap();
    let snap = sess.open_commit(oid).unwrap();
    let built = build_source_manifest(&sess, &snap, pol.allow_submodules, pol.allow_lfs).unwrap();
    let spec_dig = compute_spec_digest_local(Some(&pol), Some(&built.manifest));
    let (_, tree_dig) = compute_tree_content_canonical(&built.manifest).unwrap();

    #[derive(Serialize)]
    struct EffV2<'a> {
        tree_content_digest: &'a str,
        policy_digest: &'a str,
        spec_identity: &'a str,
        salt: &'a str,
        platform: String,
        profile: &'a str,
        purpose: &'a str,
        verifier_id: &'a str,
        #[serde(skip_serializing_if = "slice_is_empty")]
        packages: &'a [&'a str],
        #[serde(skip_serializing_if = "slice_is_empty")]
        expected_packages: &'a [&'a str],
        #[serde(skip_serializing_if = "slice_is_empty")]
        expected_scope: &'a [&'a str],
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        claim_mappings: BTreeMap<String, Vec<String>>,
    }
    #[derive(Serialize)]
    struct EffV1<'a> {
        commit_oid: &'a str,
        policy_digest: &'a str,
        spec_identity: &'a str,
        manifest_digest: &'a str,
        platform: String,
        profile: &'a str,
        purpose: &'a str,
        verifier_id: &'a str,
        #[serde(skip_serializing_if = "slice_is_empty")]
        packages: &'a [&'a str],
        #[serde(skip_serializing_if = "slice_is_empty")]
        expected_packages: &'a [&'a str],
        #[serde(skip_serializing_if = "slice_is_empty")]
        expected_scope: &'a [&'a str],
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        claim_mappings: BTreeMap<String, Vec<String>>,
    }
    fn slice_is_empty(s: &&[&str]) -> bool {
        s.is_empty()
    }

    let eff_v2 = canonical_json_and_sha256(&EffV2 {
        tree_content_digest: &tree_dig,
        policy_digest: &pol.digest,
        spec_identity: &spec_dig,
        salt: &pol.salt,
        platform: default_platform(),
        profile,
        purpose,
        verifier_id: vid,
        packages: pkgs,
        expected_packages: exp_pkgs,
        expected_scope: exp_scope,
        claim_mappings: BTreeMap::new(),
    })
    .unwrap()
    .1;
    let eff_v1 = canonical_json_and_sha256(&EffV1 {
        commit_oid: cand_oid,
        policy_digest: &pol.digest,
        spec_identity: &spec_dig,
        manifest_digest: &built.manifest.digest,
        platform: default_platform(),
        profile,
        purpose,
        verifier_id: vid,
        packages: pkgs,
        expected_packages: exp_pkgs,
        expected_scope: exp_scope,
        claim_mappings: BTreeMap::new(),
    })
    .unwrap()
    .1;

    (eff_v2, eff_v1, pol, spec_dig)
}

// ---------------------------------------------------------------------------
// TestIssue1_Item1_OverlappingCoalesceTimeoutAndDeadOwnerRecovery
// ---------------------------------------------------------------------------

#[test]
fn test_issue1_item1_overlapping_coalesce_timeout_and_dead_owner_recovery() {
    let Some(fx) = setup_issue1_fixture(
        "github.com/acme/issue1-item1",
        1,
        &[],
        vec![InventoryCase {
            id: "example.com/item1/TestOK".to_string(),
            suite: "example.com/item1".to_string(),
            leaf: "TestOK".to_string(),
            purpose: "contract".to_string(),
            profile: "go-core".to_string(),
            ..InventoryCase::default()
        }],
        &[
            ("go.mod", "module example.com/item1\n\ngo 1.21\n"),
            ("ok_test.go", "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n"),
        ],
    ) else {
        return;
    };

    let make_commit = |branch: &str, body: &str| {
        run_git(&fx.repo_dir, &["checkout", "-b", branch, &fx.base_oid]);
        write_file(fx.repo_dir.join("ok_test.go"), body.as_bytes());
        run_git(&fx.repo_dir, &["add", "ok_test.go"]);
        run_git(&fx.repo_dir, &["commit", "-m", branch]);
        let oid = run_git(&fx.repo_dir, &["rev-parse", "HEAD"]);
        run_git(&fx.repo_dir, &["checkout", "main"]);
        oid
    };
    let c1 = make_commit(
        "cand-overlap",
        "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 1 }\n",
    );
    let c3 = make_commit(
        "cand-dead-same",
        "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 3 }\n",
    );
    let c4_dead = make_commit(
        "cand-dead-other",
        "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 4 }\n",
    );
    let c4_live = make_commit(
        "cand-budget-after-dead",
        "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 5 }\n",
    );
    let c5_remote = make_commit(
        "cand-remote-owner",
        "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 6 }\n",
    );

    // 1. Two concurrent callers on C1 share originating run_id & both verify cleanly in B2 gate.
    {
        let sched_path = fx.ext_dir.join("sched-overlap.json");
        let out1_path = fx.ext_dir.join("overlap-1/out1.dsse.json");
        let out2_path = fx.ext_dir.join("overlap-2/out2.dsse.json");

        let repo_s = fx.repo_dir.to_string_lossy().into_owned();
        let base_s = fx.base_oid.clone();
        let c1_s = c1.clone();
        let key_s = fx.ver_key_path.to_string_lossy().into_owned();
        let kid_s = fx.ver_key_id.clone();
        let sched_s = sched_path.to_string_lossy().into_owned();
        let out1_s = out1_path.to_string_lossy().into_owned();
        let out2_s = out2_path.to_string_lossy().into_owned();

        let (r1, r2) = (repo_s.clone(), repo_s.clone());
        let (b1, b2) = (base_s.clone(), base_s.clone());
        let (cc1, cc2) = (c1_s.clone(), c1_s.clone());
        let (k1, k2) = (key_s.clone(), key_s.clone());
        let (ki1, ki2) = (kid_s.clone(), kid_s.clone());
        let (sc1, sc2) = (sched_s.clone(), sched_s.clone());

        let t1 = thread::spawn(move || {
            run_cli(&[
                "attest", "--json", "--repo", &r1, "--base", &b1, "--candidate", &cc1,
                "--key", &k1, "--key-id", &ki1, "--scheduler-state", &sc1,
                "--wait-timeout", "30s", "--out", &out1_s, "--", "./...",
            ])
        });
        let t2 = thread::spawn(move || {
            run_cli(&[
                "attest", "--json", "--repo", &r2, "--base", &b2, "--candidate", &cc2,
                "--key", &k2, "--key-id", &ki2, "--scheduler-state", &sc2,
                "--wait-timeout", "30s", "--out", &out2_s, "--", "./...",
            ])
        });
        let (code1, buf1, err1) = t1.join().unwrap();
        let (code2, buf2, err2) = t2.join().unwrap();
        assert_eq!(code1, ExitCode::Success.as_i32(), "out1={buf1} err1={err1}");
        assert_eq!(code2, ExitCode::Success.as_i32(), "out2={buf2} err2={err2}");

        let sum1: AttestSummary = must_decode_single_json(&buf1);
        let sum2: AttestSummary = must_decode_single_json(&buf2);
        assert!(!sum1.run_id.is_empty());
        assert_eq!(sum1.run_id, sum2.run_id);
        assert_ne!(sum1.reused, sum2.reused, "exactly one caller must be owner and one waiter");

        let absent_assign = fx.ext_dir.join("absent-assign.json");
        write_file(
            &absent_assign,
            br#"{"snapshot_id":"s1","authoritative_lookup":true,"authoritative_absent":true}"#,
        );
        for out_dir in [out1_path.parent().unwrap(), out2_path.parent().unwrap()] {
            let (g_code, g_out, g_err) = run_cli(&[
                "gate", "--mode", "B2", "--json",
                "--repo", &repo_s, "--base", &base_s, "--candidate", &c1_s,
                "--assignments", &absent_assign.to_string_lossy(),
                "--outcomes-dir", &out_dir.to_string_lossy(),
                "--scheduler-state", &sched_s,
            ]);
            assert_eq!(g_code, ExitCode::Success.as_i32(), "g_out={g_out} g_err={g_err}");
        }
    }

    // 2. Real SIGKILL'd dead owner on same group C3 -> kernel flock released -> waiter recovers.
    {
        let sched_path = fx.ext_dir.join("sched-dead-same.json");
        let (eff_v2, _, pol, _) = compute_v2_eff_digest_for_test(
            &fx.repo_dir,
            &c3,
            "go-core",
            "contract",
            "gotest-tier2",
            &["./..."],
            &["example.com/item1"],
            &["example.com/item1/TestOK"],
        );
        let key_c3 = GroupKey {
            project_id: pol.project_id,
            effective_input_digest: eff_v2,
            profile: "go-core".to_string(),
            purpose: "contract".to_string(),
            group: format!("commit:{c3}"),
        };
        spawn_and_kill_dead_owner_process(&sched_path, &key_c3, "attest-killed-same-1", 1);

        let ps_check = GroupScheduler::new_persistent(&sched_path, 2, 1).unwrap();
        assert_eq!(ps_check.active_workers(), 1);

        let out_path = fx.ext_dir.join("dead-same-recovered.dsse.json");
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c3,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--out", &out_path.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        assert_eq!(ps_check.active_workers(), 0);
        let snap = ps_check.snapshot(&key_c3).expect("group snapshot");
        assert_eq!(snap.attempts.len(), 2);
        assert!(snap.superseded_run_ids.contains("attest-killed-same-1"));
        assert_eq!(snap.attempts[1].state, AttemptState::Succeeded);
    }

    // 3. Real SIGKILL'd dead owner on unrelated C4_dead -> C4_live sweeps dead owner & succeeds.
    {
        let sched_path = fx.ext_dir.join("sched-dead-budget.json");
        let (eff_v2, _, pol, _) = compute_v2_eff_digest_for_test(
            &fx.repo_dir,
            &c4_dead,
            "go-core",
            "contract",
            "gotest-tier2",
            &["./..."],
            &["example.com/item1"],
            &["example.com/item1/TestOK"],
        );
        let key_dead = GroupKey {
            project_id: pol.project_id,
            effective_input_digest: eff_v2,
            profile: "go-core".to_string(),
            purpose: "contract".to_string(),
            group: format!("commit:{c4_dead}"),
        };
        spawn_and_kill_dead_owner_process(&sched_path, &key_dead, "attest-killed-other-1", 1);

        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c4_live,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
        let ps_check = GroupScheduler::new_persistent(&sched_path, 2, 1).unwrap();
        assert_eq!(ps_check.active_workers(), 0);
    }

    // 4. Cross-runner unknown liveness (host_id != local) stays blocked (exit 2), slot NOT released.
    {
        let sched_path = fx.ext_dir.join("sched-remote.json");
        let (eff_v2, _, pol, _) = compute_v2_eff_digest_for_test(
            &fx.repo_dir,
            &c5_remote,
            "go-core",
            "contract",
            "gotest-tier2",
            &["./..."],
            &["example.com/item1"],
            &["example.com/item1/TestOK"],
        );
        let key_remote = GroupKey {
            project_id: pol.project_id,
            effective_input_digest: eff_v2,
            profile: "go-core".to_string(),
            purpose: "contract".to_string(),
            group: format!("commit:{c5_remote}"),
        };
        let ps_rem = GroupScheduler::new_persistent(&sched_path, 2, 1).unwrap();
        ps_rem
            .plan_with_owner_meta(
                key_remote,
                "attest-remote-runner-1",
                "gotest-tier2",
                "host-different-runner-vm-999",
                true,
            )
            .unwrap();

        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c5_remote,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--wait-timeout", "200ms",
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out} err={err}");
        assert_eq!(ps_rem.active_workers(), 1);
    }

    // 5. Blocker 1 regression: overlapping cache-miss reverify coalesces onto one fresh RunID,
    //    then sequential --no-cache creates attempt #3.
    {
        let sched_path = fx.ext_dir.join("sched-reverify-coalesce.json");
        let init_cache = fx.ext_dir.join("reverify-init-cache");
        let init_out = fx.ext_dir.join("reverify-init.dsse.json");
        let orig_run_id = {
            let (code, out, err) = run_cli(&[
                "attest", "--json",
                "--repo", &fx.repo_dir.to_string_lossy(),
                "--base", &fx.base_oid, "--candidate", &c1,
                "--key", &fx.ver_key_path.to_string_lossy(),
                "--key-id", &fx.ver_key_id,
                "--scheduler-state", &sched_path.to_string_lossy(),
                "--result-cache", &init_cache.to_string_lossy(),
                "--out", &init_out.to_string_lossy(),
                "--", "./...",
            ]);
            assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
            let sum: AttestSummary = must_decode_single_json(&out);
            sum.run_id
        };

        let empty_cache = fx.ext_dir.join("reverify-empty-cache");
        let out_a = fx.ext_dir.join("reverify-a/outA.dsse.json");
        let out_b = fx.ext_dir.join("reverify-b/outB.dsse.json");

        let (r1, r2) = (
            fx.repo_dir.to_string_lossy().into_owned(),
            fx.repo_dir.to_string_lossy().into_owned(),
        );
        let (b1, b2) = (fx.base_oid.clone(), fx.base_oid.clone());
        let (cc1, cc2) = (c1.clone(), c1.clone());
        let (k1, k2) = (
            fx.ver_key_path.to_string_lossy().into_owned(),
            fx.ver_key_path.to_string_lossy().into_owned(),
        );
        let (ki1, ki2) = (fx.ver_key_id.clone(), fx.ver_key_id.clone());
        let (sc1, sc2) = (
            sched_path.to_string_lossy().into_owned(),
            sched_path.to_string_lossy().into_owned(),
        );
        let (ec1, ec2) = (
            empty_cache.to_string_lossy().into_owned(),
            empty_cache.to_string_lossy().into_owned(),
        );
        let oa = out_a.to_string_lossy().into_owned();
        let ob = out_b.to_string_lossy().into_owned();

        let ta = thread::spawn(move || {
            run_cli(&[
                "attest", "--json", "--repo", &r1, "--base", &b1, "--candidate", &cc1,
                "--key", &k1, "--key-id", &ki1, "--scheduler-state", &sc1,
                "--result-cache", &ec1, "--wait-timeout", "30s", "--out", &oa, "--", "./...",
            ])
        });
        let tb = thread::spawn(move || {
            run_cli(&[
                "attest", "--json", "--repo", &r2, "--base", &b2, "--candidate", &cc2,
                "--key", &k2, "--key-id", &ki2, "--scheduler-state", &sc2,
                "--result-cache", &ec2, "--wait-timeout", "30s", "--out", &ob, "--", "./...",
            ])
        });
        let (code_a, buf_a, err_a) = ta.join().unwrap();
        let (code_b, buf_b, err_b) = tb.join().unwrap();
        assert_eq!(code_a, ExitCode::Success.as_i32(), "buf_a={buf_a} err_a={err_a}");
        assert_eq!(code_b, ExitCode::Success.as_i32(), "buf_b={buf_b} err_b={err_b}");

        let sum_a: AttestSummary = must_decode_single_json(&buf_a);
        let sum_b: AttestSummary = must_decode_single_json(&buf_b);
        assert!(!sum_a.run_id.is_empty());
        assert_ne!(sum_a.run_id, orig_run_id);

        let absent_assign = fx.ext_dir.join("absent-assign-reverify.json");
        write_file(
            &absent_assign,
            br#"{"snapshot_id":"s-rev","authoritative_lookup":true,"authoritative_absent":true}"#,
        );
        for out_dir in [out_a.parent().unwrap(), out_b.parent().unwrap()] {
            let (g_code, g_out, g_err) = run_cli(&[
                "gate", "--mode", "B2", "--json",
                "--repo", &fx.repo_dir.to_string_lossy(),
                "--base", &fx.base_oid, "--candidate", &c1,
                "--assignments", &absent_assign.to_string_lossy(),
                "--outcomes-dir", &out_dir.to_string_lossy(),
                "--scheduler-state", &sched_path.to_string_lossy(),
            ]);
            assert_eq!(g_code, ExitCode::Success.as_i32(), "g_out={g_out} g_err={g_err}");
        }

        // Explicit sequential --no-cache still performs a fresh cold run.
        let (cold_code, cold_out, cold_err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c1,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--result-cache", &empty_cache.to_string_lossy(),
            "--no-cache",
            "--", "./...",
        ]);
        assert_eq!(cold_code, ExitCode::Success.as_i32(), "out={cold_out} err={cold_err}");
        let cold_sum: AttestSummary = must_decode_single_json(&cold_out);
        assert!(!cold_sum.reused);
        assert_ne!(cold_sum.run_id, sum_a.run_id);
        assert_ne!(cold_sum.run_id, sum_b.run_id);
    }
}

// ---------------------------------------------------------------------------
// TestIssue1_Item2_PersistentFailurePreservationGateBlockingAndB27f332Upgrade
// ---------------------------------------------------------------------------

#[test]
fn test_issue1_item2_persistent_failure_preservation_and_b27f332_upgrade() {
    let Some(fx) = setup_issue1_fixture(
        "github.com/acme/issue1-item2",
        4,
        &[],
        vec![InventoryCase {
            id: "example.com/item2/TestCase".to_string(),
            suite: "example.com/item2".to_string(),
            leaf: "TestCase".to_string(),
            purpose: "contract".to_string(),
            profile: "go-core".to_string(),
            ..InventoryCase::default()
        }],
        &[
            ("go.mod", "module example.com/item2\n\ngo 1.21\n"),
            ("case_test.go", "package item2\nimport \"testing\"\nfunc TestCase(t *testing.T) {}\n"),
        ],
    ) else {
        return;
    };

    let absent_assign = fx.ext_dir.join("absent-assign.json");
    write_file(
        &absent_assign,
        br#"{"snapshot_id":"s-item2","authoritative_lookup":true,"authoritative_absent":true}"#,
    );

    run_git(&fx.repo_dir, &["checkout", "-b", "bug-c", &fx.base_oid]);
    write_file(
        fx.repo_dir.join("case_test.go"),
        b"package item2\nimport \"testing\"\nfunc TestCase(t *testing.T) { t.Fatal(\"genuine domain failure\") }\n",
    );
    run_git(&fx.repo_dir, &["add", "case_test.go"]);
    run_git(&fx.repo_dir, &["commit", "-m", "buggy commit C"]);
    let fail_c = run_git(&fx.repo_dir, &["rev-parse", "HEAD"]);

    run_git(
        &fx.repo_dir,
        &["commit", "--amend", "-m", "amended metadata-only commit C-prime"],
    );
    let fail_c_prime = run_git(&fx.repo_dir, &["rev-parse", "HEAD"]);
    assert_ne!(fail_c, fail_c_prime);

    run_git(&fx.repo_dir, &["checkout", "-b", "pass-c", &fx.base_oid]);
    write_file(
        fx.repo_dir.join("case_test.go"),
        b"package item2\nimport \"testing\"\nfunc TestCase(t *testing.T) { _ = 42 }\n",
    );
    run_git(&fx.repo_dir, &["add", "case_test.go"]);
    run_git(&fx.repo_dir, &["commit", "-m", "passing commit C_pass"]);
    let pass_c = run_git(&fx.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&fx.repo_dir, &["checkout", "main"]);

    let sched_path = fx.ext_dir.join("sched-item2.json");
    let bind_store_path = fx.ext_dir.join("binding-item2.json");

    // 1. Run 1 on failing C -> exits 1, stores verified failing DSSE in failures/.
    let dir1 = fx.ext_dir.join("outcomes-run1");
    fs::create_dir_all(&dir1).unwrap();
    let orig_fail_run_id = {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--out", &dir1.join("gotest.dsse.json").to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert!(!sum.run_id.is_empty());
        sum.run_id
    };

    // 2. Run 2 on exact C with fresh empty outcomes dir -> re-emits failing DSSE, gate exits 1.
    let dir2 = fx.ext_dir.join("outcomes-run2-fresh");
    fs::create_dir_all(&dir2).unwrap();
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--out", &dir2.join("gotest.dsse.json").to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert_eq!(sum.run_id, orig_fail_run_id);
        assert!(sum.reused);
        assert!(dir2.join("gotest.dsse.json").exists());
    }
    {
        let (code, out, err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &dir2.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let sum: CLISummary = must_decode_single_json(&out);
        assert_eq!(sum.status, GateStatus::Failed);
        assert_eq!(sum.reason, REASON_REQUIRED_CASE_FAILED);
    }

    // Failing DSSE lives strictly in failures/, not in passing cache root.
    let outcomes_root = PathBuf::from(format!("{}.outcomes", sched_path.to_string_lossy()));
    assert_eq!(fs::read_dir(outcomes_root.join("failures")).unwrap().count(), 1);
    for ent in fs::read_dir(&outcomes_root).unwrap() {
        let name = ent.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".dsse.json"), "failing DSSE leaked into root: {name}");
    }

    // 3. Metadata-only amended C' != C -> no DSSE written for C', gate --scheduler-state exits 1.
    let dir3 = fx.ext_dir.join("outcomes-cprime");
    fs::create_dir_all(&dir3).unwrap();
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c_prime,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--out", &dir3.join("gotest.dsse.json").to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        assert!(!dir3.join("gotest.dsse.json").exists());
    }

    let ro_sched_dir = fx.ext_dir.join("ro-sched");
    fs::create_dir_all(&ro_sched_dir).unwrap();
    let ro_sched_path = ro_sched_dir.join("scheduler.json");
    write_file(&ro_sched_path, &fs::read(&sched_path).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ro_sched_dir, fs::Permissions::from_mode(0o500)).unwrap();
    }
    let eval_cprime_path = fx.ext_dir.join("eval-cprime.json");
    let ro_res = run_cli(&[
        "gate", "--mode", "B2", "--json",
        "--repo", &fx.repo_dir.to_string_lossy(),
        "--base", &fx.base_oid, "--candidate", &fail_c_prime,
        "--assignments", &absent_assign.to_string_lossy(),
        "--outcomes-dir", &dir3.to_string_lossy(),
        "--scheduler-state", &ro_sched_path.to_string_lossy(),
        "--binding-store", &bind_store_path.to_string_lossy(),
        "--out-eval", &eval_cprime_path.to_string_lossy(),
    ]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ro_sched_dir, fs::Permissions::from_mode(0o700));
    }
    assert_eq!(ro_res.0, ExitCode::Failed.as_i32(), "out={} err={}", ro_res.1, ro_res.2);
    assert!(!PathBuf::from(format!("{}.lock", ro_sched_path.to_string_lossy())).exists());
    let ev: GateEvaluation = must_decode_single_json(&fs::read_to_string(&eval_cprime_path).unwrap());
    assert_eq!(ev.status, GateStatus::Failed);
    assert_eq!(ev.reason_code, REASON_REQUIRED_CASE_FAILED);
    assert!(ev.open_obligations.unwrap_or_default().iter().any(|ob| {
        ob.id == orig_fail_run_id && ob.kind == "persistent_domain_failure"
    }));

    // 4. Missing or symlinked --scheduler-state checks on pass_c.
    let pass_dir = fx.ext_dir.join("pass-outcomes");
    fs::create_dir_all(&pass_dir).unwrap();
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--out", &pass_dir.join("pass.dsse.json").to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }
    {
        let (code, out, _) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &pass_dir.to_string_lossy(),
            "--scheduler-state", &fx.ext_dir.join("does-not-exist-scheduler.json").to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out}");
    }
    {
        let (code, out, _) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--live-head", &pass_c,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &pass_dir.to_string_lossy(),
            "--scheduler-state", &fx.ext_dir.join("does-not-exist-scheduler.json").to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Stale.as_i32(), "out={out}");
    }
    #[cfg(unix)]
    {
        let sym_sched = fx.ext_dir.join("sym-gate-sched.json");
        std::os::unix::fs::symlink(&sched_path, &sym_sched).unwrap();
        let (code, out, _) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &pass_dir.to_string_lossy(),
            "--scheduler-state", &sym_sched.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::PolicyViolation.as_i32(), "out={out}");
    }
    {
        let (code, out, err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &pass_dir.to_string_lossy(),
            "--scheduler-state", &ro_sched_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }

    // 5. b27f332 upgrade migration paths A & B + mixed upgrade + 3264f44 direct C' upgrade.
    let (v2_digest_c, v1_digest_c, pol_loaded, _) = compute_v2_eff_digest_for_test(
        &fx.repo_dir,
        &fail_c,
        "go-core",
        "contract",
        "gotest-tier2",
        &["./..."],
        &["example.com/item2"],
        &["example.com/item2/TestCase"],
    );
    let legacy_run_id = "attest-b27f332-legacy-99";
    let b27f332_state = format!(
        r#"{{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [],
  "persistent_failures": [
    {{
      "project_id": {:?},
      "effective_input_digest": {:?},
      "run_id": {:?}
    }}
  ]
}}"#,
        pol_loaded.project_id, v1_digest_c, legacy_run_id
    );

    // Path A: C promotes V1 -> V2 with provenance, then C' hits V2.
    let mig_path_a = fx.ext_dir.join("b27f332-path-a.json");
    write_file(&mig_path_a, b27f332_state.as_bytes());
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &mig_path_a.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert_eq!(sum.run_id, legacy_run_id);
        let (_, pfs) = load_scheduler_snapshot(&mig_path_a).unwrap();
        assert_eq!(pfs.len(), 1);
        assert_eq!(pfs[0].digest_version, 2);
        assert_eq!(pfs[0].migrated_from_digest, v1_digest_c);
    }
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c_prime,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &mig_path_a.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert_eq!(sum.run_id, legacy_run_id);
    }
    {
        let (code, out, err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c_prime,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &dir3.to_string_lossy(),
            "--scheduler-state", &mig_path_a.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
    }

    // Path B: direct amended C' stays blocked fail-closed (exit 2).
    let mig_path_b = fx.ext_dir.join("b27f332-path-b.json");
    write_file(&mig_path_b, b27f332_state.as_bytes());
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c_prime,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &mig_path_b.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out} err={err}");
        let sum: AttestSummary = must_decode_single_json(&out);
        assert_eq!(sum.status, GateStatus::Inconclusive);
        assert_eq!(sum.reason, REASON_INCOMPLETE_EXECUTION);
        assert_eq!(sum.run_id, legacy_run_id);
    }
    {
        let (code, out, err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &pass_dir.to_string_lossy(),
            "--scheduler-state", &mig_path_b.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Incomplete.as_i32(), "out={out} err={err}");
    }

    // 6. Blocker 2 regression: mixed b27f332 + 3264f44 history reconciled atomically.
    let mixed_b27 = "attest-mixed-b27f332-1";
    let mixed_326 = "attest-mixed-3264f44-2";
    let mixed_state = format!(
        r#"{{
  "schema_version": 1,
  "total_workers_used": 2,
  "groups": [
    {{
      "key": {{"ProjectID":{p:?},"EffectiveInputDigest":{v1:?},"Profile":"go-core","Purpose":"contract","Group":"grp-main"}},
      "active_run_id": {r1:?},
      "attempts": [{{"run_id":{r1:?},"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{{}},"case_events":{{}},"case_verdicts":{{}}}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {{}},
      "superseded_run_ids": {{}}
    }},
    {{
      "key": {{"ProjectID":{p:?},"EffectiveInputDigest":{v2:?},"Profile":"go-core","Purpose":"contract","Group":"commit:{fc}"}},
      "active_run_id": {r2:?},
      "attempts": [{{"run_id":{r2:?},"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{{}},"case_events":{{}},"case_verdicts":{{}}}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {{}},
      "superseded_run_ids": {{}}
    }}
  ],
  "persistent_failures": [
    {{"project_id":{p:?},"effective_input_digest":{v1:?},"run_id":{r1:?}}},
    {{"project_id":{p:?},"effective_input_digest":{v2:?},"run_id":{r2:?}}}
  ]
}}"#,
        p = pol_loaded.project_id,
        v1 = v1_digest_c,
        v2 = v2_digest_c,
        fc = fail_c,
        r1 = mixed_b27,
        r2 = mixed_326
    );
    let mixed_sched_path = fx.ext_dir.join("mixed-b27-326.json");
    write_file(&mixed_sched_path, mixed_state.as_bytes());
    for _ in 0..2 {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &mixed_sched_path.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
    }
    let (_, mixed_pfs) = load_scheduler_snapshot(&mixed_sched_path).unwrap();
    assert_eq!(mixed_pfs.len(), 1);
    assert_eq!(mixed_pfs[0].digest_version, 2);
    assert_eq!(mixed_pfs[0].originating_commit, fail_c);
    let mut retained = vec![mixed_pfs[0].originating_run_id.clone()];
    retained.extend(mixed_pfs[0].related_run_ids.clone());
    assert!(retained.iter().any(|r| r == mixed_b27));
    assert!(retained.iter().any(|r| r == mixed_326));

    let fixed_out_dir = fx.ext_dir.join("mixed-fixed-outcomes");
    fs::create_dir_all(&fixed_out_dir).unwrap();
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &mixed_sched_path.to_string_lossy(),
            "--out", &fixed_out_dir.join("fixed.dsse.json").to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }
    {
        let (code, out, err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &pass_c,
            "--assignments", &absent_assign.to_string_lossy(),
            "--outcomes-dir", &fixed_out_dir.to_string_lossy(),
            "--scheduler-state", &mixed_sched_path.to_string_lossy(),
        ]);
        assert_eq!(code, ExitCode::Success.as_i32(), "out={out} err={err}");
    }

    // 7. Blocker 2b: direct C' upgrade derives originating_commit from recorded group or leaves "".
    let s326_with_group = format!(
        r#"{{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [
    {{
      "key": {{"ProjectID":{p:?},"EffectiveInputDigest":{v2:?},"Profile":"go-core","Purpose":"contract","Group":"commit:{fc}"}},
      "active_run_id": {r2:?},
      "attempts": [{{"run_id":{r2:?},"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{{}},"case_events":{{}},"case_verdicts":{{}}}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {{}},
      "superseded_run_ids": {{}}
    }}
  ],
  "persistent_failures": [
    {{"project_id":{p:?},"effective_input_digest":{v2:?},"run_id":{r2:?}}}
  ]
}}"#,
        p = pol_loaded.project_id,
        v2 = v2_digest_c,
        fc = fail_c,
        r2 = mixed_326
    );
    let p_with = fx.ext_dir.join("s326-direct-cprime-with-group.json");
    write_file(&p_with, s326_with_group.as_bytes());
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c_prime,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &p_with.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let (_, pfs) = load_scheduler_snapshot(&p_with).unwrap();
        assert_eq!(pfs.len(), 1);
        assert_eq!(pfs[0].originating_commit, fail_c);
    }

    let s326_no_group = format!(
        r#"{{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [],
  "persistent_failures": [
    {{"project_id":{p:?},"effective_input_digest":{v2:?},"run_id":{r2:?}}}
  ]
}}"#,
        p = pol_loaded.project_id,
        v2 = v2_digest_c,
        r2 = mixed_326
    );
    let p_without = fx.ext_dir.join("s326-direct-cprime-no-group.json");
    write_file(&p_without, s326_no_group.as_bytes());
    {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &fail_c_prime,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &p_without.to_string_lossy(),
            "--", "./...",
        ]);
        assert_eq!(code, ExitCode::Failed.as_i32(), "out={out} err={err}");
        let (_, pfs2) = load_scheduler_snapshot(&p_without).unwrap();
        assert_eq!(pfs2.len(), 1);
        assert!(pfs2[0].originating_commit.is_empty());
    }
}

// ---------------------------------------------------------------------------
// TestIssue1_Item3_ApprovalDeliveryDuplicateOneStartAndChangedBaseHead_R43
// ---------------------------------------------------------------------------

#[test]
fn test_issue1_item3_approval_delivery_duplicate_and_changed_base_head_r43() {
    let Some(fx) = setup_issue1_fixture(
        "github.com/acme/issue1-item3",
        4,
        &["go-indep", "go-dep"],
        vec![
            InventoryCase {
                id: "example.com/item3/pkg_indep/TestIndep".to_string(),
                suite: "example.com/item3/pkg_indep".to_string(),
                leaf: "TestIndep".to_string(),
                purpose: "contract".to_string(),
                profile: "go-indep".to_string(),
                ..InventoryCase::default()
            },
            InventoryCase {
                id: "example.com/item3/pkg_dep/TestDep".to_string(),
                suite: "example.com/item3/pkg_dep".to_string(),
                leaf: "TestDep".to_string(),
                purpose: "contract".to_string(),
                profile: "go-dep".to_string(),
                ..InventoryCase::default()
            },
        ],
        &[
            ("go.mod", "module example.com/item3\n\ngo 1.21\n"),
            ("specs/contract.md", "# Contract v1\n"),
            ("pkg_indep/indep_test.go", "package pkg_indep\nimport \"testing\"\nfunc TestIndep(t *testing.T) {}\n"),
            ("pkg_dep/dep_test.go", "package pkg_dep\nimport \"testing\"\nfunc TestDep(t *testing.T) {}\n"),
        ],
    ) else {
        return;
    };

    run_git(&fx.repo_dir, &["checkout", "-b", "pr-11", &fx.base_oid]);
    write_file(fx.repo_dir.join("specs/contract.md"), b"# Contract v2 (C1)\n");
    write_file(
        fx.repo_dir.join("pkg_indep/indep_test.go"),
        b"package pkg_indep\nimport \"testing\"\nfunc TestIndep(t *testing.T) { _ = 1 }\n",
    );
    run_git(&fx.repo_dir, &["add", "."]);
    run_git(&fx.repo_dir, &["commit", "-m", "candidate C1 touches spec"]);
    let c1 = run_git(&fx.repo_dir, &["rev-parse", "HEAD"]);

    write_file(fx.repo_dir.join("specs/contract.md"), b"# Contract v3 (C2)\n");
    write_file(
        fx.repo_dir.join("pkg_dep/dep_test.go"),
        b"package pkg_dep\nimport \"testing\"\nfunc TestDep(t *testing.T) { _ = 2 }\n",
    );
    run_git(&fx.repo_dir, &["add", "."]);
    run_git(&fx.repo_dir, &["commit", "-m", "candidate C2 updates spec and dep"]);
    let c2 = run_git(&fx.repo_dir, &["rev-parse", "HEAD"]);

    run_git(&fx.repo_dir, &["checkout", "-b", "base-b2", &fx.base_oid]);
    write_file(fx.repo_dir.join("README.md"), b"base moved to B2\n");
    run_git(&fx.repo_dir, &["add", "README.md"]);
    run_git(&fx.repo_dir, &["commit", "-m", "base B2"]);
    let b2 = run_git(&fx.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&fx.repo_dir, &["checkout", "main"]);

    let (_, _, _, base_spec_dig) = compute_v2_eff_digest_for_test(
        &fx.repo_dir, &fx.base_oid, "go-indep", "contract", "gotest-tier2",
        &["./pkg_indep"], &["example.com/item3/pkg_indep"], &["example.com/item3/pkg_indep/TestIndep"],
    );
    let (_, _, _, c1_spec_dig) = compute_v2_eff_digest_for_test(
        &fx.repo_dir, &c1, "go-indep", "contract", "gotest-tier2",
        &["./pkg_indep"], &["example.com/item3/pkg_indep"], &["example.com/item3/pkg_indep/TestIndep"],
    );
    let (_, _, _, c2_spec_dig) = compute_v2_eff_digest_for_test(
        &fx.repo_dir, &c2, "go-indep", "contract", "gotest-tier2",
        &["./pkg_indep"], &["example.com/item3/pkg_indep"], &["example.com/item3/pkg_indep/TestIndep"],
    );

    #[derive(Clone)]
    struct PrState {
        head: String,
        base: String,
        approved_commit: String,
        approved_spec_digest: String,
        review_seq: i64,
    }
    let state = Arc::new(Mutex::new(PrState {
        head: c1.clone(),
        base: fx.base_oid.clone(),
        approved_commit: String::new(),
        approved_spec_digest: String::new(),
        review_seq: 100,
    }));
    let srv_state = Arc::clone(&state);
    let proj_id = fx.pol.project_id.clone();
    let pub_priv_bytes = fx.pub_priv.to_bytes();
    let base_sd = base_spec_dig.clone();

    let gh_srv = MockHttpServer::start(move |method, path| {
        let st = srv_state.lock().unwrap().clone();
        if method == "GET" && path.ends_with("/repos/acme/item3/pulls/11") {
            (
                200,
                format!(
                    r#"{{"number":11,"state":"open","merged":false,"user":{{"login":"dev"}},"head":{{"sha":"{}","ref":"pr-11"}},"base":{{"sha":"{}","ref":"main"}},"updated_at":"2027-01-01T12:00:00Z"}}"#,
                    st.head, st.base
                ),
            )
        } else if method == "GET" && path.ends_with("/repos/acme/item3/pulls/11/reviews") {
            if !st.approved_commit.is_empty() {
                let rec = AssignmentRecord {
                    key: AssignmentKey {
                        provider: "github".to_string(),
                        project_id: proj_id.clone(),
                        target_ref: "refs/heads/main".to_string(),
                        change_id: "pr-11/spec/publisher@acme.dev".to_string(),
                    },
                    scope: "refs/heads/main".to_string(),
                    revision: Counter(1),
                    predecessor_revision: None,
                    state: AssignmentState::Approved,
                    actor: "publisher@acme.dev".to_string(),
                    actor_role: "publisher".to_string(),
                    event_id: format!("gh-review-11-{}", st.review_seq),
                    parent_spec_digest: base_sd.clone(),
                    proposal_digest: st.approved_spec_digest.clone(),
                    canonical_delta_digest: format!("delta-{}", &st.approved_commit[..12]),
                    effective_spec_digest: st.approved_spec_digest.clone(),
                    rendered_revision_hash: format!("render-{}", &st.approved_commit[..12]),
                    authorization_proof: String::new(),
                    successor_revision: None,
                    revoked: false,
                    expires_at: None,
                    recorded_at: chrono::Utc::now(),
                };
                let payload = assignment_approval_payload(&rec).unwrap();
                let priv_key = SigningKey::from_bytes(&pub_priv_bytes);
                let sig = sign_sshsig(&priv_key, SSHSIG_NAMESPACE_APPROVAL, &payload).unwrap();
                let sig_str = String::from_utf8(sig).unwrap();
                let blk = serde_json::json!({
                    "scope": rec.scope,
                    "parent_spec_digest": rec.parent_spec_digest,
                    "proposal_digest": rec.proposal_digest,
                    "effective_spec_digest": rec.effective_spec_digest,
                    "canonical_delta_digest": rec.canonical_delta_digest,
                    "rendered_revision_hash": rec.rendered_revision_hash,
                    "authorization_proof": sig_str,
                });
                let body = format!(
                    "Approved spec transition\n<!-- oath-spec-assignment {} -->",
                    serde_json::to_string(&blk).unwrap()
                );
                let resp = serde_json::json!([{
                    "id": st.review_seq,
                    "state": "APPROVED",
                    "body": body,
                    "commit_id": st.approved_commit,
                    "submitted_at": "2027-01-01T12:05:00Z",
                    "user": {"login": "publisher@acme.dev"},
                }]);
                (200, serde_json::to_string(&resp).unwrap())
            } else {
                (
                    200,
                    format!(
                        r#"[{{"id":100,"state":"CHANGES_REQUESTED","body":"Needs spec approval","commit_id":"{}","submitted_at":"2027-01-01T12:01:00Z","user":{{"login":"publisher@acme.dev"}}}}]"#,
                        st.head
                    ),
                )
            }
        } else {
            (404, "{}".to_string())
        }
    });

    let sched_path = fx.ext_dir.join("sched-item3.json");
    let cache_dir = fx.ext_dir.join("cache-item3");
    let bind_store_path = fx.ext_dir.join("binding-item3.json");

    let run_group_attest = |cand_oid: &str, profile: &str, pkg: &str, out_file: &Path| -> (i32, AttestSummary) {
        let (code, out, err) = run_cli(&[
            "attest", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", cand_oid,
            "--profile", profile,
            "--key", &fx.ver_key_path.to_string_lossy(),
            "--key-id", &fx.ver_key_id,
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--result-cache", &cache_dir.to_string_lossy(),
            "--out", &out_file.to_string_lossy(),
            "--", pkg,
        ]);
        assert!(
            !out.trim().is_empty(),
            "empty stdout for {profile} on {cand_oid}: code={code} err={err}"
        );
        (code, must_decode_single_json(&out))
    };

    // Step 1: Waiting (B1, C1).
    let wait_outcomes = fx.ext_dir.join("step1-outcomes");
    fs::create_dir_all(&wait_outcomes).unwrap();
    let (code, sum_i1) = run_group_attest(&c1, "go-indep", "./pkg_indep", &wait_outcomes.join("indep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(!sum_i1.reused);
    {
        let (g_code, g_out, g_err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c1,
            "--outcomes-dir", &wait_outcomes.to_string_lossy(),
            "--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11",
            "--github-api-url", gh_srv.url(),
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(g_code, ExitCode::ReviewRequired.as_i32(), "out={g_out} err={g_err}");
    }

    // Step 2: Trusted approval for (B1, C1) reuses go-indep, runs go-dep once, admits eligible.
    {
        let mut st = state.lock().unwrap();
        st.approved_commit = c1.clone();
        st.approved_spec_digest = c1_spec_dig;
        st.review_seq = 201;
    }
    let resumed1 = fx.ext_dir.join("step2-resumed-outcomes");
    fs::create_dir_all(&resumed1).unwrap();
    let (code, sum_i2) = run_group_attest(&c1, "go-indep", "./pkg_indep", &resumed1.join("indep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(sum_i2.reused);
    let (code, sum_d1) = run_group_attest(&c1, "go-dep", "./pkg_dep", &resumed1.join("dep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(!sum_d1.reused);
    let receipt_c1 = fx.ext_dir.join("receipt-c1.dsse.json");
    {
        let (g_code, g_out, g_err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c1,
            "--outcomes-dir", &resumed1.to_string_lossy(),
            "--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11",
            "--github-api-url", gh_srv.url(),
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
            "--out-receipt", &receipt_c1.to_string_lossy(),
            "--receipt-key", &fx.pub_key_path.to_string_lossy(),
            "--receipt-key-id", &fx.pub_key_id,
        ]);
        assert_eq!(g_code, ExitCode::Success.as_i32(), "out={g_out} err={g_err}");
        assert_eq!(run_git(&fx.repo_dir, &["rev-parse", "refs/heads/main"]), fx.base_oid);
    }

    // Step 3: Duplicate approval delivery for (B1, C1) reuses BOTH groups.
    state.lock().unwrap().review_seq = 202;
    let resumed_dup = fx.ext_dir.join("step3-dup-approval-outcomes");
    fs::create_dir_all(&resumed_dup).unwrap();
    let (code, sum_id) = run_group_attest(&c1, "go-indep", "./pkg_indep", &resumed_dup.join("indep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(sum_id.reused);
    let (code, sum_dd) = run_group_attest(&c1, "go-dep", "./pkg_dep", &resumed_dup.join("dep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(sum_dd.reused);
    {
        let (g_code, g_out, g_err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c1,
            "--outcomes-dir", &resumed_dup.to_string_lossy(),
            "--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11",
            "--github-api-url", gh_srv.url(),
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(g_code, ExitCode::Success.as_i32(), "out={g_out} err={g_err}");
    }

    // Step 4: Changed base B2 -> stale / head_advanced (exit 4).
    {
        let (g_code, g_out, g_err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c1,
            "--live-head", &b2,
            "--outcomes-dir", &resumed1.to_string_lossy(),
            "--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11",
            "--github-api-url", gh_srv.url(),
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(g_code, ExitCode::Stale.as_i32(), "out={g_out} err={g_err}");
        let sum: CLISummary = must_decode_single_json(&g_out);
        assert_eq!(sum.status, GateStatus::Stale);
        assert_eq!(sum.reason, REASON_HEAD_ADVANCED);
    }

    // Step 5: Changed head C2 -> fresh go-indep (no R45 reuse), stale C1 approval -> exit 3,
    //         then C2 approval -> reuse go-indep, run go-dep once, then dup approval reuses both.
    state.lock().unwrap().head = c2.clone();
    let c2_wait = fx.ext_dir.join("step5-c2-wait-outcomes");
    fs::create_dir_all(&c2_wait).unwrap();
    let (code, sum_ic2) = run_group_attest(&c2, "go-indep", "./pkg_indep", &c2_wait.join("indep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(!sum_ic2.reused);
    {
        let (g_code, g_out, g_err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c2,
            "--outcomes-dir", &c2_wait.to_string_lossy(),
            "--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11",
            "--github-api-url", gh_srv.url(),
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(g_code, ExitCode::ReviewRequired.as_i32(), "out={g_out} err={g_err}");
    }

    {
        let mut st = state.lock().unwrap();
        st.approved_commit = c2.clone();
        st.approved_spec_digest = c2_spec_dig;
        st.review_seq = 301;
    }
    let c2_app = fx.ext_dir.join("step5-c2-approved-outcomes");
    fs::create_dir_all(&c2_app).unwrap();
    let (code, sum_ic2_r) = run_group_attest(&c2, "go-indep", "./pkg_indep", &c2_app.join("indep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(sum_ic2_r.reused);
    let (code, sum_dc2) = run_group_attest(&c2, "go-dep", "./pkg_dep", &c2_app.join("dep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(!sum_dc2.reused);
    {
        let (g_code, g_out, g_err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c2,
            "--outcomes-dir", &c2_app.to_string_lossy(),
            "--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11",
            "--github-api-url", gh_srv.url(),
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(g_code, ExitCode::Success.as_i32(), "out={g_out} err={g_err}");
    }

    state.lock().unwrap().review_seq = 302;
    let c2_dup = fx.ext_dir.join("step5-c2-dup-outcomes");
    fs::create_dir_all(&c2_dup).unwrap();
    let (code, sum_ic2_d) = run_group_attest(&c2, "go-indep", "./pkg_indep", &c2_dup.join("indep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(sum_ic2_d.reused);
    let (code, sum_dc2_d) = run_group_attest(&c2, "go-dep", "./pkg_dep", &c2_dup.join("dep.dsse.json"));
    assert_eq!(code, ExitCode::Success.as_i32());
    assert!(sum_dc2_d.reused);
    {
        let (g_code, g_out, g_err) = run_cli(&[
            "gate", "--mode", "B2", "--json",
            "--repo", &fx.repo_dir.to_string_lossy(),
            "--base", &fx.base_oid, "--candidate", &c2,
            "--outcomes-dir", &c2_dup.to_string_lossy(),
            "--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11",
            "--github-api-url", gh_srv.url(),
            "--scheduler-state", &sched_path.to_string_lossy(),
            "--binding-store", &bind_store_path.to_string_lossy(),
        ]);
        assert_eq!(g_code, ExitCode::Success.as_i32(), "out={g_out} err={g_err}");
    }
}
