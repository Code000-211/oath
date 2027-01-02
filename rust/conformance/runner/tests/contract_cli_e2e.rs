//! Port of `tests/contract/cli_e2e_test.go` plus bidirectional Go↔Rust CLI cross-verification tests.

mod contract_common;
mod contract_registry;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use contract_common::{
    commit_files, compute_spec_digest_from_manifest, run_git, sha256_hex, write_file, TestEnv,
    TEST_TARGET_REF,
};
use oath_core::jcs::validate_strict_json_no_case_collisions;
use oath_core::types::{
    AssignmentSnapshot, DSSEEnvelope, DSSESignature, ExitCode, GateStatus, InTotoStatement,
    InTotoSubject, OracleControl, DSSE_PAYLOAD_TYPE_IN_TOTO, IN_TOTO_STATEMENT_TYPE_V1,
    PREDICATE_TYPE_VERIFIER_OUTCOME, SSHSIG_NAMESPACE_VERIFIER,
};
use oath_evidence::dsse::dsse_pae;
use oath_evidence::keys::{generate_ed25519_keypair, parse_openssh_public_key};
use oath_evidence::sshsig::sign_sshsig;
use oath_evidence::validate::validate_admission_receipt;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("conformance")
        .parent()
        .expect("rust")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn build_rust_oath_cli() -> (TempDir, PathBuf) {
    static BUILT_BIN: OnceLock<PathBuf> = OnceLock::new();
    let src_bin = BUILT_BIN
        .get_or_init(|| {
            let manifest = repo_root().join("rust").join("Cargo.toml");
            let mut cmd = Command::new("cargo");
            cmd.args([
                "build",
                "--manifest-path",
                &manifest.to_string_lossy(),
                "-p",
                "oath-cli",
                "--bin",
                "oath",
            ]);
            let target_dir = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| repo_root().join("rust").join("target"));
            cmd.env("CARGO_TARGET_DIR", &target_dir);
            let out = cmd.output().expect("spawn cargo build oath-cli");
            assert!(
                out.status.success(),
                "cargo build oath-cli failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            target_dir.join("debug").join("oath")
        })
        .clone();

    let bin_tmp = TempDir::new().expect("create rust bin tempdir");
    let bin_dir = bin_tmp.path().to_path_buf();
    let oath_link = bin_dir.join("oath");
    let git_oath_link = bin_dir.join("git-oath");
    symlink(&src_bin, &oath_link).expect("symlink oath");
    symlink(&src_bin, &git_oath_link).expect("symlink git-oath");
    (bin_tmp, bin_dir)
}

fn build_go_oath_cli() -> (TempDir, PathBuf, PathBuf) {
    let bin_tmp = TempDir::new().expect("create go bin tempdir");
    let bin_dir = bin_tmp.path().to_path_buf();
    let oath_bin = bin_dir.join("oath-go");
    let out = Command::new("go")
        .current_dir(repo_root())
        .env("CGO_ENABLED", "0")
        .args(["build", "-o", &oath_bin.to_string_lossy(), "./cmd/oath"])
        .output()
        .expect("spawn go build ./cmd/oath");
    assert!(
        out.status.success(),
        "go build ./cmd/oath failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let oath_link = bin_dir.join("oath");
    let git_oath_link = bin_dir.join("git-oath");
    symlink(&oath_bin, &oath_link).expect("symlink go oath");
    symlink(&oath_bin, &git_oath_link).expect("symlink go git-oath");
    (bin_tmp, bin_dir, oath_bin)
}

fn run_git_oath(bin_dir: &Path, work_dir: &Path, args: &[&str]) -> (i32, Vec<u8>, String) {
    let cur_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{cur_path}", bin_dir.display());
    let out = Command::new("git")
        .arg("oath")
        .args(args)
        .current_dir(work_dir)
        .env("PATH", new_path)
        .output()
        .unwrap_or_else(|e| panic!("exec git oath {args:?}: {e}"));
    (
        out.status.code().unwrap_or(-1),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_inproc_rust(args: &[&str]) -> (i32, Vec<u8>, String) {
    let a: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = oath_cli::run(&a, &mut out, &mut err);
    (code, out, String::from_utf8_lossy(&err).into_owned())
}

fn assert_pure_json(stdout: &[u8]) -> Value {
    let trimmed = stdout.trim_ascii();
    assert!(
        !trimmed.is_empty() && trimmed.first() == Some(&b'{') && trimmed.last() == Some(&b'}'),
        "stdout is not a single JSON object:\n{}",
        String::from_utf8_lossy(stdout)
    );
    validate_strict_json_no_case_collisions(trimmed).unwrap_or_else(|e| {
        panic!(
            "stdout JSON failed strict duplicate/case-collision check: {e}\n{}",
            String::from_utf8_lossy(stdout)
        )
    });
    let mut stream = serde_json::Deserializer::from_slice(trimmed).into_iter::<Value>();
    let val = stream
        .next()
        .expect("expected JSON object")
        .unwrap_or_else(|e| {
            panic!(
                "stdout invalid JSON: {e}\n{}",
                String::from_utf8_lossy(stdout)
            )
        });
    assert!(
        stream.next().is_none(),
        "stdout contains trailing non-whitespace tokens:\n{}",
        String::from_utf8_lossy(stdout)
    );
    val
}

fn write_private_seed_hex(dir: &Path, name: &str, sk: &ed25519_dalek::SigningKey) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("{}\n", hex::encode(sk.to_bytes()))).expect("write private seed key");
    let mut perms = fs::metadata(&p).expect("stat key").permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&p, perms).expect("chmod 0600 key");
    p
}

fn setup_cli_go_repo(e: &TestEnv) -> (String, String, PathBuf, TempDir) {
    write_file(
        &e.repo_dir,
        "go.mod",
        b"module example.com/cli\n\ngo 1.21\n",
    );
    write_file(
        &e.repo_dir,
        "calc.go",
        b"package cli\nfunc Add(a, b int) int { return a + b }\n",
    );
    write_file(
        &e.repo_dir,
        "calc_test.go",
        b"package cli\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1,2)!=3 { t.Fatal() } }\n",
    );
    write_file(&e.repo_dir, ".oath/spec-chain/spec.md", b"# Add Spec v1\n");
    let pol_bytes = serde_json::to_vec(&e.pol).expect("marshal policy");
    write_file(&e.repo_dir, ".oath/policy.json", &pol_bytes);
    let allowed_line = format!(
        "{} role=verifier {}\n{} role=maintainer {}\n",
        e.verifier_id.principal, e.verifier_line, e.maint_id.principal, e.maint_line
    );
    write_file(&e.repo_dir, ".oath/allowed_signers", allowed_line.as_bytes());
    let oracles_bytes = serde_json::to_vec(&vec![OracleControl {
        oracle_id: "oracle-cli".to_string(),
        good_witness_passed: true,
        good_witness_error: String::new(),
        bad_variant_passed: false,
        bad_variant_fail_reason: "wrong_sum".to_string(),
        expected_fail_reason: "wrong_sum".to_string(),
        bad_variant_error: String::new(),
        premises_satisfiable: true,
        empty_domain_approved: false,
        exposed_to_agent: false,
        is_held_out: false,
    }])
    .expect("marshal oracles");
    write_file(&e.repo_dir, ".oath/oracles.json", &oracles_bytes);
    run_git(&e.repo_dir, &["add", "."]);
    run_git(&e.repo_dir, &["commit", "-m", "base"]);
    let base = run_git(&e.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);

    let snap_tmp = TempDir::new().expect("snap tempdir");
    let snap_path = snap_tmp.path().join("assignments-absent.json");
    let snap_bytes = serde_json::to_vec(&AssignmentSnapshot {
        snapshot_id: "cli-abs-1".to_string(),
        authoritative_lookup: true,
        authoritative_absent: true,
        assignments: None,
    })
    .expect("marshal assignment snapshot");
    fs::write(&snap_path, snap_bytes).expect("write assignment snapshot");

    (base, allowed_line, snap_path, snap_tmp)
}

#[test]
fn cli_e2e_probe_init_check_gate_exit_codes_and_json_purity() {
    let (_bin_tmp, bin_dir) = build_rust_oath_cli();
    let e = TestEnv::new();
    let (base, allowed_line, snap_path, _snap_tmp) = setup_cli_go_repo(&e);
    let repo_s = e.repo_dir.to_string_lossy().into_owned();
    let snap_s = snap_path.to_string_lossy().into_owned();

    // 1. git oath probe --json -> exit 0, pure JSON (and matches in-process oath_cli::run).
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &["probe", "--json", "--repo", &repo_s, "--ref", TEST_TARGET_REF],
    );
    assert_eq!(
        code,
        ExitCode::Success.as_i32(),
        "probe exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let probe_obj = assert_pure_json(&stdout);
    assert_eq!(probe_obj["scope"], "probe");
    let (ic, iout, ierr) = run_inproc_rust(&[
        "probe",
        "--json",
        "--repo",
        &repo_s,
        "--ref",
        TEST_TARGET_REF,
    ]);
    assert_eq!(ic, ExitCode::Success.as_i32(), "inproc probe stderr={ierr}");
    assert_eq!(assert_pure_json(&iout), probe_obj);

    // 2. git oath init --json -> exit 0, trust_granted=false, hooks_installed=false; overwrite -> exit 5.
    let init_tmp = TempDir::new().expect("init tempdir");
    let init_out = init_tmp.path().join("starter-policy.json");
    let init_s = init_out.to_string_lossy().into_owned();
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &["init", "--json", "--repo", &repo_s, "--out", &init_s],
    );
    assert_eq!(
        code,
        ExitCode::Success.as_i32(),
        "init exit={code} stderr={stderr}"
    );
    let init_obj = assert_pure_json(&stdout);
    assert_eq!(init_obj["trust_granted"], false);
    assert_eq!(init_obj["hooks_installed"], false);
    let (code, stdout, _) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &["init", "--json", "--repo", &repo_s, "--out", &init_s],
    );
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "init overwrite exit={code} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);

    // 3. git oath check --json on ordinary passing change -> exit 0.
    let cand_ok = commit_files(
        &e.repo_dir,
        "ordinary ok",
        &[(
            "calc.go",
            "package cli\nfunc Add(a, b int) int { return a + b + 0 }\n",
        )],
    );
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "check",
            "--json",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--candidate",
            &cand_ok,
            "./...",
        ],
    );
    assert_eq!(
        code,
        ExitCode::Success.as_i32(),
        "check ok exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);

    // 4. git oath gate --json with --live-head staleness -> exit 4 (stale).
    let other_head = commit_files(
        &e.repo_dir,
        "advance head",
        &[("other.go", "package cli\n")],
    );
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_ok,
            "--live-head",
            &other_head,
        ],
    );
    assert_eq!(
        code,
        ExitCode::Stale.as_i32(),
        "gate stale exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let stale_obj = assert_pure_json(&stdout);
    assert_eq!(stale_obj["status"], GateStatus::Stale.as_str());

    // 5. git oath check --json on failing Go test -> exit 1.
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_fail = commit_files(
        &e.repo_dir,
        "break add",
        &[(
            "calc.go",
            "package cli\nfunc Add(a, b int) int { return a - b }\n",
        )],
    );
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "check",
            "--json",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--candidate",
            &cand_fail,
            "./...",
        ],
    );
    assert_eq!(
        code,
        ExitCode::Failed.as_i32(),
        "check fail exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);

    // 6. git oath check & gate on control change (go.work) -> exit 3 (review_required),
    //    and omitting --assignments in B2 returns exit 2 (inconclusive / assignment_missing per R38).
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_ctrl = commit_files(
        &e.repo_dir,
        "touch go.work",
        &[("go.work", "go 1.24\nuse .\n")],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "check",
            "--json",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--candidate",
            &cand_ctrl,
        ],
    );
    assert_eq!(
        code,
        ExitCode::ReviewRequired.as_i32(),
        "check control exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);

    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_ctrl,
        ],
    );
    assert_eq!(
        code,
        ExitCode::Incomplete.as_i32(),
        "gate without --assignments exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);

    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_ctrl,
            "--assignments",
            &snap_s,
        ],
    );
    assert_eq!(
        code,
        ExitCode::ReviewRequired.as_i32(),
        "gate control exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);

    contract_registry::record_scenario(
        "R38",
        "CLI E2E B2 gate omitting --assignments returns exit 2 inconclusive/assignment_missing, authoritative-absent snapshot returns exit 3 review_required on control change",
    );

    // 7. git oath check & gate on prohibited file (conftest.py) -> exit 5 (policy_violation).
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_viol = commit_files(
        &e.repo_dir,
        "add conftest.py",
        &[("conftest.py", "import os\n")],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "check",
            "--json",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--candidate",
            &cand_viol,
        ],
    );
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "check violation exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);
    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_viol,
        ],
    );
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "gate violation exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let _ = assert_pure_json(&stdout);

    // 8. git oath gate --json B2 eligible with properly bound DSSE VerifierOutcome (NO --allowed-signers override,
    //    exact manifest subject digest, exact spec digest, protected .oath/oracles.json on B) -> exit 0!
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_good = commit_files(
        &e.repo_dir,
        "ordinary good",
        &[(
            "calc.go",
            "package cli\nfunc Add(a, b int) int { return 0 + a + b }\n",
        )],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let m = e.make_manifest(&cand_good);
    let spec_digest = compute_spec_digest_from_manifest(&e.pol, Some(&m));
    let inv = e.default_inventory(&["example.com/cli/TestAdd"]);
    let inv_tmp = TempDir::new().expect("inv tempdir");
    let inv_path = inv_tmp.path().join("inv.json");
    let inv_s = inv_path.to_string_lossy().into_owned();
    fs::write(&inv_path, serde_json::to_vec(&inv).unwrap()).unwrap();

    let out = e.make_impl_outcome(
        "run-cli-ok",
        &cand_good,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["example.com/cli/TestAdd"]),
    );
    let pred_str = serde_json::to_string(&out).unwrap();
    let pred_raw = serde_json::value::RawValue::from_string(pred_str).unwrap();
    let mut subj_digest = BTreeMap::new();
    subj_digest.insert("sha256".to_string(), m.digest.clone());
    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "manifest".to_string(),
            digest: subj_digest,
        }],
        predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
        predicate: pred_raw,
    };
    let dsse_env = e.sign_statement_dsse(
        &stmt,
        SSHSIG_NAMESPACE_VERIFIER,
        &e.verifier_id,
        &e.verifier_priv,
    );
    let outcomes_tmp = TempDir::new().expect("outcomes tempdir");
    fs::write(
        outcomes_tmp.path().join("outcome.json"),
        serde_json::to_vec(&dsse_env).unwrap(),
    )
    .unwrap();
    let rec_tmp = TempDir::new().expect("receipt tempdir");
    let receipt_out = rec_tmp.path().join("receipt.json");

    let (code, stdout, stderr) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--inventory",
            &inv_s,
            "--assignments",
            &snap_s,
            "--outcomes-dir",
            &outcomes_tmp.path().to_string_lossy(),
            "--out-receipt",
            &receipt_out.to_string_lossy(),
        ],
    );
    assert_eq!(
        code,
        ExitCode::Success.as_i32(),
        "gate B2 eligible exit={code} stderr={stderr} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
    let ok_obj = assert_pure_json(&stdout);
    assert_eq!(ok_obj["status"], GateStatus::Eligible.as_str());
    let raw_rec = fs::read(&receipt_out).expect("read emitted receipt");
    validate_admission_receipt(&raw_rec).expect("emitted --out-receipt failed validation");

    // =========================================================================
    // LIVE EXPLOIT REGRESSION HARNESS (reproducing all 4 Neon P0 exploits!)
    // =========================================================================

    // EXPLOIT 1 (P0-02, P0-03, P0-04, P0-06): Combined case-insensitive dup keys + zero tests +
    // assurance downgrade + wrong subject/spec/platform/unsatisfied claim -> MUST BE REJECTED!
    let mut evil_out = e.make_impl_outcome(
        "run-evil-1",
        &cand_good,
        Some(&m),
        &sha256_hex(b"wrong-spec"),
        Vec::new(),
    );
    evil_out.manifest_digest = sha256_hex(b"wrong-manifest");
    if let Some(im) = evil_out.implementation.as_mut() {
        im.source_manifest.digest.clear();
        im.expected_scope = None;
        im.case_claim_links = Some(vec![oath_core::types::CaseClaimLink {
            case_id: "x".to_string(),
            claim_id: "C1".to_string(),
            event_id: "e1".to_string(),
            satisfied: false,
        }]);
    }
    evil_out.oracle_independence = "candidate_self".to_string();
    evil_out.evidence_kind = "fake_stdout".to_string();
    evil_out.bounds = oath_core::types::Counter(0);
    evil_out.platform = "wrong-os/wrong-arch".to_string();
    let evil_pred_raw = serde_json::to_string(&evil_out).unwrap();
    let evil_pred_tampered = evil_pred_raw
        .replacen(
            "\"domain_verdict\":\"pass\"",
            "\"domain_verdict\":\"fail\",\"DOMAIN_VERDICT\":\"pass\"",
            1,
        )
        .replacen(
            "\"execution_error\":null",
            "\"execution_error\":\"crash\",\"EXECUTION_ERROR\":null",
            1,
        );
    let evil_stmt_json = format!(
        "{{\"_type\":\"https://in-toto.io/Statement/v1\",\"subject\":[{{\"name\":\"x\",\"digest\":{{\"sha256\":\"{}\"}}}}],\"predicateType\":\"https://oath.dev/verifier/v1.2\",\"predicate\":{evil_pred_tampered}}}",
        sha256_hex(b"wrong-subj")
    );
    let evil_pae = dsse_pae(DSSE_PAYLOAD_TYPE_IN_TOTO, evil_stmt_json.as_bytes());
    let evil_sig_pem =
        sign_sshsig(&e.verifier_priv, SSHSIG_NAMESPACE_VERIFIER, &evil_pae).expect("sign evil");
    let evil_env = DSSEEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: BASE64.encode(evil_stmt_json.as_bytes()),
        signatures: vec![DSSESignature {
            keyid: e.verifier_id.key_id.clone(),
            sig: BASE64.encode(&evil_sig_pem),
        }],
    };
    let evil_dir = TempDir::new().unwrap();
    fs::write(
        evil_dir.path().join("evil.json"),
        serde_json::to_vec(&evil_env).unwrap(),
    )
    .unwrap();
    let (code, stdout, _) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--assignments",
            &snap_s,
            "--outcomes-dir",
            &evil_dir.path().to_string_lossy(),
        ],
    );
    assert_ne!(
        code,
        ExitCode::Success.as_i32(),
        "EXPLOIT 1 REGRESSION: tampered/downgraded/zero-test outcome returned exit=0! stdout={}",
        String::from_utf8_lossy(&stdout)
    );

    // EXPLOIT 2 (P0-01): Attacker --allowed-signers override in Mode B2 MUST BE REJECTED!
    let (_atk_pub, atk_priv, atk_line) = generate_ed25519_keypair();
    let (_, atk_key_id) = parse_openssh_public_key(&atk_line).unwrap();
    let atk_signer = oath_core::types::SignerIdentity {
        principal: "attacker@evil".to_string(),
        role: "verifier".to_string(),
        public_key: atk_line.clone(),
        key_id: atk_key_id,
        revoked: false,
        valid_after: None,
        valid_before: None,
        namespaces: Vec::new(),
    };
    let atk_signers_tmp = TempDir::new().unwrap();
    let atk_signers_file = atk_signers_tmp.path().join("atk_signers");
    fs::write(
        &atk_signers_file,
        format!("attacker@evil role=verifier {atk_line}\n"),
    )
    .unwrap();
    let atk_env = e.sign_statement_dsse(&stmt, SSHSIG_NAMESPACE_VERIFIER, &atk_signer, &atk_priv);
    let atk_dir = TempDir::new().unwrap();
    fs::write(
        atk_dir.path().join("atk.json"),
        serde_json::to_vec(&atk_env).unwrap(),
    )
    .unwrap();
    let (code, stdout, _) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--inventory",
            &inv_s,
            "--assignments",
            &snap_s,
            "--outcomes-dir",
            &atk_dir.path().to_string_lossy(),
            "--allowed-signers",
            &atk_signers_file.to_string_lossy(),
        ],
    );
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "EXPLOIT 2 REGRESSION: --allowed-signers override in B2 expected exit=5, got {code} stdout={}",
        String::from_utf8_lossy(&stdout)
    );

    // EXPLOIT 3 (P0-07): Append-only revocation in .oath/allowed_signers on B MUST BE REJECTED!
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let revoked_line = format!(
        "{allowed_line}{} role=verifier,revoked {}\n",
        e.verifier_id.principal, e.verifier_line
    );
    let revoked_base = commit_files(
        &e.repo_dir,
        "revoke verifier append-only",
        &[(".oath/allowed_signers", &revoked_line)],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &revoked_base]);
    let cand_after_rev = commit_files(
        &e.repo_dir,
        "cand after revoke",
        &[(
            "calc.go",
            "package cli\nfunc Add(a, b int) int { return a + b + 0 + 0 }\n",
        )],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &revoked_base]);
    let m_rev = e.make_manifest(&cand_after_rev);
    let spec_rev = compute_spec_digest_from_manifest(&e.pol, Some(&m_rev));
    let out_rev = e.make_impl_outcome(
        "run-rev",
        &cand_after_rev,
        Some(&m_rev),
        &spec_rev,
        e.passing_obs(&["example.com/cli/TestAdd"]),
    );
    let mut rev_subj = BTreeMap::new();
    rev_subj.insert("sha256".to_string(), m_rev.digest.clone());
    let stmt_rev = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "manifest".to_string(),
            digest: rev_subj,
        }],
        predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
        predicate: serde_json::value::RawValue::from_string(serde_json::to_string(&out_rev).unwrap())
            .unwrap(),
    };
    let rev_env = e.sign_statement_dsse(
        &stmt_rev,
        SSHSIG_NAMESPACE_VERIFIER,
        &e.verifier_id,
        &e.verifier_priv,
    );
    let rev_dir = TempDir::new().unwrap();
    fs::write(
        rev_dir.path().join("rev.json"),
        serde_json::to_vec(&rev_env).unwrap(),
    )
    .unwrap();
    let (code, stdout, _) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &revoked_base,
            "--candidate",
            &cand_after_rev,
            "--inventory",
            &inv_s,
            "--assignments",
            &snap_s,
            "--outcomes-dir",
            &rev_dir.path().to_string_lossy(),
        ],
    );
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "EXPLOIT 3 REGRESSION: append-only revoked signer expected exit=5, got {code} stdout={}",
        String::from_utf8_lossy(&stdout)
    );

    // EXPLOIT 4 (P0-08): Chained symlink sandbox escape committed in real Git repo MUST BE REJECTED!
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    fs::create_dir_all(e.repo_dir.join("dir")).unwrap();
    symlink("..", e.repo_dir.join("dir").join("rootlink")).unwrap();
    symlink(
        "dir/rootlink/../..",
        e.repo_dir.join("escape_outside_repo"),
    )
    .unwrap();
    run_git(&e.repo_dir, &["add", "dir/rootlink", "escape_outside_repo"]);
    run_git(&e.repo_dir, &["commit", "-m", "chained symlink escape"]);
    let cand_chain = run_git(&e.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let (code, stdout, _) = run_git_oath(
        &bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_chain,
            "--inventory",
            &inv_s,
            "--assignments",
            &snap_s,
        ],
    );
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "EXPLOIT 4 REGRESSION: chained symlink sandbox escape expected exit=5, got {code} stdout={}",
        String::from_utf8_lossy(&stdout)
    );
}

#[test]
fn go_and_rust_check_classify_only_match_byte_for_byte() {
    let (_go_tmp, go_bin_dir, _) = build_go_oath_cli();
    let (_rs_tmp, rs_bin_dir) = build_rust_oath_cli();
    let e = TestEnv::new();
    let (base, _, _, _) = setup_cli_go_repo(&e);
    let repo_s = e.repo_dir.to_string_lossy().into_owned();

    let cand_ordinary = commit_files(
        &e.repo_dir,
        "ordinary",
        &[(
            "calc.go",
            "package cli\nfunc Add(a, b int) int { return a + b + 0 }\n",
        )],
    );
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_spec = commit_files(
        &e.repo_dir,
        "spec edit",
        &[(".oath/spec-chain/spec.md", "# Add Spec v2\n")],
    );
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_control = commit_files(
        &e.repo_dir,
        "control edit",
        &[("go.work", "go 1.24\nuse .\n")],
    );
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_prohibited = commit_files(
        &e.repo_dir,
        "prohibited edit",
        &[("conftest.py", "import os\n")],
    );
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_multizone = commit_files(
        &e.repo_dir,
        "multi-zone edit",
        &[
            (
                "calc.go",
                "package cli\nfunc Add(a, b int) int { return b + a }\n",
            ),
            (".oath/spec-chain/spec.md", "# Add Spec v3\n"),
            ("go.work", "go 1.24\nuse .\n"),
        ],
    );

    for (label, cand) in [
        ("ordinary", &cand_ordinary),
        ("spec", &cand_spec),
        ("control", &cand_control),
        ("prohibited", &cand_prohibited),
        ("multizone", &cand_multizone),
        ("noop", &base),
    ] {
        let args = [
            "check",
            "--classify-only",
            "--json",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--candidate",
            cand,
        ];
        let (go_code, go_out, go_err) = run_git_oath(&go_bin_dir, &e.repo_dir, &args);
        let (rs_code, rs_out, rs_err) = run_git_oath(&rs_bin_dir, &e.repo_dir, &args);
        let (ip_code, ip_out, ip_err) = run_inproc_rust(&args);

        assert_eq!(
            go_code, rs_code,
            "[{label}] exit mismatch go={go_code} ({go_err}) vs rust={rs_code} ({rs_err})"
        );
        assert_eq!(
            go_out,
            rs_out,
            "[{label}] stdout byte mismatch:\nGO:   {}\nRUST: {}",
            String::from_utf8_lossy(&go_out),
            String::from_utf8_lossy(&rs_out)
        );
        assert_eq!(go_code, ip_code, "[{label}] inproc exit mismatch ({ip_err})");
        assert_eq!(go_out, ip_out, "[{label}] inproc stdout byte mismatch");
    }
}

#[test]
fn go_and_rust_init_probe_attempt_cross_verify() {
    let (_go_tmp, go_bin_dir, _) = build_go_oath_cli();
    let (_rs_tmp, rs_bin_dir) = build_rust_oath_cli();
    let e = TestEnv::new();
    let (base, _, _, _) = setup_cli_go_repo(&e);
    let repo_s = e.repo_dir.to_string_lossy().into_owned();

    // 1. probe --json cross-verify
    let probe_args = ["probe", "--json", "--repo", &repo_s, "--ref", TEST_TARGET_REF];
    let (go_code, go_out, go_err) = run_git_oath(&go_bin_dir, &e.repo_dir, &probe_args);
    let (rs_code, rs_out, rs_err) = run_git_oath(&rs_bin_dir, &e.repo_dir, &probe_args);
    assert_eq!(go_code, 0, "go probe stderr={go_err}");
    assert_eq!(rs_code, 0, "rust probe stderr={rs_err}");
    let go_probe = assert_pure_json(&go_out);
    let rs_probe = assert_pure_json(&rs_out);
    for field in [
        "scope",
        "mode",
        "status",
        "reason",
        "qualified",
        "target_ref",
        "base_commit",
        "git_version",
        "git_meets_minimum",
        "supports_merge_tree",
        "supports_atomic_push",
        "sole_parent_enforceable",
    ] {
        assert_eq!(
            go_probe[field], rs_probe[field],
            "probe field {field:?} mismatch: go={} vs rust={}",
            go_probe[field], rs_probe[field]
        );
    }
    assert_eq!(go_probe["base_commit"], base);

    // 2. init --json cross-verify (salt is random per invocation; schema & policy fields match)
    let tmp = TempDir::new().unwrap();
    let go_pol_path = tmp.path().join("go-policy.json");
    let rs_pol_path = tmp.path().join("rs-policy.json");
    let (gc, gout, gerr) = run_git_oath(
        &go_bin_dir,
        &e.repo_dir,
        &[
            "init",
            "--json",
            "--repo",
            &repo_s,
            "--project",
            "interop-proj",
            "--out",
            &go_pol_path.to_string_lossy(),
        ],
    );
    let (rc, rout, rerr) = run_git_oath(
        &rs_bin_dir,
        &e.repo_dir,
        &[
            "init",
            "--json",
            "--repo",
            &repo_s,
            "--project",
            "interop-proj",
            "--out",
            &rs_pol_path.to_string_lossy(),
        ],
    );
    assert_eq!(gc, 0, "go init stderr={gerr}");
    assert_eq!(rc, 0, "rust init stderr={rerr}");
    let mut go_init = assert_pure_json(&gout);
    let mut rs_init = assert_pure_json(&rout);
    assert_eq!(go_init["trust_granted"], false);
    assert_eq!(rs_init["trust_granted"], false);
    assert_eq!(go_init["hooks_installed"], false);
    assert_eq!(rs_init["hooks_installed"], false);
    // Cross-parse both emitted policy files through Rust parse_policy and normalize random salt/digest/out_path.
    let go_pol_raw = fs::read(&go_pol_path).unwrap();
    let rs_pol_raw = fs::read(&rs_pol_path).unwrap();
    let go_parsed = oath_core::parse_policy(&go_pol_raw).expect("Rust must parse Go init policy");
    let rs_parsed = oath_core::parse_policy(&rs_pol_raw).expect("Rust must parse Rust init policy");
    assert_eq!(go_parsed.project_id, rs_parsed.project_id);
    assert_eq!(go_parsed.mode, rs_parsed.mode);
    assert_eq!(go_parsed.hard_floors, rs_parsed.hard_floors);
    assert_eq!(go_parsed.default_new_case_floor, rs_parsed.default_new_case_floor);
    assert_eq!(go_parsed.spec_root_prefixes, rs_parsed.spec_root_prefixes);
    assert_eq!(go_parsed.evidence_prefixes, rs_parsed.evidence_prefixes);
    for v in [&mut go_init, &mut rs_init] {
        v["out_path"] = Value::String(String::new());
        v["policy"]["salt"] = Value::String(String::new());
        v["policy"]["digest"] = Value::String(String::new());
    }
    assert_eq!(go_init["scope"], rs_init["scope"]);
    assert_eq!(go_init["status"], rs_init["status"]);
    assert_eq!(go_init["advisory"], rs_init["advisory"]);
    assert_eq!(go_init["policy"]["schema_version"], rs_init["policy"]["schema_version"]);

    // 3. attempt capture/list cross-verify: Go captures -> Rust lists; Rust captures -> Go lists.
    write_file(&e.repo_dir, "wip_go.txt", b"go checkpoint payload\n");
    let (gc, gout, gerr) = run_git_oath(
        &go_bin_dir,
        &e.repo_dir,
        &[
            "attempt",
            "--json",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--workspace",
            "ws-go",
        ],
    );
    assert_eq!(
        gc, 0,
        "go attempt capture stderr={gerr} stdout={}",
        String::from_utf8_lossy(&gout)
    );
    let go_cap = assert_pure_json(&gout);
    let go_cp_oid = go_cap["checkpoint"]["commit_oid"].as_str().unwrap().to_string();

    let (rc, rout, rerr) = run_git_oath(
        &rs_bin_dir,
        &e.repo_dir,
        &[
            "attempt",
            "--json",
            "--repo",
            &repo_s,
            "--list",
            "--workspace",
            "ws-go",
        ],
    );
    assert_eq!(
        rc, 0,
        "rust attempt list stderr={rerr} stdout={}",
        String::from_utf8_lossy(&rout)
    );
    let rs_list = assert_pure_json(&rout);
    assert_eq!(rs_list["count"], 1);
    assert_eq!(rs_list["checkpoints"][0]["commit_oid"], go_cp_oid);

    write_file(&e.repo_dir, "wip_rs.txt", b"rust checkpoint payload\n");
    let (rc, rout, rerr) = run_git_oath(
        &rs_bin_dir,
        &e.repo_dir,
        &[
            "attempt",
            "--json",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--workspace",
            "ws-rs",
        ],
    );
    assert_eq!(
        rc, 0,
        "rust attempt capture stderr={rerr} stdout={}",
        String::from_utf8_lossy(&rout)
    );
    let rs_cap = assert_pure_json(&rout);
    let rs_cp_oid = rs_cap["checkpoint"]["commit_oid"].as_str().unwrap().to_string();

    let (gc, gout, gerr) = run_git_oath(
        &go_bin_dir,
        &e.repo_dir,
        &[
            "attempt",
            "--json",
            "--repo",
            &repo_s,
            "--list",
            "--workspace",
            "ws-rs",
        ],
    );
    assert_eq!(
        gc, 0,
        "go attempt list stderr={gerr} stdout={}",
        String::from_utf8_lossy(&gout)
    );
    let go_list = assert_pure_json(&gout);
    assert_eq!(go_list["count"], 1);
    assert_eq!(go_list["checkpoints"][0]["commit_oid"], rs_cp_oid);
}

#[test]
fn go_and_rust_waive_and_attest_dsse_cross_verify() {
    let (_go_tmp, go_bin_dir, _) = build_go_oath_cli();
    let (_rs_tmp, rs_bin_dir) = build_rust_oath_cli();
    let e = TestEnv::new();
    let (base, _, snap_path, _snap_tmp) = setup_cli_go_repo(&e);
    let repo_s = e.repo_dir.to_string_lossy().into_owned();
    let snap_s = snap_path.to_string_lossy().into_owned();

    let cand_good = commit_files(
        &e.repo_dir,
        "interop good",
        &[(
            "calc.go",
            "package cli\nfunc Add(a, b int) int { return a + b + 0 }\n",
        )],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let tree_oid = run_git(&e.repo_dir, &["rev-parse", &format!("{cand_good}^{{tree}}")]);
    let m = e.make_manifest(&cand_good);
    let spec_digest = compute_spec_digest_from_manifest(&e.pol, Some(&m));
    let diff_digest = sha256_hex(b"interop-diff");

    let work_tmp = TempDir::new().unwrap();
    let maint_key_path = write_private_seed_hex(work_tmp.path(), "maint.key", &e.maint_priv);
    let ver_key_path = write_private_seed_hex(work_tmp.path(), "verifier.key", &e.verifier_priv);
    let pol_path = work_tmp.path().join("policy.json");
    fs::write(&pol_path, serde_json::to_vec(&e.pol).unwrap()).unwrap();
    let mut inv = e.default_inventory(&["example.com/cli/TestAdd"]);
    inv.cases[0].suite = "example.com/cli".to_string();
    inv.cases[0].leaf = "TestAdd".to_string();
    let inv_path = work_tmp.path().join("inv.json");
    fs::write(&inv_path, serde_json::to_vec(&inv).unwrap()).unwrap();
    let inv_s = inv_path.to_string_lossy().into_owned();

    // 1. Bidirectional `oath waive` DSSE envelope cross-verification (Rust->Go and Go->Rust).
    let rs_waiver_path = work_tmp.path().join("rs-waiver.json");
    let go_waiver_path = work_tmp.path().join("go-waiver.json");
    let common_waive_create = |wid: &str, out_p: &Path| {
        vec![
            "waive".to_string(),
            "--json".to_string(),
            "--create".to_string(),
            "--key".to_string(),
            maint_key_path.to_string_lossy().into_owned(),
            "--key-id".to_string(),
            e.maint_id.key_id.clone(),
            "--policy".to_string(),
            pol_path.to_string_lossy().into_owned(),
            "--waiver-id".to_string(),
            wid.to_string(),
            "--ref".to_string(),
            TEST_TARGET_REF.to_string(),
            "--base".to_string(),
            base.clone(),
            "--candidate".to_string(),
            cand_good.clone(),
            "--tree".to_string(),
            tree_oid.clone(),
            "--diff".to_string(),
            diff_digest.clone(),
            "--old-spec".to_string(),
            spec_digest.clone(),
            "--new-spec".to_string(),
            spec_digest.clone(),
            "--permitted-change".to_string(),
            "interop_waiver".to_string(),
            "--reason".to_string(),
            "cross-verify waiver".to_string(),
            "--signer-id".to_string(),
            e.maint_id.principal.clone(),
            "--signer-role".to_string(),
            "maintainer".to_string(),
            "--personal-proof-ref".to_string(),
            "sshsig:alice-personal-interop".to_string(),
            "--affected-control".to_string(),
            "go.work".to_string(),
            "--out".to_string(),
            out_p.to_string_lossy().into_owned(),
        ]
    };

    let rs_w_args = common_waive_create("waiver-rs-interop", &rs_waiver_path);
    let rs_w_refs: Vec<&str> = rs_w_args.iter().map(String::as_str).collect();
    let (rc, rout, rerr) = run_git_oath(&rs_bin_dir, &e.repo_dir, &rs_w_refs);
    assert_eq!(
        rc, 0,
        "rust waive --create stderr={rerr} stdout={}",
        String::from_utf8_lossy(&rout)
    );
    let _ = assert_pure_json(&rout);

    // Go verifies Rust-signed waiver!
    let (gc, gout, gerr) = run_git_oath(
        &go_bin_dir,
        &e.repo_dir,
        &[
            "waive",
            "--json",
            "--verify",
            &rs_waiver_path.to_string_lossy(),
            "--repo",
            &repo_s,
            "--policy",
            &pol_path.to_string_lossy(),
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--tree",
            &tree_oid,
            "--diff",
            &diff_digest,
            "--old-spec",
            &spec_digest,
            "--new-spec",
            &spec_digest,
        ],
    );
    assert_eq!(
        gc, 0,
        "go failed to verify rust-signed waiver! stderr={gerr} stdout={}",
        String::from_utf8_lossy(&gout)
    );
    assert_eq!(assert_pure_json(&gout)["status"], GateStatus::Eligible.as_str());

    let go_w_args = common_waive_create("waiver-go-interop", &go_waiver_path);
    let go_w_refs: Vec<&str> = go_w_args.iter().map(String::as_str).collect();
    let (gc, gout, gerr) = run_git_oath(&go_bin_dir, &e.repo_dir, &go_w_refs);
    assert_eq!(
        gc, 0,
        "go waive --create stderr={gerr} stdout={}",
        String::from_utf8_lossy(&gout)
    );
    let _ = assert_pure_json(&gout);

    // Rust verifies Go-signed waiver!
    let (rc, rout, rerr) = run_git_oath(
        &rs_bin_dir,
        &e.repo_dir,
        &[
            "waive",
            "--json",
            "--verify",
            &go_waiver_path.to_string_lossy(),
            "--repo",
            &repo_s,
            "--policy",
            &pol_path.to_string_lossy(),
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--tree",
            &tree_oid,
            "--diff",
            &diff_digest,
            "--old-spec",
            &spec_digest,
            "--new-spec",
            &spec_digest,
        ],
    );
    assert_eq!(
        rc, 0,
        "rust failed to verify go-signed waiver! stderr={rerr} stdout={}",
        String::from_utf8_lossy(&rout)
    );
    assert_eq!(assert_pure_json(&rout)["status"], GateStatus::Eligible.as_str());

    // 2. Bidirectional `oath attest` (real Tier-2 bwrap) -> opposite implementation's `oath gate --mode B2`.
    let rs_out_dir = work_tmp.path().join("rs-outcomes");
    let go_out_dir = work_tmp.path().join("go-outcomes");
    fs::create_dir_all(&rs_out_dir).unwrap();
    fs::create_dir_all(&go_out_dir).unwrap();
    let rs_att_path = rs_out_dir.join("outcome.json");
    let go_att_path = go_out_dir.join("outcome.json");
    let rs_rec_path = work_tmp.path().join("go-gate-receipt.json");
    let go_rec_path = work_tmp.path().join("rs-gate-receipt.json");

    let (rc, rout, rerr) = run_git_oath(
        &rs_bin_dir,
        &e.repo_dir,
        &[
            "attest",
            "--json",
            "--no-cache",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &e.verifier_id.key_id,
            "--verifier-id",
            "gotest-tier2",
            "--profile",
            "go-core",
            "--purpose",
            "contract",
            "--inventory",
            &inv_s,
            "--out",
            &rs_att_path.to_string_lossy(),
            "./...",
        ],
    );
    assert_eq!(
        rc, 0,
        "rust attest stderr={rerr} stdout={}",
        String::from_utf8_lossy(&rout)
    );
    let _ = assert_pure_json(&rout);

    // Go gate verifies Rust-attested Tier-2 DSSE outcome!
    let (gc, gout, gerr) = run_git_oath(
        &go_bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--inventory",
            &inv_s,
            "--assignments",
            &snap_s,
            "--outcomes-dir",
            &rs_out_dir.to_string_lossy(),
            "--out-receipt",
            &rs_rec_path.to_string_lossy(),
        ],
    );
    assert_eq!(
        gc, 0,
        "go gate failed on rust-attested outcome! stderr={gerr} stdout={}",
        String::from_utf8_lossy(&gout)
    );
    assert_eq!(assert_pure_json(&gout)["status"], GateStatus::Eligible.as_str());
    validate_admission_receipt(&fs::read(&rs_rec_path).unwrap())
        .expect("go-emitted receipt from rust attest must validate");

    // Go attest (real Tier-2 bwrap)!
    let (gc, gout, gerr) = run_git_oath(
        &go_bin_dir,
        &e.repo_dir,
        &[
            "attest",
            "--json",
            "--no-cache",
            "--repo",
            &repo_s,
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--key",
            &ver_key_path.to_string_lossy(),
            "--key-id",
            &e.verifier_id.key_id,
            "--verifier-id",
            "gotest-tier2",
            "--profile",
            "go-core",
            "--purpose",
            "contract",
            "--inventory",
            &inv_s,
            "--out",
            &go_att_path.to_string_lossy(),
            "./...",
        ],
    );
    assert_eq!(
        gc, 0,
        "go attest stderr={gerr} stdout={}",
        String::from_utf8_lossy(&gout)
    );
    let _ = assert_pure_json(&gout);

    // Rust gate verifies Go-attested Tier-2 DSSE outcome!
    let (rc, rout, rerr) = run_git_oath(
        &rs_bin_dir,
        &e.repo_dir,
        &[
            "gate",
            "--json",
            "--mode",
            "B2",
            "--repo",
            &repo_s,
            "--ref",
            TEST_TARGET_REF,
            "--base",
            &base,
            "--candidate",
            &cand_good,
            "--inventory",
            &inv_s,
            "--assignments",
            &snap_s,
            "--outcomes-dir",
            &go_out_dir.to_string_lossy(),
            "--out-receipt",
            &go_rec_path.to_string_lossy(),
        ],
    );
    assert_eq!(
        rc, 0,
        "rust gate failed on go-attested outcome! stderr={rerr} stdout={}",
        String::from_utf8_lossy(&rout)
    );
    assert_eq!(assert_pure_json(&rout)["status"], GateStatus::Eligible.as_str());
    validate_admission_receipt(&fs::read(&go_rec_path).unwrap())
        .expect("rust-emitted receipt from go attest must validate");
}
