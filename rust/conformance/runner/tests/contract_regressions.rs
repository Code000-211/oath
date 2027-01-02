mod contract_common;
mod contract_registry;

use chrono::Utc;
use contract_common::*;
use oath_core::types::{
    AssignmentKey, AssignmentSnapshot, Counter, DiagnosticFinding, ExitCode,
    GateStatus, InTotoStatement, InTotoSubject, OracleControl,
    IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_VERIFIER_OUTCOME, PREDICATE_TYPE_WAIVER,
    REASON_CROSS_JOB_IMPORT_UNSUPPORTED, REASON_HARD_FLOOR_VIOLATION, REASON_INCOMPLETE_EXECUTION,
    REASON_OK, REASON_WAIVER_ALREADY_CONSUMED, REASON_WAIVER_INVALID, SSHSIG_NAMESPACE_APPROVAL,
    SSHSIG_NAMESPACE_VERIFIER, SSHSIG_NAMESPACE_WAIVER,
};
use oath_evidence::dsse::{add_statement_signature, sign_statement, verify_envelope_quorum};
use oath_evidence::keys::generate_ed25519_keypair;
use oath_evidence::sshsig::{parse_allowed_signers, sign_sshsig};
use oath_evidence::validate::validate_waiver_crypto_context;
use oath_evidence::sanitize_peer_finding;
use oath_gate::evaluator::PolicyEngine;
use oath_gate::review::{assignment_approval_payload, verify_assignment_approval_proof};
use oath_publish::binding::BindingStore;
use oath_publish::publisher::{Publisher, SessionGitPlumbing};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

#[test]
fn p0_r1_expected_scope_missing_case_and_partition_blocked() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("a.go", "package a\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("a.go", "package a\n// ok\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["example.com/pkg/TestA"]);
    let mut out = e.make_impl_outcome(
        "run-p0r1",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["example.com/pkg/TestA"]),
    );
    out.implementation.as_mut().unwrap().expected_scope = Some(vec![
        "example.com/pkg/TestA".to_string(),
        "example.com/pkg/TestCriticalMissing".to_string(),
        "example.com/pkg/partition2".to_string(),
    ]);
    let res = e
        .evaluator
        .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out));
    assert_gate_status(&res, GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION);
}

#[test]
fn p0_r4_empty_verified_waiver_signers_fails_closed() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("go.work", "go 1.24\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("go.work", "go 1.25\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let diff_res = e
        .pol_engine
        .classify_diff(Some(&e.pol), &d, Some(&m))
        .expect("classify_diff");
    let w = e.make_valid_waiver(
        &base,
        &cand,
        &m.tree_oid,
        &diff_res.diff_digest,
        &spec_digest,
        &spec_digest,
        diff_res.control_paths_touched.unwrap_or_default(),
    );

    assert!(validate_waiver_crypto_context(
        &w,
        &e.pol,
        &base,
        &cand,
        &m.tree_oid,
        &diff_res.diff_digest,
        &spec_digest,
        &spec_digest,
        &e.pol.digest,
        &[],
        e.now,
    )
    .is_err());

    let inv = e.default_inventory(&["pkg/TestW"]);
    let out = e.make_impl_outcome(
        "run-p0r4",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestW"]),
    );
    let mut input = e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out);
    input.waivers = vec![Some(w)];
    input.verified_waiver_signers.clear();
    assert_gate_status(
        &e.evaluator.evaluate(&input),
        GateStatus::ReviewRequired,
        REASON_WAIVER_INVALID,
    );
}

#[test]
fn p1_r1_stronger_signed_requirements_and_renamed_case_enforced() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("a.go", "package a\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("a.go", "package a\n// v2\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);

    let acc_inv = e.default_inventory(&["pkg/TestOld"]);
    let mut sig_inv = e.default_inventory(&["pkg/TestOld"]);
    sig_inv.cases[0].commitment.min_bound = Counter(50);

    let mut out = e.make_impl_outcome(
        "run-p1r1",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestNew"]),
    );
    out.bounds = Counter(10);
    let mut input = e.base_gate_input(&base, &cand, &spec_digest, m, d, acc_inv, out);
    input.signed_requirements = sig_inv;
    input
        .authorized_renames
        .insert("pkg/TestOld".to_string(), "pkg/TestNew".to_string());
    assert_ne!(e.evaluator.evaluate(&input).status, GateStatus::Eligible);
}

#[test]
fn p1_r2_toolchain_and_proof_format_not_echoed_tautologically() {
    let mut e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("a.go", "package a\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("a.go", "package a\n// v2\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    e.pol.hard_floors.toolchain_constraint = "go1.27.5".to_string();
    let mut inv = e.default_inventory(&["pkg/TestTC"]);
    inv.cases[0].commitment.toolchain_constraint = "go1.27.5".to_string();

    let out_missing = e.make_impl_outcome(
        "run-p1r2-miss",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestTC"]),
    );
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(
                &base,
                &cand,
                &spec_digest,
                m.clone(),
                d.clone(),
                inv.clone(),
                out_missing,
            ))
            .status,
        GateStatus::Eligible
    );

    let mut out_match = e.make_impl_outcome(
        "run-p1r2-ok",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestTC"]),
    );
    out_match.toolchain_constraint = "go1.27.5".to_string();
    assert_gate_status(
        &e.evaluator
            .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out_match)),
        GateStatus::Eligible,
        REASON_OK,
    );
}

#[test]
fn p1_r3_assignment_approval_proof_cryptographic_verification() {
    let e = TestEnv::new();
    let key = AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-crypto".to_string(),
    };
    let mut rec = e.make_approved_assignment(
        key,
        "spec",
        Counter(1),
        None,
        "ev-c1",
        &sha256_hex(b"p"),
        &sha256_hex(b"n"),
        "fake-unverified-string",
        e.now,
    );

    assert!(verify_assignment_approval_proof(&rec, std::slice::from_ref(&e.maint_id), e.now).is_err());

    let payload = assignment_approval_payload(&rec).expect("payload");
    let sig_pem = sign_sshsig(&e.maint_priv, SSHSIG_NAMESPACE_APPROVAL, &payload).expect("sign");
    rec.authorization_proof = String::from_utf8(sig_pem).unwrap();
    verify_assignment_approval_proof(&rec, std::slice::from_ref(&e.maint_id), e.now)
        .expect("valid SSHSIG AuthorizationProof");

    let mut rev_maint = e.maint_id.clone();
    rev_maint.revoked = true;
    assert!(verify_assignment_approval_proof(&rec, &[e.maint_id, rev_maint], e.now).is_err());
}

#[test]
fn p1_r4_publisher_rejects_already_consumed_waiver_pre_publish() {
    let e = TestEnv::new();
    let base = commit_files(&e.repo_dir, "base", &[("p.go", "package p\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("p.go", "package p\n// v2\n")]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);

    let tmp = TempDir::new().unwrap();
    let b_store = Arc::new(BindingStore::open(tmp.path().join("b-p1r4.json")).unwrap());
    b_store.mark_waiver_consumed("waiver-once").unwrap();
    let pub_ = Publisher::new(
        Some(Arc::new(SessionGitPlumbing::new(&e.repo_dir))),
        Some(b_store),
        e.pol.trust_epoch,
    );
    let view = e.make_view(&base, "");
    let (mut rec, _) =
        e.make_complete_admission_receipt(&base, &cand, view.clone(), &sha256_hex(b"spec"));
    rec.waiver_refs = Some(vec!["waiver-once".to_string()]);
    let rec_digest = sha256_canonical(&rec);
    let (res, err) = pub_.publish_transition(
        TEST_TARGET_REF,
        &rec,
        &rec_digest,
        &view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(
        err.is_some()
            && res.status == GateStatus::PolicyViolation
            && res.reason_code == REASON_WAIVER_ALREADY_CONSUMED
    );
}

#[test]
fn p2_r1_single_key_two_principals_cannot_satisfy_quorum_2() {
    let (_pub, priv_key, pub_line) = generate_ed25519_keypair();
    let allowed = parse_allowed_signers(
        format!(
            "alice@oath.dev role=maintainer {pub_line}\nbob@oath.dev role=maintainer {pub_line}\n"
        )
        .as_bytes(),
    )
    .expect("parse_allowed_signers");
    let mut digest_map = BTreeMap::new();
    digest_map.insert("sha256".to_string(), sha256_hex(b"w"));
    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "w".to_string(),
            digest: digest_map,
        }],
        predicate_type: PREDICATE_TYPE_WAIVER.to_string(),
        predicate: RawValue::from_string(r#"{"ok":true}"#.to_string()).unwrap(),
    };
    let mut env = sign_statement(&stmt, SSHSIG_NAMESPACE_WAIVER, "", &priv_key).unwrap();
    add_statement_signature(&mut env, SSHSIG_NAMESPACE_WAIVER, "", &priv_key).unwrap();
    assert!(verify_envelope_quorum(
        &env,
        SSHSIG_NAMESPACE_WAIVER,
        &allowed,
        &["maintainer"],
        2,
        Utc::now(),
    )
    .is_err());
}

#[test]
fn p2_r2_hard_floor_and_cross_job_codes_stripped_even_when_not_hidden() {
    for rc in [REASON_HARD_FLOOR_VIOLATION, REASON_CROSS_JOB_IMPORT_UNSUPPORTED] {
        let san = sanitize_peer_finding(
            &DiagnosticFinding {
                reason_code: rc.to_string(),
                case_id: "secret-case".to_string(),
                path: ".oath/policy.json".to_string(),
                retryable: false,
                counterexample: "secret".to_string(),
            },
            false,
        );
        assert!(san.case_id.is_empty() && san.path.is_empty() && san.counterexample.is_empty());
    }
}

fn run_cli(args: &[&str]) -> (i32, Vec<u8>, Vec<u8>) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = oath_cli::run(&owned, &mut stdout, &mut stderr);
    (code, stdout, stderr)
}

#[test]
fn live_cli_probes_a_b_c_d3_and_unsigned_assignment_all_blocked() {
    let e = TestEnv::new();

    write_file(&e.repo_dir, "go.mod", b"module example.com/r2\n\ngo 1.21\n");
    write_file(
        &e.repo_dir,
        "calc.go",
        b"package r2\nfunc Add(a, b int) int { return a + b }\n",
    );
    write_file(&e.repo_dir, ".oath/spec-chain/spec.md", b"# Spec v1\n");
    let pol_bytes = serde_json::to_vec(&e.pol).unwrap();
    write_file(&e.repo_dir, ".oath/policy.json", &pol_bytes);
    let allowed_line = format!(
        "{} role=verifier {}\n{} role=maintainer {}\n",
        e.verifier_id.principal, e.verifier_line, e.maint_id.principal, e.maint_line
    );
    write_file(&e.repo_dir, ".oath/allowed_signers", allowed_line.as_bytes());
    let oracles_bytes = serde_json::to_vec(&vec![OracleControl {
        oracle_id: "oracle-r2".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "wrong".to_string(),
        expected_fail_reason: "wrong".to_string(),
        premises_satisfiable: true,
        ..Default::default()
    }])
    .unwrap();
    write_file(&e.repo_dir, ".oath/oracles.json", &oracles_bytes);
    run_git(&e.repo_dir, &["add", "."]);
    run_git(&e.repo_dir, &["commit", "-m", "base"]);
    let base = run_git(&e.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);

    let tmp = TempDir::new().unwrap();
    let snap_path = tmp.path().join("abs.json");
    fs::write(
        &snap_path,
        serde_json::to_vec(&AssignmentSnapshot {
            snapshot_id: "s1".to_string(),
            authoritative_lookup: true,
            authoritative_absent: true,
            assignments: None,
        })
        .unwrap(),
    )
    .unwrap();
    let inv_path = tmp.path().join("inv.json");
    fs::write(
        &inv_path,
        serde_json::to_vec(&e.default_inventory(&["example.com/r2/TestAdd"])).unwrap(),
    )
    .unwrap();

    let sign_outcome_dir =
        |out: &oath_core::types::VerifierOutcome, m: &oath_core::types::SourceManifest| {
            let pred = serde_json::to_string(out).unwrap();
            let mut digest_map = BTreeMap::new();
            digest_map.insert("sha256".to_string(), m.digest.clone());
            let stmt = InTotoStatement {
                statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
                subject: vec![InTotoSubject {
                    name: "manifest".to_string(),
                    digest: digest_map,
                }],
                predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
                predicate: RawValue::from_string(pred).unwrap(),
            };
            let env = e.sign_statement_dsse(
                &stmt,
                SSHSIG_NAMESPACE_VERIFIER,
                &e.verifier_id,
                &e.verifier_priv,
            );
            let dir = TempDir::new().unwrap();
            fs::write(dir.path().join("o.json"), serde_json::to_vec(&env).unwrap()).unwrap();
            dir
        };

    let repo_str = e.repo_dir.to_string_lossy().into_owned();
    let inv_str = inv_path.to_string_lossy().into_owned();
    let snap_str = snap_path.to_string_lossy().into_owned();

    // NEW-PROBE-A (P0-R1)
    let cand_a = commit_files(
        &e.repo_dir,
        "candA",
        &[(
            "calc.go",
            "package r2\nfunc Add(a, b int) int { return a + b + 0 }\n",
        )],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let m_a = e.make_manifest(&cand_a);
    let spec_a = compute_spec_digest_from_manifest(&e.pol, Some(&m_a));
    let mut out_a = e.make_impl_outcome(
        "run-probe-a",
        &cand_a,
        Some(&m_a),
        &spec_a,
        e.passing_obs(&["example.com/r2/TestAdd"]),
    );
    out_a.implementation.as_mut().unwrap().expected_scope = Some(vec![
        "example.com/r2/TestAdd".to_string(),
        "example.com/r2/TestMissing".to_string(),
        "example.com/r2/part2".to_string(),
    ]);
    let dir_a = sign_outcome_dir(&out_a, &m_a);
    let dir_a_str = dir_a.path().to_string_lossy().into_owned();
    let (code, stdout, _) = run_cli(&[
        "gate", "--json", "--mode", "B2", "--repo", &repo_str, "--ref", TEST_TARGET_REF,
        "--base", &base, "--candidate", &cand_a, "--inventory", &inv_str,
        "--assignments", &snap_str, "--outcomes-dir", &dir_a_str,
    ]);
    assert_ne!(
        code,
        ExitCode::Success.as_i32(),
        "NEW-PROBE-A REGRESSION (P0-R1): stdout={}",
        String::from_utf8_lossy(&stdout)
    );

    // NEW-PROBE-B (P0-R2)
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    write_file(&e.repo_dir, ".oath/spec-chain/weak.json", br#"{"weak":true}"#);
    fs::remove_file(e.repo_dir.join(".oath/policy.json")).unwrap();
    std::os::unix::fs::symlink("spec-chain/weak.json", e.repo_dir.join(".oath/policy.json"))
        .unwrap();
    run_git(
        &e.repo_dir,
        &["add", ".oath/spec-chain/weak.json", ".oath/policy.json"],
    );
    run_git(&e.repo_dir, &["commit", "-m", "symlink policy"]);
    let cand_b = run_git(&e.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let (code, stdout, _) = run_cli(&[
        "gate", "--json", "--mode", "B2", "--repo", &repo_str, "--ref", TEST_TARGET_REF,
        "--base", &base, "--candidate", &cand_b, "--inventory", &inv_str,
        "--assignments", &snap_str,
    ]);
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "NEW-PROBE-B REGRESSION (P0-R2): stdout={}",
        String::from_utf8_lossy(&stdout)
    );

    // NEW-PROBE-C (P0-R2)
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    run_git(&e.repo_dir, &["rm", ".oath/policy.json"]);
    run_git(&e.repo_dir, &["commit", "-m", "delete policy"]);
    let cand_c = run_git(&e.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let (code, stdout, _) = run_cli(&[
        "gate", "--json", "--mode", "B2", "--repo", &repo_str, "--ref", TEST_TARGET_REF,
        "--base", &base, "--candidate", &cand_c, "--inventory", &inv_str,
        "--assignments", &snap_str,
    ]);
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "NEW-PROBE-C REGRESSION (P0-R2): stdout={}",
        String::from_utf8_lossy(&stdout)
    );

    // NEW-PROBE-D3 (P0-R3)
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    run_git(&e.repo_dir, &["rm", ".oath/oracles.json"]);
    run_git(&e.repo_dir, &["commit", "-m", "base without oracles"]);
    let base_no_oracle = run_git(&e.repo_dir, &["rev-parse", "HEAD"]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base_no_oracle]);
    let oracles_str = String::from_utf8(oracles_bytes).unwrap();
    let cand_d = commit_files(
        &e.repo_dir,
        "cand with fake oracles",
        &[("cand_fake_oracles.json", &oracles_str)],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base_no_oracle]);
    let sym_oracles = tmp.path().join("sym_oracles.json");
    std::os::unix::fs::symlink(e.repo_dir.join("cand_fake_oracles.json"), &sym_oracles).unwrap();
    let sym_oracles_str = sym_oracles.to_string_lossy().into_owned();
    let m_d = e.make_manifest(&cand_d);
    let spec_d = compute_spec_digest_from_manifest(&e.pol, Some(&m_d));
    let out_d = e.make_impl_outcome(
        "run-probe-d",
        &cand_d,
        Some(&m_d),
        &spec_d,
        e.passing_obs(&["example.com/r2/TestAdd"]),
    );
    let dir_d = sign_outcome_dir(&out_d, &m_d);
    let dir_d_str = dir_d.path().to_string_lossy().into_owned();
    let (code, stdout, _) = run_cli(&[
        "gate", "--json", "--mode", "B2", "--repo", &repo_str, "--ref", TEST_TARGET_REF,
        "--base", &base_no_oracle, "--candidate", &cand_d, "--inventory", &inv_str,
        "--assignments", &snap_str, "--outcomes-dir", &dir_d_str, "--oracles", &sym_oracles_str,
    ]);
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "NEW-PROBE-D3 REGRESSION (P0-R3): stdout={}",
        String::from_utf8_lossy(&stdout)
    );

    // P1-R3 LIVE: Unverified string AuthorizationProof in B2 --assignments rejected (exit 5).
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let cand_spec = commit_files(
        &e.repo_dir,
        "spec v2",
        &[(".oath/spec-chain/spec.md", "# Spec v2\n")],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let m_base = e.make_manifest(&base);
    let m_spec = e.make_manifest(&cand_spec);
    let parent_sp = compute_spec_digest_from_manifest(&e.pol, Some(&m_base));
    let new_sp = compute_spec_digest_from_manifest(&e.pol, Some(&m_spec));
    let a_key = AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-r3".to_string(),
    };
    let fake_appr = e.make_approved_assignment(
        a_key,
        ".oath/spec-chain/spec.md",
        Counter(1),
        None,
        "ev-fake",
        &parent_sp,
        &new_sp,
        "unverified-string-proof",
        Utc::now(),
    );
    let fake_snap_path = tmp.path().join("fake-appr.json");
    fs::write(
        &fake_snap_path,
        serde_json::to_vec(&AssignmentSnapshot {
            snapshot_id: "sf".to_string(),
            authoritative_lookup: true,
            authoritative_absent: false,
            assignments: Some(vec![fake_appr]),
        })
        .unwrap(),
    )
    .unwrap();
    let fake_snap_str = fake_snap_path.to_string_lossy().into_owned();
    let out_sp = e.make_impl_outcome(
        "run-probe-sp",
        &cand_spec,
        Some(&m_spec),
        &new_sp,
        e.passing_obs(&["example.com/r2/TestAdd"]),
    );
    let dir_sp = sign_outcome_dir(&out_sp, &m_spec);
    let dir_sp_str = dir_sp.path().to_string_lossy().into_owned();
    let (code, stdout, _) = run_cli(&[
        "gate", "--json", "--mode", "B2", "--repo", &repo_str, "--ref", TEST_TARGET_REF,
        "--base", &base, "--candidate", &cand_spec, "--inventory", &inv_str,
        "--assignments", &fake_snap_str, "--outcomes-dir", &dir_sp_str,
    ]);
    assert_eq!(
        code,
        ExitCode::PolicyViolation.as_i32(),
        "P1-R3 REGRESSION: stdout={}",
        String::from_utf8_lossy(&stdout)
    );
}
