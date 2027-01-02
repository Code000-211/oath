mod contract_phase_helpers;
mod contract_registry;

use chrono::{Duration, TimeZone, Utc};
use contract_phase_helpers::{
    assert_gate_status, default_tier2_props, sha256_bytes, sha256_str, test_platform,
    TEST_PROJECT_ID, TEST_SALT,
};
use oath_core::types::{
    Counter,
    CaseOutcomeStatus, GateStatus, IsolationTier, SSHSIG_NAMESPACE_APPROVAL,
};
use oath_evidence::{
    generate_ed25519_keypair, sign_sshsig, validate_verifier_outcome,
};
use oath_gate::formal::correspondence::{
    verify_correspondence, CorrespondenceRequest, FixtureResult, ModelTheoremRef,
    ReleaseAttestation,
};
use oath_gate::formal::lean::{
    audit, audit_theorem_closures, meets_min_lean_version, AuditSpec, ChallengeAuth,
    ComparatorEvidence, DeclGraph, DeclNode, LeanCheckerEvidence, LeanPolicy,
    MIN_LEAN_VERSION, SCHEMA_VERSION_AUDIT_SPEC,
};
use oath_gate::formal::sampled::{
    check_reclassification, SamplePlan, SampleRun, SampleStore, SCHEMA_VERSION_SAMPLE_PLAN,
};
use oath_gate::formal::smt::{
    bool_val, evaluate_sat_model, int_val, verify_bounded, verify_unsat, BoundedEvidence,
    UNSATProofEvidence, Value, VerusAudit, CHECKER_CARCARA, CHECKER_ETHOS, PROOF_FORMAT_ALETHE,
    PROOF_FORMAT_CPC, PROOF_FORMAT_NONE, SOLVER_BITWUZLA, SOLVER_CVC5, SOLVER_VERUS, SOLVER_Z3,
};
use oath_runner::adapter::junit::{
    parse_xml, ParseOptions as JUnitParseOptions, DIALECT_CTEST, DIALECT_GTEST,
    DIALECT_STANDARD_V1,
};
use oath_runner::adapter::nextest::{
    parse_stream, validate_invocation as validate_nextest_invocation, NextestConfig,
    ParseOptions as NextestParseOptions, PINNED_FORMAT_VERSION,
};
use oath_runner::adapter::pytest::{
    parse_report, validate_invocation as validate_pytest_invocation, ParseOptions as PytestParseOptions,
    PytestConfig,
};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

// R09: Pre-run seed & draw-rule lock, weakened MinSamples/MinBound blocked,
// persistent failure survives new seed/resharding, check_reclassification forbids
// auto-reclassifying enumerated obligations as samples.
#[test]
fn test_r09_sampled_generator_lock_and_persistence() {
    let dir = TempDir::new().expect("tempdir");
    let store_path = dir.path().join("sampled_store.json");
    let store = SampleStore::open(Some(&store_path)).expect("SampleStore::open");

    let eff_digest = sha256_str("gen-inputs-v1");
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();

    // 1. Pre-run seed & draw-rule lock BEFORE launch.
    let plan = store
        .lock_plan_before_launch(SamplePlan {
            schema_version: SCHEMA_VERSION_SAMPLE_PLAN.to_string(),
            plan_id: "plan-prop-1".to_string(),
            generator_id: "gen.sort_perm".to_string(),
            generator_version: "1.2.0".to_string(),
            distribution: "uniform_int_lists".to_string(),
            domain: "len<=64,int64".to_string(),
            min_samples: Counter(500),
            min_bound: Counter(64),
            seed_policy: "fixed".to_string(),
            locked_seed: "0xdeadbeef".to_string(),
            draw_rule: "sha256-ctr-v1".to_string(),
            effective_inputs_digest: eff_digest.clone(),
            locked_at: now,
            ..Default::default()
        })
        .expect("lock_plan_before_launch");
    assert!(!plan.plan_digest.is_empty(), "expected computed plan_digest");

    // Recording against an unlocked plan MUST fail.
    let (_, err) = store.record_run(
        "plan-unlocked",
        SampleRun {
            run_id: "run-unauth".to_string(),
            shard_id: "s0".to_string(),
            seed: "0xdeadbeef".to_string(),
            actual_samples: Counter(500),
            actual_bound: Counter(64),
            passed: true,
            executed_at: Some(now),
            ..Default::default()
        },
    );
    assert!(err.is_some(), "expected unlocked run to be rejected");

    // 2. Weakened min_samples or min_bound MUST be blocked.
    let (_, err) = store.record_run(
        &plan.plan_id,
        SampleRun {
            run_id: "run-weak-samples".to_string(),
            shard_id: "s0".to_string(),
            seed: "0xdeadbeef".to_string(),
            actual_samples: Counter(499),
            actual_bound: Counter(64),
            effective_inputs_digest: eff_digest.clone(),
            passed: true,
            executed_at: Some(now),
            ..Default::default()
        },
    );
    assert!(err.is_some(), "expected weakened min_samples (499 < 500) blocked");

    let (_, err) = store.record_run(
        &plan.plan_id,
        SampleRun {
            run_id: "run-weak-bound".to_string(),
            shard_id: "s0".to_string(),
            seed: "0xdeadbeef".to_string(),
            actual_samples: Counter(500),
            actual_bound: Counter(32),
            effective_inputs_digest: eff_digest.clone(),
            passed: true,
            executed_at: Some(now),
            ..Default::default()
        },
    );
    assert!(err.is_some(), "expected weakened min_bound (32 < 64) blocked");

    // 3. Record a real failure (even on a rejected candidate) and verify it persists
    // across a fresh seed and resharding on the same (generator_id, effective_inputs_digest).
    let draws: Vec<String> = (0..500)
        .map(|i| {
            let c1 = (b'a' + (i % 26) as u8) as char;
            let c2 = (b'0' + (i % 10) as u8) as char;
            sha256_str(&format!("draw-{c1}-{c2}"))[..12].to_string()
        })
        .collect();
    let (fail_out, fail_err) = store.record_run(
        &plan.plan_id,
        SampleRun {
            run_id: "run-fail-1".to_string(),
            shard_id: "shard-a".to_string(),
            seed: "0xdeadbeef".to_string(),
            draws,
            actual_samples: Counter(500),
            actual_bound: Counter(64),
            effective_inputs_digest: eff_digest.clone(),
            candidate_commit: "1111111111111111111111111111111111111111".to_string(),
            candidate_rejected: true,
            passed: false,
            counterexample: "[3, 1, 2, 1] -> [1, 2, 3]".to_string(),
            failure_reason: "duplicate dropped".to_string(),
            executed_at: Some(now + Duration::minutes(1)),
            ..Default::default()
        },
    );
    assert!(fail_err.is_some(), "expected StatusFailed error on failing sampled run");
    assert!(!fail_out.accepted);
    assert!(
        fail_out
            .recorded_failure
            .as_ref()
            .is_some_and(|f| f.candidate_rejected),
        "expected persisted rejected-candidate failure record, got {fail_out:?}"
    );

    // New plan with a fresh seed and different shard MUST still be blocked by prior failure.
    let plan2 = store
        .lock_plan_before_launch(SamplePlan {
            schema_version: SCHEMA_VERSION_SAMPLE_PLAN.to_string(),
            plan_id: "plan-prop-2".to_string(),
            generator_id: "gen.sort_perm".to_string(),
            generator_version: "1.2.0".to_string(),
            distribution: "uniform_int_lists".to_string(),
            domain: "len<=64,int64".to_string(),
            min_samples: Counter(500),
            min_bound: Counter(64),
            seed_policy: "fixed".to_string(),
            locked_seed: "0xcafebabe".to_string(),
            draw_rule: "sha256-ctr-v1".to_string(),
            effective_inputs_digest: eff_digest.clone(),
            locked_at: now + Duration::minutes(2),
            ..Default::default()
        })
        .expect("lock_plan_before_launch plan2");
    let (pass_after_fail, err) = store.record_run(
        &plan2.plan_id,
        SampleRun {
            run_id: "run-new-seed-reshard".to_string(),
            shard_id: "shard-z-resharded".to_string(),
            seed: "0xcafebabe".to_string(),
            actual_samples: Counter(500),
            actual_bound: Counter(64),
            effective_inputs_digest: eff_digest.clone(),
            passed: true,
            executed_at: Some(now + Duration::minutes(3)),
            ..Default::default()
        },
    );
    assert!(err.is_some(), "expected StatusFailed when blocked by prior failure");
    assert!(
        !pass_after_fail.accepted && pass_after_fail.blocked_by_prior_failure,
        "new seed/reshard must NOT erase prior failure, got {pass_after_fail:?}"
    );

    // Reload from disk to verify durable flock persistence.
    let reloaded = SampleStore::open(Some(&store_path)).expect("reload SampleStore");
    assert_eq!(
        reloaded.failures_for("gen.sort_perm", &eff_digest).len(),
        1,
        "expected 1 persisted failure across reload"
    );

    // Cross-plan weakening (new plan ID lowering min_samples) MUST be blocked.
    assert!(
        store
            .lock_plan_before_launch(SamplePlan {
                schema_version: SCHEMA_VERSION_SAMPLE_PLAN.to_string(),
                plan_id: "plan-prop-weak-floor".to_string(),
                generator_id: "gen.sort_perm".to_string(),
                generator_version: "1.2.0".to_string(),
                distribution: "uniform_int_lists".to_string(),
                domain: "len<=64,int64".to_string(),
                min_samples: Counter(100),
                min_bound: Counter(64),
                seed_policy: "fixed".to_string(),
                locked_seed: "0x11111111".to_string(),
                draw_rule: "sha256-ctr-v1".to_string(),
                effective_inputs_digest: eff_digest.clone(),
                locked_at: now + Duration::minutes(4),
                ..Default::default()
            })
            .is_err(),
        "expected cross-plan weakened min_samples floor to be blocked"
    );

    // Symlink path rejected.
    let sym_path = dir.path().join("sym_store.json");
    symlink(&store_path, &sym_path).expect("symlink");
    assert!(
        SampleStore::open(Some(&sym_path)).is_err(),
        "expected symlinked SampleStore path to be rejected"
    );

    // 4. check_reclassification forbids auto-reclassifying enumerated obligations as samples.
    assert!(
        check_reclassification(
            &["INV-001".to_string(), "INV-002".to_string()],
            &["INV-002".to_string(), "PROP-009".to_string()]
        )
        .is_err(),
        "expected overlapping enumerated->sampled reclassification to be rejected"
    );
    check_reclassification(&["INV-001".to_string()], &["PROP-009".to_string()])
        .expect("disjoint enumerated/sampled IDs should pass");

    contract_registry::record_scenario(
        "R09",
        "pre-run seed/draw-rule lock, weakened sample/bound rejection, persistent failure surviving new seed/reshard, durable reload, and check_reclassification guard verified",
    );
}

// R22: JUnit adapter — CTest disabled/notrun never pass, GTest status=notrun
// result=suppressed WITHOUT <skipped> never passes, unknown dialect fails closed,
// DTD/XXE rejected.
#[test]
fn test_r22_junit_adapter_dialects_and_xxe() {
    let plat = test_platform();

    // 1. Unknown / empty dialect fails closed with policy_violation.
    for bad in ["", "junit-mystery", "surefire-unknown"] {
        let (_, res) = parse_xml(
            Cursor::new(r#"<testsuite name="s"><testcase name="t"/></testsuite>"#),
            &JUnitParseOptions {
                dialect: bad.to_string(),
                platform: plat.clone(),
                purpose: "unit".to_string(),
                independent_observer: true,
                ..Default::default()
            },
        );
        let err = res.expect_err("expected unknown dialect to fail closed");
        assert_gate_status(&err, GateStatus::PolicyViolation, None);
    }

    // 2. CTest disabled & notrun never pass.
    let ctest_xml = r#"<testsuite name="ctest_suite" tests="3">
        <testcase name="ok_case" status="run"/>
        <testcase name="disabled_case" status="disabled"/>
        <testcase name="notrun_case" status="notrun"/>
    </testsuite>"#;
    let (c_res, c_err) = parse_xml(
        Cursor::new(ctest_xml),
        &JUnitParseOptions {
            dialect: DIALECT_CTEST.to_string(),
            platform: plat.clone(),
            purpose: "unit".to_string(),
            independent_observer: true,
            ..Default::default()
        },
    );
    c_err.expect("parse_xml CTest");
    let mut found_ctest_non_pass = 0usize;
    for oc in &c_res.observed_cases {
        if oc.leaf == "disabled_case" || oc.leaf == "notrun_case" {
            found_ctest_non_pass += 1;
            assert_ne!(oc.status, CaseOutcomeStatus::Pass, "CTest {} must never pass", oc.leaf);
            if oc.leaf == "disabled_case" {
                assert_eq!(oc.status, CaseOutcomeStatus::Skip, "CTest disabled_case expected Skip");
            }
            if oc.leaf == "notrun_case" {
                assert!(
                    matches!(
                        oc.status,
                        CaseOutcomeStatus::Incomplete | CaseOutcomeStatus::Skip | CaseOutcomeStatus::Missing
                    ),
                    "CTest notrun_case unexpected status {:?}",
                    oc.status
                );
            }
        }
    }
    assert_eq!(found_ctest_non_pass, 2, "expected 2 CTest non-pass cases");
    assert!(
        !c_res.disabled_cases.is_empty() && !c_res.not_run_cases.is_empty(),
        "expected CTest disabled and notrun cases recorded"
    );

    // 2b. Duplicate XML attributes MUST fail closed (P0-12).
    let dup_attr_xml = r#"<testsuite name="ctest_dup" tests="1">
        <testcase name="sneaky" status="disabled" status="run"/>
    </testsuite>"#;
    let (_, dup_err) = parse_xml(
        Cursor::new(dup_attr_xml),
        &JUnitParseOptions {
            dialect: DIALECT_CTEST.to_string(),
            platform: plat.clone(),
            purpose: "unit".to_string(),
            independent_observer: true,
            ..Default::default()
        },
    );
    assert!(
        dup_err.is_err(),
        "expected duplicate XML attributes to fail closed"
    );

    // 3. GoogleTest status="notrun" result="suppressed" WITHOUT <skipped> tag never passes.
    let gtest_xml = r#"<testsuites name="AllTests" tests="2">
        <testsuite name="SortTest" tests="2">
            <testcase name="Works" status="run" result="completed" classname="SortTest"/>
            <testcase name="DISABLED_Hidden" status="notrun" result="suppressed" classname="SortTest"/>
        </testsuite>
    </testsuites>"#;
    let (g_res, g_err) = parse_xml(
        Cursor::new(gtest_xml),
        &JUnitParseOptions {
            dialect: DIALECT_GTEST.to_string(),
            platform: plat.clone(),
            purpose: "unit".to_string(),
            independent_observer: true,
            ..Default::default()
        },
    );
    g_err.expect("parse_xml GTest");
    let mut found_suppressed = false;
    for oc in &g_res.observed_cases {
        if oc.id.contains("DISABLED_Hidden") || oc.leaf.contains("DISABLED_Hidden") {
            found_suppressed = true;
            assert_ne!(
                oc.status,
                CaseOutcomeStatus::Pass,
                "GTest suppressed case without <skipped> must NEVER pass"
            );
        }
    }
    assert!(
        found_suppressed && !g_res.suppressed_cases.is_empty(),
        "expected GTest suppressed case tracked"
    );

    // 4. DTD / XXE MUST be rejected.
    let xxe_xml = r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<testsuite name="evil"><testcase name="&xxe;"/></testsuite>"#;
    let (_, xxe_err) = parse_xml(
        Cursor::new(xxe_xml),
        &JUnitParseOptions {
            dialect: DIALECT_STANDARD_V1.to_string(),
            platform: plat.clone(),
            purpose: "unit".to_string(),
            independent_observer: true,
            ..Default::default()
        },
    );
    assert!(xxe_err.is_err(), "expected DTD/XXE payload to be rejected");

    // 5. Zero-case suite fails stream validity.
    let (empty_res, empty_err) = parse_xml(
        Cursor::new(r#"<testsuite name="empty" tests="0"></testsuite>"#),
        &JUnitParseOptions {
            dialect: DIALECT_STANDARD_V1.to_string(),
            platform: plat,
            purpose: "unit".to_string(),
            independent_observer: true,
            ..Default::default()
        },
    );
    if empty_err.is_ok() {
        assert!(
            empty_res.zero_case_suite || !empty_res.stream_valid,
            "expected zero-case suite flagged, got {empty_res:?}"
        );
    }

    contract_registry::record_scenario(
        "R22",
        "CTest disabled/notrun (verified by oc.leaf with foundCount==2) and GTest suppressed (no <skipped>) never pass, duplicate XML attributes fail closed, unknown dialect fails closed with policy_violation, DTD/XXE rejected",
    );
}

// R23: Nextest (--retries 0 --no-fail-fast --ignore-default-filter, libtest-json-plus 0.1)
// and Pytest (--noconftest -o addopts="", plugin/shim isolation, xfail/xpass/skip rejection).
#[test]
fn test_r23_nextest_and_pytest_adapters() {
    let plat = test_platform();

    // --- Nextest ---
    let n_cfg = NextestConfig {
        nextest_version: "cargo-nextest 0.9.85 (sha 2026-01-01)".to_string(),
        format_version: PINNED_FORMAT_VERSION.to_string(),
        protected_config_path: "/protected/nextest.toml".to_string(),
        require_protected_config: true,
        approved_profiles: vec!["ci".to_string()],
        expected_partitions: vec!["count:1/2".to_string()],
        ..Default::default()
    };
    let s = |xs: &[&str]| xs.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
    let valid_nextest = s(&[
        "run",
        "--retries",
        "0",
        "--no-fail-fast",
        "--ignore-default-filter",
        "--profile",
        "ci",
        "--config-file",
        "/protected/nextest.toml",
        "--partition",
        "count:1/2",
        "--message-format",
        "libtest-json-plus",
    ]);
    validate_nextest_invocation(&valid_nextest, &n_cfg).expect("valid nextest invocation");

    for (name, args) in [
        (
            "missing_ignore_default_filter",
            s(&[
                "run", "--retries", "0", "--no-fail-fast", "-E", "all()",
                "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
            ]),
        ),
        (
            "hidden_retries",
            s(&[
                "run", "--retries", "2", "--no-fail-fast", "--ignore-default-filter",
                "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
            ]),
        ),
        (
            "missing_no_fail_fast",
            s(&[
                "run", "--retries", "0", "--ignore-default-filter",
                "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
            ]),
        ),
        (
            "last_wins_retries",
            s(&[
                "run", "--retries", "1", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
                "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
            ]),
        ),
    ] {
        assert!(
            validate_nextest_invocation(&args, &n_cfg).is_err(),
            "nextest case {name} should have been rejected"
        );
    }
    let mut bad_fmt_cfg = n_cfg.clone();
    bad_fmt_cfg.format_version = "0.2".to_string();
    assert!(
        validate_nextest_invocation(&valid_nextest, &bad_fmt_cfg).is_err(),
        "expected unpinned libtest-json-plus format 0.2 rejected"
    );

    // Clean nextest stream passes; duplicate key and missing format_version rejected.
    let clean_stream = [
        r#"{"type":"suite","event":"started","test_count":1,"format_version":"0.1","partition":"count:1/2","nextest":{"crate":"demo","test_binary":"demo_bin","kind":"lib"}}"#,
        r#"{"type":"test","event":"started","name":"demo::t_ok"}"#,
        r#"{"type":"test","event":"ok","name":"demo::t_ok","exec_time":0.01}"#,
        r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}"#,
    ]
    .join("\n")
        + "\n";
    let (n_res, n_err) = parse_stream(
        Cursor::new(clean_stream),
        &NextestParseOptions {
            platform: plat.clone(),
            purpose: "unit".to_string(),
            independent_observer: true,
            require_format_version: true,
            expected_partitions: vec!["count:1/2".to_string()],
            ..Default::default()
        },
    );
    n_err.expect("clean nextest stream");
    assert!(
        n_res.stream_valid
            && n_res.observed_cases.len() == 1
            && n_res.observed_cases[0].status == CaseOutcomeStatus::Pass
    );

    let dup_key_stream =
        r#"{"type":"suite","event":"started","format_version":"0.1","format_version":"0.1"}"#.to_string() + "\n";
    let (res, dup_err) = parse_stream(
        Cursor::new(dup_key_stream),
        &NextestParseOptions {
            platform: plat.clone(),
            purpose: "unit".to_string(),
            independent_observer: true,
            require_format_version: true,
            ..Default::default()
        },
    );
    if dup_err.is_ok() {
        assert!(!res.stream_valid, "expected duplicate JSON key in nextest stream to fail");
    }

    let missing_fmt_stream = [
        r#"{"type":"suite","event":"started","test_count":1,"partition":"count:1/2","nextest":{"crate":"demo","test_binary":"demo_bin","kind":"lib"}}"#,
        r#"{"type":"test","event":"started","name":"demo::t_ok"}"#,
        r#"{"type":"test","event":"ok","name":"demo::t_ok","exec_time":0.01}"#,
        r#"{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}"#,
    ]
    .join("\n")
        + "\n";
    let (res, mf_err) = parse_stream(
        Cursor::new(missing_fmt_stream),
        &NextestParseOptions {
            platform: plat.clone(),
            purpose: "unit".to_string(),
            independent_observer: true,
            expected_partitions: vec!["count:1/2".to_string()],
            ..Default::default()
        },
    );
    if mf_err.is_ok() {
        assert!(!res.stream_valid, "expected missing format_version to fail closed by default");
    }

    // Unapproved CLI flag & missing --message-format rejected (P0-13).
    assert!(validate_nextest_invocation(
        &s(&[
            "run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
            "--profile", "ci", "--config-file", "/protected/nextest.toml",
            "--partition", "count:1/2", "--unknown-evil-flag",
        ]),
        &n_cfg
    )
    .is_err());
    assert!(validate_nextest_invocation(
        &s(&[
            "run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
            "--profile", "ci", "--config-file", "/protected/nextest.toml",
            "--partition", "count:1/2",
        ]),
        &n_cfg
    )
    .is_err());

    // --- Pytest ---
    let mut env_ok = BTreeMap::new();
    env_ok.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(), "1".to_string());
    let p_cfg = PytestConfig {
        independent_acceptance: true,
        allowed_plugins: vec!["json-report".to_string()],
        protected_config_path: "/protected/pytest.ini".to_string(),
        require_protected_config: true,
        protected_import_paths: vec!["/protected/tests".to_string()],
        env: env_ok.clone(),
        candidate_files: vec!["src/app.py".to_string()],
    };
    let valid_pytest = s(&[
        "--noconftest",
        "-o",
        r#"addopts="""#,
        "-p",
        "json-report",
        "-c",
        "/protected/pytest.ini",
        "--rootdir",
        "/protected/tests",
    ]);
    validate_pytest_invocation(&valid_pytest, &p_cfg).expect("valid pytest independent acceptance");

    assert!(validate_pytest_invocation(
        &s(&["-o", r#"addopts="""#, "-c", "/protected/pytest.ini"]),
        &p_cfg
    )
    .is_err());
    assert!(validate_pytest_invocation(
        &s(&["--noconftest", "-c", "/protected/pytest.ini"]),
        &p_cfg
    )
    .is_err());

    let mut bad_env = p_cfg.clone();
    bad_env.env.insert("PYTEST_PLUGINS".to_string(), "evil_autoload".to_string());
    assert!(validate_pytest_invocation(&valid_pytest, &bad_env).is_err());

    let mut no_disable = p_cfg.clone();
    no_disable.env.clear();
    assert!(validate_pytest_invocation(&valid_pytest, &no_disable).is_err());

    let mut zero_disable = p_cfg.clone();
    zero_disable.env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(), "0".to_string());
    assert!(validate_pytest_invocation(&valid_pytest, &zero_disable).is_err());

    assert!(validate_pytest_invocation(
        &s(&[
            "--noconftest", "-o", "addopts=-v", "-p", "json-report",
            "-c", "/protected/pytest.ini", "--rootdir", "/protected/tests",
        ]),
        &p_cfg
    )
    .is_err());

    let mut bad_shim = p_cfg;
    bad_shim.candidate_files = vec!["tests/conftest.py".to_string()];
    assert!(validate_pytest_invocation(&valid_pytest, &bad_shim).is_err());

    // Isolated project-fixture run allows project conftest.py.
    let proj_cfg = PytestConfig {
        independent_acceptance: false,
        candidate_files: vec!["tests/conftest.py".to_string()],
        ..Default::default()
    };
    validate_pytest_invocation(&s(&["tests/"]), &proj_cfg).expect("isolated project pytest run");

    // Pytest report: xfail, xpass, skip never count as pass; teardown failure overrides call pass.
    let py_report = r#"{
        "exitcode": 1,
        "summary": {"passed": 1, "failed": 1, "skipped": 1, "xfailed": 1, "xpassed": 1, "total": 5, "collected": 5},
        "tests": [
            {"nodeid": "tests/t.py::ok", "outcome": "passed", "setup": {"outcome": "passed"}, "call": {"outcome": "passed"}, "teardown": {"outcome": "passed"}},
            {"nodeid": "tests/t.py::td_fail", "outcome": "passed", "setup": {"outcome": "passed"}, "call": {"outcome": "passed"}, "teardown": {"outcome": "failed"}},
            {"nodeid": "tests/t.py::sk", "outcome": "skipped", "setup": {"outcome": "skipped"}},
            {"nodeid": "tests/t.py::xf", "outcome": "xfailed", "call": {"outcome": "skipped", "wasxfail": "known"}},
            {"nodeid": "tests/t.py::xp", "outcome": "xpassed", "call": {"outcome": "passed", "wasxfail": "unexpected"}}
        ]
    }"#;
    let (p_res, p_err) = parse_report(
        Cursor::new(py_report),
        &PytestParseOptions {
            platform: plat,
            purpose: "acceptance".to_string(),
            independent_observer: true,
            ..Default::default()
        },
    );
    p_err.expect("pytest parse_report");
    for oc in &p_res.observed_cases {
        match oc.id.as_str() {
            "tests/t.py::ok" => assert_eq!(oc.status, CaseOutcomeStatus::Pass),
            "tests/t.py::td_fail"
            | "tests/t.py::sk"
            | "tests/t.py::xf"
            | "tests/t.py::xp" => assert_ne!(
                oc.status,
                CaseOutcomeStatus::Pass,
                "pytest {} must NEVER pass",
                oc.id
            ),
            _ => {}
        }
    }

    contract_registry::record_scenario(
        "R23",
        "nextest enforces --retries 0/--no-fail-fast/--ignore-default-filter and pinned libtest-json-plus 0.1; pytest isolates project vs independent acceptance and blocks conftest.py/PYTEST_PLUGINS/xfail/xpass/skip/teardown failure",
    );
}

// R28: Lean 4.37+ (no Lean.trustCompiler reliance), personal SSHSIG challenge auth,
// theorem-closure scoping rejecting sorryAx/custom axiom/native_decide/bv_decide/@[extern]
// inside closure while allowing unrelated CLI driver outside closure, incomplete replay rejected.
#[test]
fn test_r28_lean437_closure_and_sshsig_challenge() {
    assert!(meets_min_lean_version("4.37.0", MIN_LEAN_VERSION).unwrap_or(false));
    assert!(!meets_min_lean_version("4.34.9", MIN_LEAN_VERSION).unwrap_or(true));

    let challenge_bytes = b"theorem safe_sort : forall xs, Perm (sort xs) xs".to_vec();
    let challenge_digest = sha256_bytes(&challenge_bytes);
    let spec_digest = sha256_str("lean-spec-v1");
    let proof_env = b"lean-proof-env-4.37.0".to_vec();
    let transcript = b"leanchecker: OK".to_vec();

    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let allowed = format!("alice@example.com role=maintainer {pub_line}\n").into_bytes();
    let sig_pem = sign_sshsig(
        &priv_key,
        SSHSIG_NAMESPACE_APPROVAL,
        challenge_digest.as_bytes(),
    )
    .expect("sign_sshsig");
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();

    let make_spec = |graph: DeclGraph, checker_complete: bool| AuditSpec {
        schema_version: SCHEMA_VERSION_AUDIT_SPEC.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        statement_id: "thm.safe_sort".to_string(),
        spec_digest: spec_digest.clone(),
        challenge_digest: challenge_digest.clone(),
        toolchain_version: "4.37.0".to_string(),
        pinned_imports: vec!["Init".to_string(), "Std.Data.List.Perm".to_string()],
        target_theorems: vec!["SpecOracle.safe_sort".to_string()],
        target_digest: challenge_digest.clone(),
        domain_digest: sha256_str("domain"),
        qualification_digest: sha256_str("qual"),
        proof_env_digest: sha256_bytes(&proof_env),
        proof_env_bytes: proof_env.clone(),
        policy: LeanPolicy {
            min_toolchain_version: MIN_LEAN_VERSION.to_string(),
            require_personal_sig: true,
            ..Default::default()
        },
        challenge_auth: ChallengeAuth {
            challenge_bytes: challenge_bytes.clone(),
            signature_pem: sig_pem.clone(),
            namespace: SSHSIG_NAMESPACE_APPROVAL.to_string(),
            allowed_signers_raw: allowed.clone(),
            now: Some(now),
            ..Default::default()
        },
        lean_checker: LeanCheckerEvidence {
            ran: true,
            passed: true,
            exit_code: 0,
            complete: checker_complete,
            binary_digest: sha256_str("leanchecker"),
            environment_digest: sha256_str("env"),
            transcript_bytes: transcript.clone(),
            transcript_digest: sha256_bytes(&transcript),
        },
        comparator: ComparatorEvidence {
            tool: "lean4export".to_string(),
            ran: true,
            passed: true,
            signature_matched: true,
            spec_digest: spec_digest.clone(),
            challenge_digest: challenge_digest.clone(),
            tool_digest: sha256_str("lean4export"),
            transcript_digest: sha256_str("cmp"),
        },
        graph,
        salt: TEST_SALT.to_string(),
        observable_inputs_digest: sha256_str("obs"),
        policy_digest: sha256_str("pol"),
        obligation_revision: "rev-1".to_string(),
        run_id: "run-lean-r28".to_string(),
        shard_id: "0".to_string(),
        verifier_id: "oath-lean-auditor".to_string(),
        verifier_binary_digest: sha256_str("vbin"),
        invocation_digest: sha256_str("inv"),
        environment_digest: sha256_str("env"),
        platform: test_platform(),
        profile: "formal-design".to_string(),
        purpose: "lean_design_proof".to_string(),
        group: "formal".to_string(),
        trust_epoch: Counter(1),
        trust_domain: "verifier".to_string(),
        actual_isolation_tier: IsolationTier::Tier2,
        actual_isolation_props: default_tier2_props(),
    };

    // Clean theorem closure with unrelated CLI driver using @[extern]/partial/IO passes!
    let mut clean_decls = BTreeMap::new();
    clean_decls.insert(
        "SpecOracle.safe_sort".to_string(),
        DeclNode {
            name: "SpecOracle.safe_sort".to_string(),
            kind: "theorem".to_string(),
            dependencies: vec!["SpecOracle.sort".to_string()],
            axioms: vec!["propext".to_string(), "Quot.sound".to_string()],
            ..Default::default()
        },
    );
    clean_decls.insert(
        "SpecOracle.sort".to_string(),
        DeclNode {
            name: "SpecOracle.sort".to_string(),
            kind: "def".to_string(),
            ..Default::default()
        },
    );
    clean_decls.insert(
        "SpecOracle.main".to_string(),
        DeclNode {
            name: "SpecOracle.main".to_string(),
            kind: "def".to_string(),
            attributes: vec![r#"@[extern "c_cli"]"#.to_string()],
            is_partial: true,
            uses_io: true,
            executable_role: true,
            ..Default::default()
        },
    );
    let clean_graph = DeclGraph {
        toolchain_version: "4.37.0".to_string(),
        decls: clean_decls,
    };

    let (rep, err) = audit(&make_spec(clean_graph.clone(), true));
    assert!(err.is_none() && rep.passed, "expected clean Lean 4.37 audit pass, got err={err:?} rep={rep:?}");
    let out = rep.outcome.as_ref().expect("expected outcome");
    let raw_out = serde_json::to_vec(out).expect("marshal lean outcome");
    validate_verifier_outcome(&raw_out, &out.salt, &out.observable_inputs_digest)
        .expect("emitted Lean outcome valid");
    let closure_res = rep.closure_result.as_ref().expect("expected closure_result");
    assert_eq!(closure_res.executable_driver_audits.len(), 1);
    assert!(!closure_res.executable_driver_audits[0].disqualifies_theorems);

    // Incomplete leanchecker replay rejected.
    let (inc_rep, inc_err) = audit(&make_spec(clean_graph.clone(), false));
    assert!(inc_err.is_some() && !inc_rep.passed);

    // proof_env_digest mismatch rejected.
    let mut bad_env = make_spec(clean_graph.clone(), true);
    bad_env.proof_env_digest = sha256_str("wrong-proof-env");
    let (env_rep, env_err) = audit(&bad_env);
    assert!(env_err.is_some() && !env_rep.passed);

    // Non-zero lean_checker exit code rejected even if passed==true.
    let mut bad_exit = make_spec(clean_graph, true);
    bad_exit.lean_checker.exit_code = 2;
    let (exit_rep, exit_err) = audit(&bad_exit);
    assert!(exit_err.is_some() && !exit_rep.passed);

    // is_spec_decl declaration in graph passes audit.
    let mut spec_decls = BTreeMap::new();
    spec_decls.insert(
        "SpecOracle.safe_sort".to_string(),
        DeclNode {
            name: "SpecOracle.safe_sort".to_string(),
            kind: "theorem".to_string(),
            dependencies: vec!["SpecOracle.sort".to_string()],
            axioms: vec!["propext".to_string()],
            is_spec_decl: true,
            ..Default::default()
        },
    );
    spec_decls.insert(
        "SpecOracle.sort".to_string(),
        DeclNode {
            name: "SpecOracle.sort".to_string(),
            kind: "def".to_string(),
            is_spec_decl: true,
            ..Default::default()
        },
    );
    let (sd_rep, sd_err) = audit(&make_spec(
        DeclGraph {
            toolchain_version: "4.37.0".to_string(),
            decls: spec_decls,
        },
        true,
    ));
    assert!(sd_err.is_none() && sd_rep.passed);

    // Forbidden constructs INSIDE target theorem closure MUST all be rejected.
    let bad_nodes = [
        (
            "sorryAx",
            DeclNode {
                name: "SpecOracle.bad".to_string(),
                kind: "theorem".to_string(),
                axioms: vec!["sorryAx".to_string()],
                ..Default::default()
            },
        ),
        (
            "custom_axiom",
            DeclNode {
                name: "SpecOracle.bad".to_string(),
                kind: "axiom".to_string(),
                axioms: vec!["MyEvilAxiom".to_string()],
                ..Default::default()
            },
        ),
        (
            "native_decide",
            DeclNode {
                name: "SpecOracle.bad".to_string(),
                kind: "theorem".to_string(),
                uses_native_decide: true,
                ..Default::default()
            },
        ),
        (
            "bv_decide",
            DeclNode {
                name: "SpecOracle.bad".to_string(),
                kind: "theorem".to_string(),
                uses_bv_decide: true,
                ..Default::default()
            },
        ),
        (
            "extern",
            DeclNode {
                name: "SpecOracle.bad".to_string(),
                kind: "def".to_string(),
                attributes: vec![r#"@[extern "evil_ffi"]"#.to_string()],
                ..Default::default()
            },
        ),
        (
            "compound_extern",
            DeclNode {
                name: "SpecOracle.bad".to_string(),
                kind: "def".to_string(),
                attributes: vec![r#"@[inline, extern "c_evil"]"#.to_string()],
                ..Default::default()
            },
        ),
    ];
    for (label, bad) in bad_nodes {
        let mut decls = BTreeMap::new();
        decls.insert(
            "SpecOracle.safe_sort".to_string(),
            DeclNode {
                name: "SpecOracle.safe_sort".to_string(),
                kind: "theorem".to_string(),
                dependencies: vec!["SpecOracle.bad".to_string()],
                ..Default::default()
            },
        );
        decls.insert("SpecOracle.bad".to_string(), bad);
        let g = DeclGraph {
            toolchain_version: "4.37.0".to_string(),
            decls,
        };
        let res = audit_theorem_closures(
            &g,
            &["SpecOracle.safe_sort".to_string()],
            &LeanPolicy {
                min_toolchain_version: MIN_LEAN_VERSION.to_string(),
                ..Default::default()
            },
        );
        if let Ok(r) = res {
            assert!(
                !r.passed && !r.findings.is_empty(),
                "expected {label} inside target closure to be rejected, got {r:?}"
            );
        }
    }

    contract_registry::record_scenario(
        "R28",
        "Lean 4.37+ pin, SSHSIG personal challenge auth, theorem-closure scoping rejecting sorryAx/custom axiom/native_decide/bv_decide/@[extern] while allowing unrelated CLI driver, and incomplete replay rejection verified",
    );
}

// R29: Alethe+Carcara zero-hole replayed, CPC+Ethos correct replayed while rejecting
// incomplete even on exit 0 and --safe-mode, wrong checker rejected, Z3/Verus/Bitwuzla
// unreplayed with Verus broadcasts/assume/admit, pure-Rust SAT evaluator rejecting
// unknown+get-model, insufficient bound rejected.
#[test]
fn test_r29_smt_proof_replay_sat_eval_and_bounds() {
    let make_unsat = |solver: &str, format: &str, checker: &str, output: &str| {
        let orig = b"(assert (and p (not p)))".to_vec();
        let recon = b"(assert (and p (not p)))".to_vec();
        let query = b"(check-sat)".to_vec();
        let proof = b"(step t1 (cl) :rule false)".to_vec();
        let transcript = format!("unsat\n{output}\n").into_bytes();
        UNSATProofEvidence {
            solver: solver.to_string(),
            solver_status: "unsat".to_string(),
            solver_version: "1.5.0".to_string(),
            solver_digest: sha256_str(solver),
            proof_format: format.to_string(),
            proof_bytes: proof.clone(),
            proof_digest: sha256_bytes(&proof),
            checker: checker.to_string(),
            checker_version: "1.0.0".to_string(),
            checker_digest: sha256_str(checker),
            checker_exit_code: 0,
            checker_output: output.to_string(),
            original_formula_bytes: orig.clone(),
            original_formula_digest: sha256_bytes(&orig),
            reconstructed_formula_bytes: recon.clone(),
            reconstructed_formula_digest: sha256_bytes(&recon),
            query_bytes: query.clone(),
            query_digest: sha256_bytes(&query),
            transcript_bytes: transcript.clone(),
            transcript_digest: sha256_bytes(&transcript),
            ..Default::default()
        }
    };

    // Alethe+Carcara zero-hole -> replayed; with hole -> rejected.
    let (res, err) = verify_unsat(&make_unsat(
        SOLVER_CVC5,
        PROOF_FORMAT_ALETHE,
        CHECKER_CARCARA,
        "valid",
    ));
    assert!(err.is_none() && res.replay_status == "replayed");

    let mut with_hole = make_unsat(SOLVER_CVC5, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
    with_hole.hole_count = 1;
    let (res, err) = verify_unsat(&with_hole);
    assert!(err.is_some() && res.replay_status != "replayed");

    // CPC+Ethos correct -> replayed; incomplete (exit 0) and --safe-mode rejected.
    let (res, err) = verify_unsat(&make_unsat(
        SOLVER_CVC5,
        PROOF_FORMAT_CPC,
        CHECKER_ETHOS,
        "correct",
    ));
    assert!(err.is_none() && res.replay_status == "replayed");

    let mut ethos_inc = make_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, "incomplete");
    ethos_inc.checker_exit_code = 0;
    let (res, err) = verify_unsat(&ethos_inc);
    assert!(err.is_some() && res.replay_status != "replayed");

    let mut safe_only = make_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, "correct");
    safe_only.safe_mode_only = true;
    let (res, err) = verify_unsat(&safe_only);
    assert!(err.is_some() && res.replay_status != "replayed");

    // Wrong checker pairing rejected.
    let (res, err) = verify_unsat(&make_unsat(
        SOLVER_CVC5,
        PROOF_FORMAT_CPC,
        CHECKER_CARCARA,
        "valid",
    ));
    assert!(err.is_some() && res.replay_status != "replayed");

    // Trust steps cannot earn replayed even when allow_trust_steps=true.
    let mut trust_denied = make_unsat(SOLVER_CVC5, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
    trust_denied.trust_step_count = 1;
    let (res, err) = verify_unsat(&trust_denied);
    assert!(err.is_some() && res.replay_status != "replayed");

    let mut trust_allowed = make_unsat(SOLVER_CVC5, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
    trust_allowed.trust_step_count = 1;
    trust_allowed.allow_trust_steps = true;
    let (res, _) = verify_unsat(&trust_allowed);
    assert_ne!(res.replay_status, "replayed");

    // Z3/Bitwuzla/Verus without independent proof -> unreplayed; qualified flag cannot spoof.
    let mut spoof_z3 = make_unsat(SOLVER_Z3, PROOF_FORMAT_NONE, "", "");
    spoof_z3.proof_bytes.clear();
    spoof_z3.proof_digest.clear();
    spoof_z3.checker_digest.clear();
    spoof_z3.qualified_independent_proof_path = true;
    let (res, err) = verify_unsat(&spoof_z3);
    assert!(err.is_some() && res.replay_status != "replayed");

    for solver in [SOLVER_Z3, SOLVER_BITWUZLA] {
        let mut ev = make_unsat(solver, PROOF_FORMAT_NONE, "", "");
        ev.proof_bytes.clear();
        ev.proof_digest.clear();
        ev.checker_digest.clear();
        let (res, err) = verify_unsat(&ev);
        assert!(err.is_none() && res.replay_status == "unreplayed");
    }

    let mut verus = make_unsat(SOLVER_VERUS, PROOF_FORMAT_NONE, "", "");
    verus.proof_bytes.clear();
    verus.proof_digest.clear();
    verus.checker_digest.clear();
    verus.verus = Some(VerusAudit {
        broadcast_lemmas: vec!["lemma_bcast".to_string()],
        assumes: vec!["fn_f::assume_1".to_string()],
        admits: vec!["fn_g::admit_1".to_string()],
        ..Default::default()
    });
    let (res, err) = verify_unsat(&verus);
    assert!(
        err.is_some()
            && res.replay_status != "replayed"
            && res.verus_summary.as_ref().is_some_and(|v| v.blocked)
    );

    // Pure-Rust SAT concrete-model evaluation: valid SAT (incl. ite/let) passes; unknown & unbound var rejected.
    let mut model: BTreeMap<String, Value> = BTreeMap::new();
    model.insert("x".to_string(), int_val(7));
    model.insert("y".to_string(), int_val(3));
    model.insert("p".to_string(), bool_val(true));

    let (sat_res, err) = evaluate_sat_model(
        "(and p (= (div x y) 2))",
        &model,
        &["(> x 0)".to_string()],
        "sat",
    );
    assert!(
        err.is_none() && sat_res.replay_status == "replayed" && !sat_res.substitutes_for_unsat
    );

    let (ite_let_res, err) =
        evaluate_sat_model("(let ((q (+ x y))) (ite p (= q 10) false))", &model, &[], "sat");
    assert!(
        err.is_none()
            && ite_let_res.replay_status == "replayed"
            && !ite_let_res.substitutes_for_unsat
    );

    let (bad_unbound, err) =
        evaluate_sat_model("(ite true true unbound_var)", &model, &[], "sat");
    assert!(err.is_some() && bad_unbound.replay_status != "replayed");

    let (unk_res, err) = evaluate_sat_model("(and p (> x 0))", &model, &[], "unknown");
    assert!(err.is_some() && unk_res.replay_status != "replayed");

    // Insufficient bound rejected.
    let plat = test_platform();
    assert!(verify_bounded(
        &BoundedEvidence {
            scope: "ring_buffer".to_string(),
            unwind_bound: Counter(16),
            actual_bound: Counter(8),
            seed: "s1".to_string(),
            resource_limits: "cpu=30s".to_string(),
            platform: plat.clone(),
            image_digest: sha256_str("img"),
            solver_status: "unsat".to_string(),
            complete: true,
            ..Default::default()
        },
        Counter(16)
    )
    .is_err());
    verify_bounded(
        &BoundedEvidence {
            scope: "ring_buffer".to_string(),
            unwind_bound: Counter(16),
            actual_bound: Counter(16),
            seed: "s1".to_string(),
            resource_limits: "cpu=30s".to_string(),
            platform: plat,
            image_digest: sha256_str("img"),
            solver_status: "unsat".to_string(),
            complete: true,
            ..Default::default()
        },
        Counter(16),
    )
    .expect("sufficient bound pass");

    contract_registry::record_scenario(
        "R29",
        "Alethe+Carcara zero-hole, CPC+Ethos correct (rejecting incomplete exit 0 & --safe-mode), wrong checker, Z3/Bitwuzla/Verus unreplayed + assume/admit block, pure-Rust SAT eval rejecting unknown+get-model, and insufficient bound rejection verified",
    );
}

// R30: Passing model theorem does NOT approve failing formal_fixtures;
// release binary verification catches mismatched release Git tag, build tags, or embedded GITHUB_SHA.
#[test]
fn test_r30_correspondence_and_release_attestation() {
    let cand = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let base_req = || {
        let mut flags = BTreeMap::new();
        flags.insert("mode".to_string(), "strict".to_string());
        CorrespondenceRequest {
            candidate_commit: cand.to_string(),
            model_theorems: vec![ModelTheoremRef {
                theorem_id: "thm.queue_fifo".to_string(),
                scope: "model".to_string(),
                passed: true,
                build_tags: vec!["purego".to_string(), "release".to_string()],
                config_flags: flags.clone(),
                outcome_digest: sha256_str("thm-ok"),
                ..Default::default()
            }],
            required_fixture_ids: vec!["fix-1".to_string(), "fix-2".to_string()],
            fixtures: vec![
                FixtureResult {
                    id: "fix-1".to_string(),
                    kind: "formal_fixtures".to_string(),
                    executed: true,
                    passed: true,
                    ..Default::default()
                },
                FixtureResult {
                    id: "fix-2".to_string(),
                    kind: "differential_fixtures".to_string(),
                    executed: true,
                    passed: true,
                    ..Default::default()
                },
            ],
            implementation_build_tags: vec!["purego".to_string(), "release".to_string()],
            implementation_config_flags: flags,
            release: Some(ReleaseAttestation {
                required: true,
                tag_name: "v1.0.0".to_string(),
                tag_commit_oid: cand.to_string(),
                embedded_sha: cand.to_string(),
                build_tags: vec!["purego".to_string(), "release".to_string()],
                binary_digest: sha256_str("bin-v1"),
                workflow_path: ".github/workflows/release.yml".to_string(),
            }),
            ..Default::default()
        }
    };

    let (ok_res, err) = verify_correspondence(&base_req());
    assert!(
        err.is_none()
            && ok_res.passed
            && ok_res.model_scope_only
            && ok_res.approved_for_implementation
    );

    // Failing formal_fixtures MUST block even with passing model theorem.
    let mut fail_fix = base_req();
    fail_fix.fixtures[0].passed = false;
    let (res, err) = verify_correspondence(&fail_fix);
    assert!(err.is_some() && !res.approved_for_implementation && res.model_scope_only);

    // Unapproved release workflow path rejected.
    let mut bad_wf = base_req();
    bad_wf.release.as_mut().unwrap().workflow_path = ".github/workflows/attacker.yml".to_string();
    let (res, err) = verify_correspondence(&bad_wf);
    assert!(err.is_some() && !res.approved_for_implementation);

    // Multiple theorems without explicit fixture_ids MUST fail (P1-12).
    let mut multi_no_bind = base_req();
    let flags = multi_no_bind.implementation_config_flags.clone();
    multi_no_bind.model_theorems.push(ModelTheoremRef {
        theorem_id: "thm.other".to_string(),
        scope: "model".to_string(),
        passed: true,
        build_tags: vec!["purego".to_string(), "release".to_string()],
        config_flags: flags,
        outcome_digest: sha256_str("thm-other"),
        ..Default::default()
    });
    let (res, err) = verify_correspondence(&multi_no_bind);
    assert!(err.is_some() && !res.approved_for_implementation);

    // Mismatched release Git tag commit, build tags, and embedded GITHUB_SHA each fail.
    let mut bad_tag = base_req();
    bad_tag.release.as_mut().unwrap().tag_commit_oid =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    let (res, err) = verify_correspondence(&bad_tag);
    assert!(err.is_some() && !res.approved_for_implementation);

    let mut bad_tags = base_req();
    bad_tags.release.as_mut().unwrap().build_tags = vec!["debug".to_string()];
    let (res, err) = verify_correspondence(&bad_tags);
    assert!(err.is_some() && !res.approved_for_implementation);

    let mut bad_sha = base_req();
    bad_sha.release.as_mut().unwrap().embedded_sha =
        "cccccccccccccccccccccccccccccccccccccccc".to_string();
    let (res, err) = verify_correspondence(&bad_sha);
    assert!(err.is_some() && !res.approved_for_implementation);

    contract_registry::record_scenario(
        "R30",
        "model theorem stays model-scoped, failing formal_fixtures blocked, and release tag/build-tags/embedded GITHUB_SHA mismatches all rejected",
    );
}
