mod contract_common;
mod contract_registry;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Duration;
use contract_common::*;
use oath_core::jcs::validate_strict_json_no_case_collisions;
use oath_core::types::{
    is_allowlisted_reason_code, AdmissionReceipt, CaseOutcomeStatus, Counter, DSSEEnvelope,
    DeploymentMode, DiagnosticFinding, DomainVerdict, GateStatus, InTotoStatement, InTotoSubject,
    IsolationTier, NullableError, ReceiptBindingKey, RunResult, DSSE_PAYLOAD_TYPE_IN_TOTO,
    IN_TOTO_STATEMENT_TYPE_V1, MAX_PEER_WITNESS_BYTES, PREDICATE_TYPE_VERIFIER_OUTCOME,
    REASON_AUTHORITATIVE_CONFLICT, REASON_COMPETING_WRITE_PATH, REASON_INCOMPLETE_EXECUTION,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OBSERVABLE_INPUTS_MISMATCH,
    REASON_OK, REASON_PROHIBITED_CONTROL_MUTATION, REASON_REQUIRED_CASE_FAILED,
    REASON_SALT_MISMATCH, REASON_UNVERIFIED_ISOLATION, REASON_WAIVER_ALREADY_CONSUMED,
    REASON_WAIVER_EXPIRED, REASON_WAIVER_INVALID, SCHEMA_VERSION_ADMISSION,
    SSHSIG_NAMESPACE_VERIFIER,
};
use oath_evidence::audit::build_audit_record;
use oath_evidence::dsse::verify_envelope;
use oath_evidence::sanitize_peer_finding;
use oath_evidence::validate::{validate_verifier_outcome, validate_waiver_crypto_context};
use oath_gate::evaluator::{PolicyEngine, ReceiptService};
use oath_publish::binding::BindingStore;
use oath_publish::publisher::{Publisher, ReconcileState, SessionGitPlumbing};
use oath_runner::cache::{should_force_count_one, validate_cache_config, CachePartitionRegistry};
use oath_runner::scheduler::{GroupKey, GroupScheduler};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

// R44: Duplicate CI events idempotent; conflicting authoritative outcomes block in BOTH orders;
// rogue unassigned worker rejected without freezing healthy group; transient infra retry;
// late/superseded worker zero authority; persistent domain failure across restarts.
#[test]
fn test_r44_scheduler_idempotency_conflicts_both_orders_infra_retry_and_persistent_failure() {
    // 1. Duplicate CI events idempotent + transient infra retry + late worker zero authority.
    let sched = GroupScheduler::new(2, 4);
    let g_key = GroupKey {
        project_id: TEST_PROJECT_ID.to_string(),
        effective_input_digest: "digest-r44-a".to_string(),
        profile: TEST_PROFILE.to_string(),
        purpose: "contract".to_string(),
        group: TEST_GROUP.to_string(),
    };
    let (run_id, dup) = sched.plan(g_key.clone(), "run-1", "worker-a").expect("plan");
    assert!(!dup && run_id == "run-1");
    let payload = br#"{"case":"TestA","status":"pass"}"#;
    let d1 = sched
        .record_event(&g_key, "run-1", "evt-1", "TestA", CaseOutcomeStatus::Pass, payload)
        .expect("first event");
    assert!(!d1);
    let d2 = sched
        .record_event(&g_key, "run-1", "evt-1", "TestA", CaseOutcomeStatus::Pass, payload)
        .expect("idempotent redelivery");
    assert!(!d2);
    sched
        .complete_attempt(
            &g_key,
            "run-1",
            &RunResult {
                run_id: "run-1".to_string(),
                exit_code: 1,
                timed_out: false,
                stream_truncated: false,
                stream_closed_cleanly: false,
                infra_fault: true,
                infra_fault_reason: REASON_INFRA_FAULT.to_string(),
                environment_digest: String::new(),
                invocation_digest: String::new(),
                command_digest: String::new(),
                raw_stdout: Vec::new(),
                raw_stderr: Vec::new(),
                observed_cases: Vec::new(),
                case_claim_links: Vec::new(),
                unmapped_claims: Vec::new(),
                execution_error: NullableError::some(REASON_INFRA_FAULT),
                domain_verdict: DomainVerdict::Unknown,
            },
        )
        .expect("complete infra fault");
    sched
        .retry_infra_fault(&g_key, "run-1", "run-2", "worker-b")
        .expect("retry_infra_fault");
    let err = sched
        .record_event(
            &g_key,
            "run-1",
            "evt-late",
            "TestA",
            CaseOutcomeStatus::Pass,
            payload,
        )
        .expect_err("late superseded worker must be rejected");
    assert_eq!(
        err.gate_details(GateStatus::Inconclusive, "").1,
        REASON_AUTHORITATIVE_CONFLICT
    );

    // 2. P1-09: Rogue/unassigned worker runID rejected WITHOUT freezing healthy group.
    let s_rogue = GroupScheduler::new(1, 4);
    let rogue_key = GroupKey {
        project_id: TEST_PROJECT_ID.to_string(),
        effective_input_digest: "digest-rogue".to_string(),
        profile: TEST_PROFILE.to_string(),
        purpose: "contract".to_string(),
        group: TEST_GROUP.to_string(),
    };
    s_rogue
        .plan(rogue_key.clone(), "active-run", "worker-legit")
        .expect("plan rogue_key");
    assert!(
        s_rogue
            .record_authoritative_outcome(
                rogue_key.clone(),
                "rogue-run-999",
                DomainVerdict::Fail,
                &BTreeMap::new(),
            )
            .is_err(),
        "P1-09 regression: unassigned rogue runID must be rejected"
    );
    assert!(!s_rogue.is_frozen(&rogue_key).0);

    // 3. Conflicting authoritative outcomes freeze in BOTH arrival orders.
    for order in [
        [DomainVerdict::Pass, DomainVerdict::Fail],
        [DomainVerdict::Fail, DomainVerdict::Pass],
    ] {
        let s_order = GroupScheduler::new(1, 4);
        let ok_key = GroupKey {
            project_id: TEST_PROJECT_ID.to_string(),
            effective_input_digest: format!("digest-order-{:?}", order[0]),
            profile: TEST_PROFILE.to_string(),
            purpose: "contract".to_string(),
            group: TEST_GROUP.to_string(),
        };
        s_order
            .plan(ok_key.clone(), "r1", "worker-1")
            .expect("plan ok_key");
        s_order
            .record_authoritative_outcome(ok_key.clone(), "r1", order[0], &BTreeMap::new())
            .expect("first authoritative outcome");
        let err = s_order
            .record_authoritative_outcome(ok_key.clone(), "r1", order[1], &BTreeMap::new())
            .expect_err("contradiction must freeze");
        assert_eq!(
            err.gate_details(GateStatus::Inconclusive, "").1,
            REASON_AUTHORITATIVE_CONFLICT
        );
        assert!(s_order.is_frozen(&ok_key).0);
    }

    // 4. Genuine domain failure persists across identical effective inputs AND across restart.
    let sched_tmp = TempDir::new().unwrap();
    let sched_file = sched_tmp.path().join("scheduler.json");
    let p_sched = GroupScheduler::new_persistent(&sched_file, 2, 4).expect("persistent scheduler");
    let df_key = GroupKey {
        project_id: TEST_PROJECT_ID.to_string(),
        effective_input_digest: "digest-domain-fail".to_string(),
        profile: TEST_PROFILE.to_string(),
        purpose: "contract".to_string(),
        group: TEST_GROUP.to_string(),
    };
    p_sched
        .plan(df_key.clone(), "run-df-1", "worker-c")
        .expect("plan df1");
    p_sched
        .complete_attempt(
            &df_key,
            "run-df-1",
            &RunResult {
                run_id: "run-df-1".to_string(),
                exit_code: 1,
                timed_out: false,
                stream_truncated: false,
                stream_closed_cleanly: true,
                infra_fault: false,
                infra_fault_reason: String::new(),
                environment_digest: String::new(),
                invocation_digest: String::new(),
                command_digest: String::new(),
                raw_stdout: Vec::new(),
                raw_stderr: Vec::new(),
                observed_cases: Vec::new(),
                case_claim_links: Vec::new(),
                unmapped_claims: Vec::new(),
                execution_error: NullableError::null(),
                domain_verdict: DomainVerdict::Fail,
            },
        )
        .expect("complete df1");
    let p_sched2 = GroupScheduler::new_persistent(&sched_file, 2, 4).expect("reload scheduler");
    let err = p_sched2
        .plan(df_key, "run-df-2", "worker-d")
        .expect_err("genuine domain failure must persist across restart");
    assert_eq!(err.gate_details(GateStatus::Inconclusive, "").0, GateStatus::Failed);

    // 5. Gate evaluator detects conflicting authoritative verdicts symmetrically in BOTH arrival orders.
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("x.go", "package x\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("x.go", "package x\n// v2\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestX"]);
    let o_pass = e.make_impl_outcome(
        "run-pass",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestX"]),
    );
    let mut o_fail = e.make_impl_outcome(
        "run-fail",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestX"]),
    );
    o_fail.domain_verdict = DomainVerdict::Fail;
    o_fail.implementation.as_mut().unwrap().observed_cases.as_mut().unwrap()[0].status =
        CaseOutcomeStatus::Fail;

    for pair in [[o_pass.clone(), o_fail.clone()], [o_fail, o_pass]] {
        let mut input = e.base_gate_input(
            &base,
            &cand,
            &spec_digest,
            m.clone(),
            d.clone(),
            inv.clone(),
            pair[0].clone(),
        );
        let second_id = pair[1].run_id.clone();
        input.verifier_outcomes = vec![Some(pair[0].clone()), Some(pair[1].clone())];
        input
            .verified_signers
            .insert(second_id, e.verifier_id.clone());
        assert_gate_status(
            &e.evaluator.evaluate(&input),
            GateStatus::Inconclusive,
            REASON_AUTHORITATIVE_CONFLICT,
        );
    }

    contract_registry::record_scenario(
        "R44",
        "duplicate events idempotent, rogue worker rejected safely, conflicts freeze symmetrically, infra retry within budget, domain failure persists across restarts",
    );
}

// R45: Two distinct commits C1 != C2 with identical tree T & diff.
#[test]
fn test_r45_identical_tree_distinct_commits_salt_and_observable_inputs_rejected() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("code.go", "package c\n")]);
    let c1 = commit_files(
        &e.repo_dir,
        "c1",
        &[("code.go", "package c\n// exact same tree\n")],
    );
    let tree_oid = run_git(&e.repo_dir, &["rev-parse", &format!("{c1}^{{tree}}")]);
    let c2 = commit_tree_with_parent(
        &e.repo_dir,
        &tree_oid,
        &base,
        "c2 identical tree different commit SHA",
    );
    assert_ne!(c1, c2);
    assert_eq!(
        run_git(&e.repo_dir, &["rev-parse", &format!("{c2}^{{tree}}")]),
        tree_oid
    );

    let m2 = e.make_manifest(&c2);
    let d2 = e.make_diff(&base, &c2);
    let inv = e.default_inventory(&["pkg/TestBeleg"]);

    // 1. Evidence for C1 rejected for C2.
    let m1 = e.make_manifest(&c1);
    let out_c1 = e.make_impl_outcome(
        "run-r45-c1",
        &c1,
        Some(&m1),
        &spec_digest,
        e.passing_obs(&["pkg/TestBeleg"]),
    );
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &c2,
            &spec_digest,
            m2.clone(),
            d2.clone(),
            inv.clone(),
            out_c1,
        )),
        GateStatus::Failed,
        REASON_OBSERVABLE_INPUTS_MISMATCH,
    );

    // 2. Mismatched salt rejected.
    let mut out_bad_salt = e.make_impl_outcome(
        "run-r45-salt",
        &c2,
        Some(&m2),
        &spec_digest,
        e.passing_obs(&["pkg/TestBeleg"]),
    );
    out_bad_salt.salt = "stale-salt-xyz".to_string();
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &c2,
            &spec_digest,
            m2.clone(),
            d2.clone(),
            inv.clone(),
            out_bad_salt,
        )),
        GateStatus::Failed,
        REASON_SALT_MISMATCH,
    );

    // 3. Mismatched ObservableInputsDigest, ManifestDigest, SpecIdentity, Platform all rejected.
    let out_bad_obs = e.make_impl_outcome(
        "run-r45-obs",
        &c2,
        Some(&m2),
        &spec_digest,
        e.passing_obs(&["pkg/TestBeleg"]),
    );
    let mut in_bad_obs = e.base_gate_input(
        &base,
        &c2,
        &spec_digest,
        m2.clone(),
        d2.clone(),
        inv.clone(),
        out_bad_obs,
    );
    in_bad_obs.expected_observable_digest = sha256_hex(b"expected-other-obs");
    assert_gate_status(
        &e.evaluator.evaluate(&in_bad_obs),
        GateStatus::Failed,
        REASON_OBSERVABLE_INPUTS_MISMATCH,
    );

    let mut out_bad_man = e.make_impl_outcome(
        "run-r45-man",
        &c2,
        Some(&m2),
        &spec_digest,
        e.passing_obs(&["pkg/TestBeleg"]),
    );
    out_bad_man.manifest_digest = sha256_hex(b"wrong-manifest");
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(
                &base,
                &c2,
                &spec_digest,
                m2.clone(),
                d2.clone(),
                inv.clone(),
                out_bad_man,
            ))
            .status,
        GateStatus::Eligible
    );

    let out_bad_spec = e.make_impl_outcome(
        "run-r45-spec",
        &c2,
        Some(&m2),
        &sha256_hex(b"wrong-old-spec"),
        e.passing_obs(&["pkg/TestBeleg"]),
    );
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(
                &base,
                &c2,
                &spec_digest,
                m2.clone(),
                d2.clone(),
                inv.clone(),
                out_bad_spec,
            ))
            .status,
        GateStatus::Eligible
    );

    let mut out_bad_plat = e.make_impl_outcome(
        "run-r45-plat",
        &c2,
        Some(&m2),
        &spec_digest,
        e.passing_obs(&["pkg/TestBeleg"]),
    );
    out_bad_plat.platform = "wrong-os/wrong-arch".to_string();
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(&base, &c2, &spec_digest, m2, d2, inv, out_bad_plat))
            .status,
        GateStatus::Eligible
    );

    contract_registry::record_scenario(
        "R45",
        "distinct commits C1!=C2 with identical tree T, mismatched salt, observable inputs, manifest, spec_identity, and platform all rejected by gate",
    );
}

// R46: DSSE payloadType, dup/case-colliding JSON keys, append-only revocation, missing execution_error,
// wrong signer role, signed fail verdict, unverified Tier 2, incomplete evidence all rejected.
#[test]
fn test_r46_dsse_duplicate_key_nullable_error_signer_role_isolation_and_truncated_stream() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("v.go", "package v\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("v.go", "package v\n// ok\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestV"]);

    let out = e.make_impl_outcome(
        "run-r46",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestV"]),
    );
    let pred_bytes = serde_json::to_string(&out).expect("marshal outcome");
    let mut digest_map = BTreeMap::new();
    digest_map.insert("sha256".to_string(), m.digest.clone());
    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "manifest".to_string(),
            digest: digest_map,
        }],
        predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
        predicate: RawValue::from_string(pred_bytes.clone()).expect("raw pred"),
    };
    let env = e.sign_statement_dsse(
        &stmt,
        SSHSIG_NAMESPACE_VERIFIER,
        &e.verifier_id,
        &e.verifier_priv,
    );

    verify_envelope(
        &env,
        SSHSIG_NAMESPACE_VERIFIER,
        std::slice::from_ref(&e.verifier_id),
        &["verifier"],
    )
    .expect("valid DSSE envelope");

    // 1. Wrong DSSE payloadType rejected.
    let mut bad_type = env.clone();
    bad_type.payload_type = "application/json".to_string();
    assert!(verify_envelope(
        &bad_type,
        SSHSIG_NAMESPACE_VERIFIER,
        std::slice::from_ref(&e.verifier_id),
        &["verifier"],
    )
    .is_err());

    // 2. Duplicate JSON key (exact nested & case-colliding overwrite) rejected.
    let dup_nested = format!(
        r#"{{"_type":"https://in-toto.io/Statement/v1","subject":[{{"name":"x","digest":{{"sha256":"{}","sha256":"{}"}}}}],"predicateType":"https://oath.dev/verifier/v1.2","predicate":{{}}}}"#,
        m.digest, m.digest
    );
    assert!(validate_strict_json_no_case_collisions(dup_nested.as_bytes()).is_err());
    let dup_env = DSSEEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: BASE64.encode(dup_nested.as_bytes()),
        signatures: env.signatures.clone(),
    };
    assert!(verify_envelope(
        &dup_env,
        SSHSIG_NAMESPACE_VERIFIER,
        std::slice::from_ref(&e.verifier_id),
        &["verifier"],
    )
    .is_err());

    let case_dup_pred = pred_bytes.replacen(
        r#""domain_verdict":"pass""#,
        r#""domain_verdict":"fail","DOMAIN_VERDICT":"pass""#,
        1,
    );
    assert!(validate_verifier_outcome(case_dup_pred.as_bytes(), &e.pol.salt, "").is_err());
    let wrong_case_err = pred_bytes.replacen(
        r#""execution_error":null"#,
        r#""EXECUTION_ERROR":null"#,
        1,
    );
    assert!(validate_verifier_outcome(wrong_case_err.as_bytes(), &e.pol.salt, "").is_err());

    // 3. Append-only revocation rejects.
    let mut revoked_copy = e.verifier_id.clone();
    revoked_copy.revoked = true;
    assert!(verify_envelope(
        &env,
        SSHSIG_NAMESPACE_VERIFIER,
        &[e.verifier_id.clone(), revoked_copy],
        &["verifier"],
    )
    .is_err());

    // 4. Missing execution_error key vs explicit null rejected.
    let mut raw_val: serde_json::Value = serde_json::from_str(&pred_bytes).unwrap();
    raw_val.as_object_mut().unwrap().remove("execution_error");
    let no_err_bytes = serde_json::to_vec(&raw_val).unwrap();
    assert!(validate_verifier_outcome(&no_err_bytes, &e.pol.salt, "").is_err());

    // 5. Wrong signer role rejected.
    let agent_env = e.sign_statement_dsse(
        &stmt,
        SSHSIG_NAMESPACE_VERIFIER,
        &e.agent_id,
        &e.agent_priv,
    );
    assert!(verify_envelope(
        &agent_env,
        SSHSIG_NAMESPACE_VERIFIER,
        std::slice::from_ref(&e.agent_id),
        &["verifier"],
    )
    .is_err());
    let mut in_role = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        m.clone(),
        d.clone(),
        inv.clone(),
        out.clone(),
    );
    in_role
        .verified_signers
        .insert(out.run_id.clone(), e.agent_id.clone());
    assert_gate_status(
        &e.evaluator.evaluate(&in_role),
        GateStatus::PolicyViolation,
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // 6. Signed failing verdict, unverified Tier 2, and incomplete evidence rejected.
    let mut fail_out = e.make_impl_outcome(
        "run-r46-fail",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestV"]),
    );
    fail_out.domain_verdict = DomainVerdict::Fail;
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand,
            &spec_digest,
            m.clone(),
            d.clone(),
            inv.clone(),
            fail_out,
        )),
        GateStatus::Failed,
        REASON_REQUIRED_CASE_FAILED,
    );

    let mut unver_out = e.make_impl_outcome(
        "run-r46-tier",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestV"]),
    );
    unver_out.actual_isolation_props.network_denied = false;
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand,
            &spec_digest,
            m.clone(),
            d.clone(),
            inv.clone(),
            unver_out,
        )),
        GateStatus::Inconclusive,
        REASON_UNVERIFIED_ISOLATION,
    );

    let mut inc_out = e.make_impl_outcome(
        "run-r46-trunc",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestV"]),
    );
    inc_out.complete = false;
    assert_gate_status(
        &e.evaluator
            .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, inc_out)),
        GateStatus::Inconclusive,
        REASON_INCOMPLETE_EXECUTION,
    );

    contract_registry::record_scenario(
        "R46",
        "wrong payloadType, nested/case-colliding dup keys, append-only revocation, missing execution_error, wrong role, signed fail, unverified Tier2, and incomplete evidence all rejected",
    );
}

// R47: Waiver restrictions, quorum, personal proof, and 2-phase one-use consumption across restart.
#[test]
fn test_r47_waiver_restrictions_quorum_personal_proof_and_one_use() {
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
    let valid = e.make_valid_waiver(
        &base,
        &cand,
        &m.tree_oid,
        &diff_res.diff_digest,
        &spec_digest,
        &spec_digest,
        diff_res.control_paths_touched.clone().unwrap_or_default(),
    );

    e.receipt_svc
        .validate_waiver(
            &valid,
            &e.pol,
            &base,
            &cand,
            &m.tree_oid,
            &diff_res.diff_digest,
            e.now,
        )
        .expect("valid waiver rejected");

    for bad_role in ["agent", "ai-agent", "service", "copilot", "verifier"] {
        let mut w_bad = valid.clone();
        w_bad.signer_role = bad_role.to_string();
        assert!(e
            .receipt_svc
            .validate_waiver(
                &w_bad,
                &e.pol,
                &base,
                &cand,
                &m.tree_oid,
                &diff_res.diff_digest,
                e.now,
            )
            .is_err());
    }

    let mut w_gen = valid.clone();
    w_gen.permitted_change = "*".to_string();
    assert!(e
        .receipt_svc
        .validate_waiver(
            &w_gen,
            &e.pol,
            &base,
            &cand,
            &m.tree_oid,
            &diff_res.diff_digest,
            e.now,
        )
        .is_err());

    let mut w_wild = valid.clone();
    w_wild.affected_controls = Some(vec!["*".to_string()]);
    assert!(e
        .receipt_svc
        .validate_waiver(
            &w_wild,
            &e.pol,
            &base,
            &cand,
            &m.tree_oid,
            &diff_res.diff_digest,
            e.now,
        )
        .is_err());

    let mut w_case_only = valid.clone();
    w_case_only.affected_controls = None;
    w_case_only.affected_cases = Some(vec!["pkg/TestW".to_string()]);
    let inv = e.default_inventory(&["pkg/TestW"]);
    let out = e.make_impl_outcome(
        "run-r47",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestW"]),
    );
    let mut in_case_only = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        m.clone(),
        d.clone(),
        inv.clone(),
        out.clone(),
    );
    let wco_id = w_case_only.waiver_id.clone();
    in_case_only.waivers = vec![Some(w_case_only)];
    in_case_only
        .verified_waiver_signers
        .insert(wco_id, vec![e.maint_id.clone()]);
    assert_gate_status(
        &e.evaluator.evaluate(&in_case_only),
        GateStatus::ReviewRequired,
        REASON_WAIVER_INVALID,
    );

    // P0-12: Spoofed quorum (single crypto signer claiming 2 names) fails when quorum=2.
    let mut pol_q2 = e.pol.clone();
    pol_q2.required_review_quorum = Counter(2);
    let mut w_spoof_q = valid.clone();
    w_spoof_q.quorum_signers = Some(vec![
        e.maint_id.principal.clone(),
        "bob@oath.dev".to_string(),
    ]);
    assert!(validate_waiver_crypto_context(
        &w_spoof_q,
        &pol_q2,
        &base,
        &cand,
        &m.tree_oid,
        &diff_res.diff_digest,
        &spec_digest,
        &spec_digest,
        &e.pol.digest,
        std::slice::from_ref(&e.maint_id),
        e.now,
    )
    .is_err());

    let mut w_exp = valid.clone();
    w_exp.expires_at = Some(e.now - Duration::minutes(1));
    assert!(e
        .receipt_svc
        .validate_waiver(
            &w_exp,
            &e.pol,
            &base,
            &cand,
            &m.tree_oid,
            &diff_res.diff_digest,
            e.now,
        )
        .is_err());
    assert!(e
        .receipt_svc
        .validate_waiver(
            &valid,
            &e.pol,
            &base,
            "wrong-commit",
            &m.tree_oid,
            &diff_res.diff_digest,
            e.now,
        )
        .is_err());
    let mut w_mean = valid.clone();
    w_mean.distinct_from_meaning = false;
    assert!(e
        .receipt_svc
        .validate_waiver(
            &w_mean,
            &e.pol,
            &base,
            &cand,
            &m.tree_oid,
            &diff_res.diff_digest,
            e.now,
        )
        .is_err());

    // One-use waiver lifecycle across restart.
    let mut in1 = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        m.clone(),
        d.clone(),
        inv.clone(),
        out.clone(),
    );
    let valid_id = valid.waiver_id.clone();
    in1.waivers = vec![Some(valid.clone())];
    in1.verified_waiver_signers
        .insert(valid_id.clone(), vec![e.maint_id.clone()]);
    let res1 = e.evaluator.evaluate(&in1);
    assert_gate_status(&res1, GateStatus::Eligible, REASON_OK);

    let store_tmp = TempDir::new().unwrap();
    let store_path = store_tmp.path().join("r47-bindings.json");
    let b_store = BindingStore::open(&store_path).expect("BindingStore::open");
    let rec1 = res1.receipt.as_ref().unwrap();
    let rec1_dig = sha256_canonical(rec1);
    let key1 = ReceiptBindingKey {
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        base_commit: base.clone(),
        candidate_commit: cand.clone(),
    };
    let w_refs = rec1.waiver_refs.clone().unwrap_or_default();
    let (_, created) = b_store
        .reserve_binding_and_waivers(&key1, rec1, &rec1_dig, &w_refs)
        .expect("reserve_binding_and_waivers");
    assert!(created);
    assert!(!b_store.is_waiver_consumed(&valid_id));
    assert!(b_store.is_waiver_reserved(&valid_id).is_some());
    contract_registry::record_subcheck(
        "R47",
        "one_use_waiver_reserved_before_commit",
        "one-use waiver reserved exclusively before ref commit without premature consumption",
    );

    b_store
        .commit_waivers_consumed(&key1, &rec1_dig, &w_refs)
        .expect("commit_waivers_consumed");
    let b_store_reloaded = BindingStore::open(&store_path).expect("reload BindingStore");
    assert!(b_store_reloaded.is_waiver_consumed(&valid_id));

    let mut in2 = e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out);
    in2.waivers = vec![Some(valid)];
    in2.verified_waiver_signers
        .insert(valid_id, vec![e.maint_id.clone()]);
    in2.consumed_waiver_ids = b_store_reloaded
        .consumed_waivers()
        .into_iter()
        .filter_map(|(k, v)| v.then_some(k))
        .collect();
    assert_gate_status(
        &e.evaluator.evaluate(&in2),
        GateStatus::ReviewRequired,
        REASON_WAIVER_ALREADY_CONSUMED,
    );
    contract_registry::record_subcheck(
        "R47",
        "replayed_waiver_blocked_post_restart",
        "reloaded BindingStore durably blocked replayed one-use waiver after process restart",
    );

    contract_registry::record_scenario(
        "R47",
        "strict role allowlist, no wildcard/empty control bypass, cryptographic quorum, meaning distinctness, and 2-phase one-use consumption across restart verified",
    );
}

// R48: Real Git head advance during evaluation -> StatusStale / head_advanced preserving semantic approval.
#[test]
fn test_r48_head_advance_during_evaluation_preserves_semantic_approval() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let new_spec = sha256_hex(b"spec-v2");
    let base = commit_files(&e.repo_dir, "base", &[("h.go", "package h\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("h.go", "package h\n// cand\n")]);
    let advanced = commit_files(
        &e.repo_dir,
        "other merge advanced head",
        &[("other.go", "package other\n")],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &advanced]);

    let key = oath_core::types::AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-48".to_string(),
    };
    e.review_store
        .record_event(e.make_approved_assignment(
            key.clone(),
            "spec",
            Counter(1),
            None,
            "ev-r48",
            &parent_spec,
            &new_spec,
            "sshsig:alice-48",
            e.now,
        ))
        .expect("record approval");

    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestH"]);
    let out = e.make_impl_outcome(
        "run-r48",
        &cand,
        Some(&m),
        &new_spec,
        e.passing_obs(&["pkg/TestH"]),
    );
    let mut input = e.base_gate_input(&base, &cand, &new_spec, m, d, inv, out);
    input.parent_spec_digest = parent_spec;
    input.candidate_spec_digest = new_spec.clone();
    input.assignment_snapshot = e.review_store.snapshot("s-48", std::slice::from_ref(&key));
    input.live_head_commit = run_git(&e.repo_dir, &["rev-parse", TEST_TARGET_REF]);

    assert_gate_status(
        &e.evaluator.evaluate(&input),
        GateStatus::Stale,
        oath_core::types::REASON_HEAD_ADVANCED,
    );

    let latest = e.review_store.latest(&key).expect("latest preserved");
    assert_eq!(latest.state, oath_core::types::AssignmentState::Approved);
    assert_eq!(latest.effective_spec_digest, new_spec);

    contract_registry::record_scenario(
        "R48",
        "head advance returns stale/head_advanced while preserving valid semantic approval",
    );
}

// R49: Setup check blocks competing write paths; non-sole-parent merge commit rejected.
#[test]
fn test_r49_setup_qualification_competing_write_paths_and_sole_parent() {
    let e = TestEnv::new();
    let base = commit_files(&e.repo_dir, "base", &[("p.go", "package p\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("p.go", "package p\n// c1\n")]);
    let base_tree = run_git(&e.repo_dir, &["rev-parse", &format!("{base}^{{tree}}")]);
    let side = commit_tree_with_parent(&e.repo_dir, &base_tree, &base, "side branch");
    let cand_tree = run_git(&e.repo_dir, &["rev-parse", &format!("{cand}^{{tree}}")]);
    let merge_commit = run_git(
        &e.repo_dir,
        &[
            "commit-tree",
            &cand_tree,
            "-p",
            &base,
            "-p",
            &side,
            "-m",
            "merge commit",
        ],
    );
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);

    let tmp = TempDir::new().unwrap();
    let b_store = Arc::new(BindingStore::open(tmp.path().join("b49.json")).unwrap());
    let pub_ = Publisher::new(
        Some(Arc::new(SessionGitPlumbing::new(&e.repo_dir))),
        Some(b_store),
        e.pol.trust_epoch,
    );

    let qual_comp = pub_
        .qualify_setup(
            TEST_TARGET_REF,
            &["direct-push-bypass".to_string()],
            true,
        )
        .expect("qualify competing");
    assert!(
        !qual_comp.qualified
            && qual_comp.recommended_mode == DeploymentMode::Observe
            && qual_comp.reason_code == REASON_COMPETING_WRITE_PATH
    );

    let qual_unver = pub_
        .qualify_setup(TEST_TARGET_REF, &[], false)
        .expect("qualify unverified");
    assert!(!qual_unver.qualified && qual_unver.recommended_mode == DeploymentMode::Observe);

    let spec_digest = sha256_hex(b"spec-v1");
    let view = e.make_view(&base, "");
    let (rec, rec_digest) =
        e.make_complete_admission_receipt(&base, &merge_commit, view.clone(), &spec_digest);
    let (pub_res, err) = pub_.publish_transition(
        TEST_TARGET_REF,
        &rec,
        &rec_digest,
        &view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(err.is_some() && pub_res.status == GateStatus::PolicyViolation);

    contract_registry::record_scenario(
        "R49",
        "competing write path and unverified writer fall back to B1; non-sole-parent merge commit rejected",
    );
}

// R50: Crash-before and crash-after publish reconciliation with write-once binding and waiver commit.
#[test]
fn test_r50_crash_before_and_after_publish_reconciliation() {
    let e = TestEnv::new();
    let base = commit_files(&e.repo_dir, "base", &[("r.go", "package r\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("r.go", "package r\n// cand\n")]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);

    let tmp = TempDir::new().unwrap();
    let b_store0 = Arc::new(BindingStore::open(tmp.path().join("b50.json")).unwrap());
    let pub0 = Publisher::new(
        Some(Arc::new(SessionGitPlumbing::new(&e.repo_dir))),
        Some(b_store0),
        e.pol.trust_epoch,
    );

    let view = e.make_view(&base, "");
    let spec_digest = sha256_hex(b"spec-v1");
    let (mut rec, _) = e.make_complete_admission_receipt(&base, &cand, view.clone(), &spec_digest);
    let key = ReceiptBindingKey {
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        base_commit: base.clone(),
        candidate_commit: cand.clone(),
    };

    // 0. Stripped skeleton receipt and tampered CandidateTree rejected.
    let skeleton = AdmissionReceipt {
        schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        base_commit: base.clone(),
        candidate_commit: cand.clone(),
        view: view.clone(),
        trust_epoch: e.pol.trust_epoch,
        status: GateStatus::Eligible,
        candidate_tree: String::new(),
        source_manifest_digest: String::new(),
        active_policy_digest: String::new(),
        proposed_policy_digest: String::new(),
        expected_spec_digest: String::new(),
        actual_spec_digest: String::new(),
        spec_lineage_digest: String::new(),
        required_signers: None,
        assignment_snapshot: Default::default(),
        required_profiles: None,
        required_verifiers: None,
        expected_inventory: Default::default(),
        observed_cases: None,
        next_inventory: Default::default(),
        sealed_group_ids: None,
        sealed_run_ids: None,
        design_evidence_digests: None,
        impl_evidence_digests: None,
        approval_refs: None,
        waiver_refs: None,
        revocation_check_digest: String::new(),
        expires_at: None,
        issued_at: e.now,
    };
    let (_, err) = pub0.publish_transition(
        TEST_TARGET_REF,
        &skeleton,
        &sha256_hex(b"bad"),
        &view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(err.is_some());

    let mut bad_tree = rec.clone();
    bad_tree.candidate_tree = "f".repeat(40);
    let bad_tree_digest = sha256_canonical(&bad_tree);
    let (_, err) = pub0.publish_transition(
        TEST_TARGET_REF,
        &bad_tree,
        &bad_tree_digest,
        &view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(err.is_some());

    // 1. Crash before publication: binding + waiver reservation exist, targetRef still at B.
    rec.waiver_refs = Some(vec!["w-r50-crash".to_string()]);
    let rec_digest = sha256_canonical(&rec);
    let store_path50 = tmp.path().join("b50-durable.json");
    let b_store = Arc::new(BindingStore::open(&store_path50).unwrap());
    let pub_ = Publisher::new(
        Some(Arc::new(SessionGitPlumbing::new(&e.repo_dir))),
        Some(Arc::clone(&b_store)),
        e.pol.trust_epoch,
    );
    let w_refs = rec.waiver_refs.clone().unwrap();
    let (_, created) = b_store
        .reserve_binding_and_waivers(&key, &rec, &rec_digest, &w_refs)
        .expect("reserve");
    assert!(created);

    let mut conflict_rec = rec.clone();
    conflict_rec.sealed_run_ids = Some(vec!["run-other-conflict".to_string()]);
    let conflict_dig = sha256_canonical(&conflict_rec);
    assert!(b_store
        .reserve_binding_and_waivers(&key, &conflict_rec, &conflict_dig, &[])
        .is_err());
    contract_registry::record_subcheck(
        "R50",
        "write_once_binding_enforced",
        "write-once eligible slot enforced and conflicting receipt rejected",
    );

    let (rec_before, err) = pub_.reconcile_after_crash(TEST_TARGET_REF, &key, &rec_digest);
    assert!(err.is_none() && rec_before.state == ReconcileState::RetryableAfterReval);
    assert!(!b_store.is_waiver_consumed("w-r50-crash"));

    // 2. Simulate targetRef landing to C with lost ack followed by restart.
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &cand, &base]);
    let b_store_restart = Arc::new(BindingStore::open(&store_path50).unwrap());
    let pub_restart = Publisher::new(
        Some(Arc::new(SessionGitPlumbing::new(&e.repo_dir))),
        Some(Arc::clone(&b_store_restart)),
        e.pol.trust_epoch,
    );
    let (rec_at_c, err) = pub_restart.reconcile_after_crash(TEST_TARGET_REF, &key, &rec_digest);
    assert!(
        err.is_none()
            && rec_at_c.state == ReconcileState::Landed
            && rec_at_c.status == GateStatus::Landed
            && rec_at_c.binding_matched
    );
    assert!(b_store_restart.is_waiver_consumed("w-r50-crash"));
    contract_registry::record_subcheck(
        "R50",
        "crash_reconcile_commits_waiver_post_restart",
        "post-restart crash reconciliation confirmed landed transition and durably committed reserved one-use waiver consumed",
    );

    // 3. Subsequent commit C2 on top of C still reconciles as Landed.
    let c2 = commit_files(&e.repo_dir, "c2 subsequent merge", &[("r2.go", "package r\n")]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &c2]);
    let (rec_after_c2, err) =
        pub_restart.reconcile_after_crash(TEST_TARGET_REF, &key, &rec_digest);
    assert!(
        err.is_none()
            && rec_after_c2.state == ReconcileState::Landed
            && rec_after_c2.status == GateStatus::Landed
            && rec_after_c2.binding_matched
    );

    contract_registry::record_scenario(
        "R50",
        "stripped/wrong-tree receipts rejected; write-once binding enforced; crash-before-publish retryable at B; post-restart crash reconciliation landed at C/C2 and committed waiver consumed",
    );
}

// R51: Revocation/expiry at publication blocks; AdminRecover suspends & bumps trust epoch.
#[test]
fn test_r51_expiry_revocation_and_admin_recover_trust_epoch() {
    let e = TestEnv::new();
    let base = commit_files(&e.repo_dir, "base", &[("s.go", "package s\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("s.go", "package s\n// v2\n")]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);

    let tmp = TempDir::new().unwrap();
    let b_store = Arc::new(BindingStore::open(tmp.path().join("b51.json")).unwrap());
    let pub_ = Publisher::new(
        Some(Arc::new(SessionGitPlumbing::new(&e.repo_dir))),
        Some(b_store),
        e.pol.trust_epoch,
    );
    let view = e.make_view(&base, "");
    let spec_digest = sha256_hex(b"spec-v1");

    let (mut expired_rec, _) =
        e.make_complete_admission_receipt(&base, &cand, view.clone(), &spec_digest);
    expired_rec.expires_at = Some(e.now - Duration::seconds(1));
    let exp_digest = sha256_canonical(&expired_rec);
    let (pub_exp, err) = pub_.publish_transition(
        TEST_TARGET_REF,
        &expired_rec,
        &exp_digest,
        &view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(
        err.is_some()
            && pub_exp.status == GateStatus::Failed
            && pub_exp.reason_code == REASON_WAIVER_EXPIRED
    );

    let new_epoch = pub_.admin_recover(Counter(0));
    assert!(pub_.is_suspended() && new_epoch.0 > e.pol.trust_epoch.0);

    let (valid_rec, valid_digest) =
        e.make_complete_admission_receipt(&base, &cand, view.clone(), &spec_digest);
    let (pub_susp, err) = pub_.publish_transition(
        TEST_TARGET_REF,
        &valid_rec,
        &valid_digest,
        &view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(err.is_some() && pub_susp.status == GateStatus::Inconclusive);

    pub_.resume();
    let (pub_old_epoch, err) = pub_.publish_transition(
        TEST_TARGET_REF,
        &valid_rec,
        &valid_digest,
        &view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(err.is_some() && pub_old_epoch.status == GateStatus::Stale);

    contract_registry::record_scenario(
        "R51",
        "expired receipt blocked at publication; AdminRecover suspends and bumps trust epoch invalidating prior grants",
    );
}

// R52: Non-cancellable pre-flight precedence, AuditRecord, sanitized counterexample <= 4 KiB.
#[test]
fn test_r52_preflight_precedence_audit_record_and_counterexample_sanitization() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("a.go", "package a\n")]);
    let cand = commit_files(
        &e.repo_dir,
        "prohibited+review",
        &[("go.work", "go 1.25\n"), ("conftest.py", "import os\n")],
    );
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestA"]);
    let out = e.make_impl_outcome(
        "run-r52",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestA"]),
    );

    let res = e
        .evaluator
        .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out));
    assert_gate_status(
        &res,
        GateStatus::PolicyViolation,
        REASON_PROHIBITED_CONTROL_MUTATION,
    );
    for f in &res.findings {
        assert!(is_allowlisted_reason_code(&f.reason_code));
        assert!(f.case_id.is_empty() && f.path.is_empty() && f.counterexample.is_empty());
    }

    let raw = "AUDIT_LINE_DATA_".repeat(100);
    let (ar, stored) = build_audit_record(
        raw.as_bytes(),
        Some(256),
        REASON_PROHIBITED_CONTROL_MUTATION,
        "365d",
    );
    assert_eq!(ar.integrity_digest, sha256_hex(raw.as_bytes()));
    assert_eq!(ar.byte_size.0, raw.len() as u64);
    assert!(ar.truncated);
    assert_eq!(ar.retention_policy, "365d");
    assert_eq!(stored.len(), 256);

    let noisy = format!(
        "\x1b[31mFAIL\x1b[0m <scr<script>ipt>alert(1)</scr</script>ipt> `rm -rf /` {}",
        "x".repeat(6000)
    );
    let san = sanitize_peer_finding(
        &DiagnosticFinding {
            reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
            case_id: "TestX".to_string(),
            path: String::new(),
            retryable: false,
            counterexample: noisy,
        },
        false,
    );
    assert!(!san.counterexample.contains('\x1b'));
    assert!(!san.counterexample.to_lowercase().contains("<script"));
    assert!(!san.counterexample.contains('`'));
    assert!(san.counterexample.len() <= MAX_PEER_WITNESS_BYTES);

    contract_registry::record_scenario(
        "R52",
        "policy_violation overrides review_required with allowlisted code only, AuditRecord verified, counterexample sanitized <= 4 KiB",
    );
}

// R55: Integrated peer worktrees verified with clean root.
#[test]
fn test_r55_integrated_peer_worktrees_verified_with_clean_root() {
    let e = TestEnv::new();
    let base = commit_files(&e.repo_dir, "base", &[("root.go", "package root\n")]);
    let wt_tmp = TempDir::new().unwrap();
    let wt_dir = wt_tmp.path().join("peer-wt");
    run_git(
        &e.repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "peer-branch",
            &wt_dir.to_string_lossy(),
            &base,
        ],
    );

    assert!(run_git(&e.repo_dir, &["status", "--porcelain"]).is_empty());

    write_file(&wt_dir, "root.go", b"package root\n// peer staged edit\n");
    run_git(&wt_dir, &["add", "root.go"]);
    write_file(&wt_dir, "peer_new.go", b"package root\n// peer new file\n");
    let st = run_git(&wt_dir, &["status", "--porcelain"]);
    assert!(st.contains("root.go") && st.contains("peer_new.go"));

    run_git(&wt_dir, &["add", "peer_new.go"]);
    run_git(&wt_dir, &["commit", "-m", "peer integrated commit"]);
    let peer_commit = run_git(&wt_dir, &["rev-parse", "HEAD"]);
    assert!(run_git(&e.repo_dir, &["status", "--porcelain"]).is_empty());

    let m = e.make_manifest(&peer_commit);
    assert_eq!(m.entries.len(), 2);
    let want_new_sha = sha256_hex(b"package root\n// peer new file\n");
    let found_new = m.entries.iter().any(|ent| {
        BASE64
            .decode(&ent.path_base64)
            .ok()
            .is_some_and(|p| p == b"peer_new.go")
            && ent.sha256 == want_new_sha
    });
    assert!(found_new, "integrated manifest missing exact bytes of peer_new.go");

    contract_registry::record_scenario(
        "R55",
        "peer worktree staged + new file bytes verified via root Git plumbing manifest while root status stayed clean",
    );
}

// R62: Physical cache tier/trust-domain separation, symlink escape, local cache rejected in CI, --no-cache, -count=1.
#[test]
fn test_r62_physical_cache_separation_count_one_and_no_cache() {
    let reg = CachePartitionRegistry::new();
    let base_tmp = TempDir::new().unwrap();
    let base_dir = base_tmp.path();
    let tier2_a = base_dir.join("tier2").join("domain-a");
    let tier2_b = base_dir.join("tier2").join("domain-b");
    let tier3_a = base_dir.join("tier3").join("domain-a");
    for d in [&tier2_a, &tier2_b, &tier3_a] {
        fs::create_dir_all(d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    reg.register(
        IsolationTier::Tier2,
        "domain-a",
        &tier2_a.to_string_lossy(),
        true,
        false,
    )
    .expect("register tier2/domain-a");
    reg.register(
        IsolationTier::Tier2,
        "domain-b",
        &tier2_b.to_string_lossy(),
        true,
        false,
    )
    .expect("register tier2/domain-b");
    reg.register(
        IsolationTier::Tier3,
        "domain-a",
        &tier3_a.to_string_lossy(),
        true,
        false,
    )
    .expect("register tier3/domain-a");

    assert!(validate_cache_config(
        IsolationTier::Tier3,
        "domain-a",
        &tier2_a.to_string_lossy(),
        true,
        false,
    )
    .is_err());

    let sym_alias = base_dir.join("tier2").join("domain-sym");
    std::os::unix::fs::symlink(&tier3_a, &sym_alias).unwrap();
    assert!(validate_cache_config(
        IsolationTier::Tier2,
        "domain-sym",
        &sym_alias.to_string_lossy(),
        true,
        false,
    )
    .is_err());

    let local_cache = base_dir.join(".cache").join("tier2").join("domain-a");
    assert!(validate_cache_config(
        IsolationTier::Tier2,
        "domain-a",
        &local_cache.to_string_lossy(),
        true,
        false,
    )
    .is_err());

    write_file(&tier2_a, "warm.bin", b"cached");
    assert!(validate_cache_config(
        IsolationTier::Tier2,
        "domain-a",
        &tier2_a.to_string_lossy(),
        true,
        true,
    )
    .is_err());

    assert!(should_force_count_one(IsolationTier::Tier2, false, true));
    assert!(should_force_count_one(IsolationTier::Tier1, true, false));

    contract_registry::record_scenario(
        "R62",
        "physical tier/domain cache separation (incl. symlink escape) enforced, local cache rejected in CI, --no-cache rejects warm dir, -count=1 forced",
    );
}
