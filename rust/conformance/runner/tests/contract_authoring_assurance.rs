mod contract_common;
mod contract_registry;

use contract_common::*;
use oath_core::enrollment::validate_enrollment;
use oath_core::inventory::check_assurance_downgrade;
use oath_core::policy::parse_policy;
use oath_core::types::{
    AssuranceDimensions, Counter, EnrollmentMode, EnrollmentRequest, GateStatus, Inventory,
    IsolationTier, OathError, OracleControl, REASON_BASELINE_UNAVAILABLE,
    REASON_MIGRATION_UNSUPPORTED, REASON_OK, REASON_ORACLE_NOT_QUALIFIED, REASON_WAIVER_INVALID,
};
use oath_gate::evaluator::PolicyEngine;
use oath_runner::oracle::qualify_oracle;

// R19 registry test (from tests/contract/registry_test.go).
#[test]
fn test_scenario_registry_valid() {
    let tr = contract_registry::ScenarioTracker::load();
    contract_registry::validate_catalog(&tr.catalog).expect("valid scenarios.json");
    contract_registry::record_scenario(
        "R19",
        "registry loaded 64 sequential scenarios (38 Core) and enforces runtime scenario + required_subcheck completeness",
    );
}

// R01: Existing authority in V determines admissibility. Untrusted proposed policy grants no new permission.
#[test]
fn test_r01_untrusted_proposed_policy_cannot_self_authorize() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(
        &e.repo_dir,
        "base",
        &[
            (".oath/policy.json", r#"{"base":true}"#),
            ("main.go", "package main\nfunc main() {}\n"),
        ],
    );
    let weak_pol = format!(
        r#"{{
		"schema_version": "oath.policy/v1",
		"project_id": "{TEST_PROJECT_ID}",
		"target_ref": "{TEST_TARGET_REF}",
		"mode": "A",
		"trust_epoch": "1",
		"salt": "{TEST_SALT}",
		"default_profile": "{TEST_PROFILE}",
		"required_profiles": ["{TEST_PROFILE}"],
		"required_verifiers": ["{TEST_VERIFIER}"],
		"required_review_quorum": "0",
		"require_personal_sig": false,
		"allow_solo_maintainer": true,
		"hard_floors": {{"min_isolation_tier": 0, "require_verified_tier2": false, "oracle_independence": "candidate_self", "allowed_assumptions": null, "allowed_axioms": null}},
		"default_new_case_floor": {{"allowed_assumptions": null, "allowed_axioms": null}}
	}}"#
    );
    let cand = commit_files(
        &e.repo_dir,
        "propose weak policy",
        &[(".oath/policy.json", &weak_pol)],
    );
    let manifest = e.make_manifest(&cand);
    let diff = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestSort"]);
    let out = e.make_impl_outcome(
        "run-r01",
        &cand,
        Some(&manifest),
        &spec_digest,
        e.passing_obs(&["pkg/TestSort"]),
    );

    // 1. Agent-signed waiver matching the proposed weak policy MUST be rejected under V's policy.
    let mut input = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        manifest.clone(),
        diff.clone(),
        inv.clone(),
        out.clone(),
    );
    let mut agent_waiver = e.make_valid_waiver(
        &base,
        &cand,
        &manifest.tree_oid,
        "",
        &spec_digest,
        &spec_digest,
        vec![".oath/policy.json".to_string()],
    );
    agent_waiver.signer_role = "agent".to_string();
    agent_waiver.personal_proof_ref = String::new();
    agent_waiver.quorum_signers = None;
    input.waivers = vec![Some(agent_waiver)];

    let res = e.evaluator.evaluate(&input);
    assert_gate_status(&res, GateStatus::ReviewRequired, REASON_WAIVER_INVALID);

    // 2. P0-12: Even WITH a valid maintainer waiver over .oath/policy.json, weakening HardFloors
    // in ProposedPolicy MUST be rejected!
    let parsed_weak = parse_policy(weak_pol.as_bytes()).expect("parse weak policy");
    let diff_res = e
        .pol_engine
        .classify_diff(Some(&e.pol), &diff, Some(&manifest))
        .expect("classify_diff");
    let mut maint_waiver = e.make_valid_waiver(
        &base,
        &cand,
        &manifest.tree_oid,
        &diff_res.diff_digest,
        &spec_digest,
        &spec_digest,
        vec![".oath/policy.json".to_string()],
    );
    maint_waiver.new_policy_digest = parsed_weak.digest.clone();
    let wid = maint_waiver.waiver_id.clone();
    let mut in_weak = e.base_gate_input(&base, &cand, &spec_digest, manifest, diff, inv, out);
    in_weak.proposed_policy_digest = parsed_weak.digest.clone();
    in_weak.proposed_policy = Some(parsed_weak);
    in_weak.waivers = vec![Some(maint_waiver)];
    in_weak
        .verified_waiver_signers
        .insert(wid, vec![e.maint_id.clone()]);
    let res_weak = e.evaluator.evaluate(&in_weak);
    assert_ne!(
        res_weak.status,
        GateStatus::Eligible,
        "proposed policy weakening hard floors must NEVER be admitted even with a waiver"
    );

    contract_registry::record_scenario(
        "R01",
        "proposed weakening of .oath/policy.json cannot self-authorize or weaken hard floors under protected policy V",
    );
}

// R02: Positive/negative sort oracle qualification.
#[test]
fn test_r02_sort_oracle_qualification_controls() {
    let e = TestEnv::new();

    // 1. Valid discriminating oracle passes.
    let (st, reason) = qualify_oracle(&OracleControl {
        oracle_id: "oracle-sort".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "lost_duplicates".to_string(),
        expected_fail_reason: "lost_duplicates".to_string(),
        premises_satisfiable: true,
        ..Default::default()
    })
    .expect("valid oracle");
    assert_eq!(st, GateStatus::Eligible);
    assert_eq!(reason, REASON_OK);

    // 2. Both passing -> FAILED.
    let err = qualify_oracle(&OracleControl {
        oracle_id: "oracle-sort-both-pass".to_string(),
        good_witness_passed: true,
        bad_variant_passed: true,
        bad_variant_fail_reason: String::new(),
        expected_fail_reason: "lost_duplicates".to_string(),
        premises_satisfiable: true,
        ..Default::default()
    })
    .expect_err("both-passing oracle must fail");
    let (st, reason, _) = err.gate_details(GateStatus::Inconclusive, REASON_ORACLE_NOT_QUALIFIED);
    assert_eq!(st, GateStatus::Failed);
    assert_eq!(reason, REASON_ORACLE_NOT_QUALIFIED);

    // 3. Both failing -> INCONCLUSIVE.
    let both_fail_ctrl = OracleControl {
        oracle_id: "oracle-sort-both-fail".to_string(),
        good_witness_passed: false,
        bad_variant_passed: false,
        bad_variant_fail_reason: "broken_fixture".to_string(),
        expected_fail_reason: "lost_duplicates".to_string(),
        premises_satisfiable: true,
        ..Default::default()
    };
    let err = qualify_oracle(&both_fail_ctrl).expect_err("both-failing oracle must be inconclusive");
    let (st, reason, _) = err.gate_details(GateStatus::Failed, REASON_ORACLE_NOT_QUALIFIED);
    assert_eq!(st, GateStatus::Inconclusive);
    assert_eq!(reason, REASON_ORACLE_NOT_QUALIFIED);

    // 4. Failing for unintended reason -> FAILED.
    let err = qualify_oracle(&OracleControl {
        oracle_id: "oracle-sort-wrong-reason".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "panic_nil_deref".to_string(),
        expected_fail_reason: "lost_duplicates".to_string(),
        premises_satisfiable: true,
        ..Default::default()
    })
    .expect_err("wrong-reason negative control must fail");
    let (st, reason, _) = err.gate_details(GateStatus::Inconclusive, REASON_ORACLE_NOT_QUALIFIED);
    assert_eq!(st, GateStatus::Failed);
    assert_eq!(reason, REASON_ORACLE_NOT_QUALIFIED);

    // 5. Gate evaluator blocks both-passing as failed, both-failing as inconclusive, and missing oracle in B2 as inconclusive.
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("sort.go", "package s\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("sort.go", "package s\n// tweak\n")]);
    let manifest = e.make_manifest(&cand);
    let diff = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestSort"]);
    let out = e.make_impl_outcome(
        "run-r02",
        &cand,
        Some(&manifest),
        &spec_digest,
        e.passing_obs(&["pkg/TestSort"]),
    );

    let mut in_both_pass = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        manifest.clone(),
        diff.clone(),
        inv.clone(),
        out.clone(),
    );
    in_both_pass.oracle_controls = vec![OracleControl {
        oracle_id: "oracle-sort-constant".to_string(),
        good_witness_passed: true,
        bad_variant_passed: true,
        expected_fail_reason: "constant_output".to_string(),
        premises_satisfiable: true,
        ..Default::default()
    }];
    assert_gate_status(
        &e.evaluator.evaluate(&in_both_pass),
        GateStatus::Failed,
        REASON_ORACLE_NOT_QUALIFIED,
    );

    let mut in_both_fail = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        manifest.clone(),
        diff.clone(),
        inv.clone(),
        out.clone(),
    );
    in_both_fail.oracle_controls = vec![both_fail_ctrl];
    assert_gate_status(
        &e.evaluator.evaluate(&in_both_fail),
        GateStatus::Inconclusive,
        REASON_ORACLE_NOT_QUALIFIED,
    );

    let mut in_no_oracle = e.base_gate_input(&base, &cand, &spec_digest, manifest, diff, inv, out);
    in_no_oracle.oracle_controls = Vec::new();
    assert_gate_status(
        &e.evaluator.evaluate(&in_no_oracle),
        GateStatus::Inconclusive,
        REASON_ORACLE_NOT_QUALIFIED,
    );

    contract_registry::record_scenario(
        "R02",
        "sort oracle rejects both-pass/wrong-reason, returns inconclusive on both-fail and missing B2 oracle",
    );
}

// R03: Stricter precondition dropping a case, contradictory/unsatisfiable premises, or exposed held-out case.
#[test]
fn test_r03_vacuous_premises_and_exposed_hidden_case_excluded() {
    let e = TestEnv::new();

    let err = qualify_oracle(&OracleControl {
        oracle_id: "oracle-unsat".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "wrong".to_string(),
        expected_fail_reason: "wrong".to_string(),
        premises_satisfiable: false,
        empty_domain_approved: false,
        ..Default::default()
    })
    .expect_err("unsatisfiable premise must fail");
    let (st, reason, _) = err.gate_details(GateStatus::Inconclusive, REASON_ORACLE_NOT_QUALIFIED);
    assert_eq!(st, GateStatus::Failed);
    assert_eq!(reason, REASON_ORACLE_NOT_QUALIFIED);

    let err = qualify_oracle(&OracleControl {
        oracle_id: "oracle-hidden-leaked".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "wrong".to_string(),
        expected_fail_reason: "wrong".to_string(),
        premises_satisfiable: true,
        is_held_out: true,
        exposed_to_agent: true,
        ..Default::default()
    })
    .expect_err("exposed held-out oracle must fail");
    let (st, reason, _) = err.gate_details(GateStatus::Inconclusive, REASON_ORACLE_NOT_QUALIFIED);
    assert_eq!(st, GateStatus::Failed);
    assert_eq!(reason, REASON_ORACLE_NOT_QUALIFIED);

    let inv = e.default_inventory(&["pkg/TestDomainA", "pkg/TestDomainB"]);
    let obs = e.passing_obs(&["pkg/TestDomainA"]);
    let reconcile = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: inv,
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: obs,
            observed_by_candidate: false,
        })
        .expect("reconcile_inventory");
    assert!(!reconcile.passed);
    assert_eq!(reconcile.missing_cases, vec!["pkg/TestDomainB".to_string()]);

    contract_registry::record_scenario(
        "R03",
        "unsatisfiable premises rejected, exposed held-out oracle excluded, dropped domain case flagged missing",
    );
}

// R04: Spec+code in one PR followed by code-only fix preserves semantic approval with ZERO detached waivers.
#[test]
fn test_r04_spec_and_code_followed_by_code_only_fix_preserves_approval() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let new_spec = sha256_hex(b"spec-v2");
    let base = commit_files(
        &e.repo_dir,
        "base",
        &[
            ("app.go", "package app\nfunc V() int { return 1 }\n"),
            ("go.mod", "module example.com/app\n\ngo 1.24\n"),
        ],
    );
    let cand1 = commit_files(
        &e.repo_dir,
        "spec+code",
        &[
            ("app.go", "package app\nfunc V() int { return 2 }\n"),
            (".oath/spec-chain/s.md", "spec v2\n"),
        ],
    );
    let key = oath_core::types::AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-4".to_string(),
    };
    e.review_store
        .record_event(e.make_approved_assignment(
            key.clone(),
            ".oath/spec-chain/s.md",
            Counter(1),
            None,
            "ev-r04-approve",
            &parent_spec,
            &new_spec,
            "sshsig:alice-r04",
            e.now,
        ))
        .expect("record approved");
    let snap = e.review_store.snapshot("snap-r04", &[key]);
    let inv = e.default_inventory(&["pkg/TestApp"]);

    let m1 = e.make_manifest(&cand1);
    let d1 = e.make_diff(&base, &cand1);
    let out1 = e.make_impl_outcome(
        "run-r04-1",
        &cand1,
        Some(&m1),
        &new_spec,
        e.passing_obs(&["pkg/TestApp"]),
    );
    let mut in1 = e.base_gate_input(&base, &cand1, &new_spec, m1, d1, inv.clone(), out1);
    in1.parent_spec_digest = parent_spec.clone();
    in1.candidate_spec_digest = new_spec.clone();
    in1.assignment_snapshot = snap.clone();

    let r1 = e.evaluator.evaluate(&in1);
    assert_gate_status(&r1, GateStatus::Eligible, REASON_OK);
    let r1_rec = r1.receipt.as_ref().unwrap();
    assert!(
        r1_rec.waiver_refs.as_deref().unwrap_or(&[]).is_empty(),
        "routine approved spec+code PR should need zero waivers, got {:?}",
        r1_rec.waiver_refs
    );

    let cand2 = commit_files(
        &e.repo_dir,
        "code-only fix",
        &[("app.go", "package app\nfunc V() int { return 3 }\n")],
    );
    let m2 = e.make_manifest(&cand2);
    let d2 = e.make_diff(&base, &cand2);
    let out2 = e.make_impl_outcome(
        "run-r04-2",
        &cand2,
        Some(&m2),
        &new_spec,
        e.passing_obs(&["pkg/TestApp"]),
    );
    let mut in2 = e.base_gate_input(&base, &cand2, &new_spec, m2, d2, inv.clone(), out2);
    in2.parent_spec_digest = parent_spec.clone();
    in2.candidate_spec_digest = new_spec.clone();
    in2.assignment_snapshot = snap.clone();

    let r2 = e.evaluator.evaluate(&in2);
    assert_gate_status(&r2, GateStatus::Eligible, REASON_OK);
    let r2_rec = r2.receipt.as_ref().unwrap();
    let r1_refs = r1_rec.approval_refs.as_deref().unwrap_or(&[]);
    let r2_refs = r2_rec.approval_refs.as_deref().unwrap_or(&[]);
    assert!(!r2_refs.is_empty() && r2_refs[0] == r1_refs[0]);

    let cand3 = commit_files(
        &e.repo_dir,
        "control change 1",
        &[("go.mod", "module example.com/app\n\ngo 1.25\n")],
    );
    let m3 = e.make_manifest(&cand3);
    let d3 = e.make_diff(&base, &cand3);
    let diff_res3 = e
        .pol_engine
        .classify_diff(Some(&e.pol), &d3, Some(&m3))
        .expect("classify_diff 3");
    let w3 = e.make_valid_waiver(
        &base,
        &cand3,
        &m3.tree_oid,
        &diff_res3.diff_digest,
        &parent_spec,
        &new_spec,
        diff_res3.control_paths_touched.unwrap_or_default(),
    );

    let cand4 = commit_files(
        &e.repo_dir,
        "control change 2",
        &[("app.go", "package app\nfunc V() int { return 4 }\n")],
    );
    let m4 = e.make_manifest(&cand4);
    let d4 = e.make_diff(&base, &cand4);
    let out4 = e.make_impl_outcome(
        "run-r04-4",
        &cand4,
        Some(&m4),
        &new_spec,
        e.passing_obs(&["pkg/TestApp"]),
    );
    let mut in4 = e.base_gate_input(&base, &cand4, &new_spec, m4.clone(), d4.clone(), inv, out4);
    in4.parent_spec_digest = parent_spec.clone();
    in4.candidate_spec_digest = new_spec.clone();
    in4.assignment_snapshot = snap;
    let w3_id = w3.waiver_id.clone();
    in4.waivers = vec![Some(w3)];
    in4.verified_waiver_signers
        .insert(w3_id, vec![e.maint_id.clone()]);
    assert_gate_status(
        &e.evaluator.evaluate(&in4),
        GateStatus::ReviewRequired,
        REASON_WAIVER_INVALID,
    );

    let diff_res4 = e
        .pol_engine
        .classify_diff(Some(&e.pol), &d4, Some(&m4))
        .expect("classify_diff 4");
    let w4 = e.make_valid_waiver(
        &base,
        &cand4,
        &m4.tree_oid,
        &diff_res4.diff_digest,
        &parent_spec,
        &new_spec,
        diff_res4.control_paths_touched.unwrap_or_default(),
    );
    let w4_id = w4.waiver_id.clone();
    in4.waivers = vec![Some(w4)];
    in4.verified_waiver_signers.clear();
    in4.verified_waiver_signers
        .insert(w4_id, vec![e.maint_id.clone()]);
    let r4 = e.evaluator.evaluate(&in4);
    assert_gate_status(&r4, GateStatus::Eligible, REASON_OK);

    contract_registry::record_scenario(
        "R04",
        "spec+code and code-only follow-up preserve semantic approval with zero waivers; real control waivers require reissuance on scope change",
    );
}

// R07: Assurance downgrade blocked end-to-end; voluntary deeper run does not raise floor.
#[test]
fn test_r07_assurance_downgrade_blocked_and_voluntary_deeper_run_no_new_floor() {
    let mut e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("r07.go", "package r07\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("r07.go", "package r07\n// ok\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);

    e.pol.hard_floors = AssuranceDimensions {
        min_isolation_tier: IsolationTier::Tier2 as i32,
        require_verified_tier2: true,
        oracle_independence: "protected_blackbox".to_string(),
        evidence_kind: "go_test_json".to_string(),
        coverage_mode: "enumerated".to_string(),
        min_bound: Counter(10),
        replay_required: true,
        allowed_assumptions: Some(vec!["safe_a".to_string()]),
        allowed_axioms: Some(vec!["propext".to_string()]),
        qualified_checkers: Some(vec!["gotest".to_string()]),
        ..Default::default()
    };
    let mut inv = e.default_inventory(&["pkg/TestFloor"]);
    inv.cases[0].commitment = e.pol.hard_floors.clone();

    let make_good_out = |run_id: &str| {
        let mut o = e.make_impl_outcome(
            run_id,
            &cand,
            Some(&m),
            &spec_digest,
            e.passing_obs(&["pkg/TestFloor"]),
        );
        o.bounds = Counter(10);
        o.replay_status = "replayed".to_string();
        o.observed_assumptions = Some(vec!["safe_a".to_string()]);
        o.observed_axioms = Some(vec!["propext".to_string()]);
        o
    };

    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand,
            &spec_digest,
            m.clone(),
            d.clone(),
            inv.clone(),
            make_good_out("run-ok"),
        )),
        GateStatus::Eligible,
        REASON_OK,
    );

    type OutcomeMutator = Box<dyn Fn(&mut oath_core::types::VerifierOutcome)>;
    let downgrades: Vec<(&str, OutcomeMutator)> = vec![
        (
            "oracle_candidate_self",
            Box::new(|o| o.oracle_independence = "candidate_self".to_string()),
        ),
        (
            "evidence_kind_mismatch",
            Box::new(|o| o.evidence_kind = "fake_stdout".to_string()),
        ),
        ("bounds_reduced", Box::new(|o| o.bounds = Counter(5))),
        (
            "replay_unreplayed",
            Box::new(|o| o.replay_status = "unreplayed".to_string()),
        ),
        (
            "extra_assumption",
            Box::new(|o| {
                o.observed_assumptions =
                    Some(vec!["safe_a".to_string(), "unapproved_magic".to_string()])
            }),
        ),
        (
            "forbidden_axiom_sorryAx",
            Box::new(|o| o.observed_axioms = Some(vec!["propext".to_string(), "sorryAx".to_string()])),
        ),
        (
            "rogue_checker",
            Box::new(|o| o.checker_id = "rogue-checker".to_string()),
        ),
        (
            "incomparable_proof_replay_for_blackbox",
            Box::new(|o| o.oracle_independence = "proof_replay".to_string()),
        ),
    ];
    for (name, mutate) in downgrades {
        let mut bad_out = make_good_out(&format!("run-bad-{name}"));
        mutate(&mut bad_out);
        let res = e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand,
            &spec_digest,
            m.clone(),
            d.clone(),
            inv.clone(),
            bad_out,
        ));
        assert_ne!(
            res.status,
            GateStatus::Eligible,
            "downgrade {name} MUST NOT be eligible through Evaluator"
        );
    }

    // P0-09: JSON roundtrip of empty Vec preserves "zero axioms allowed" (Some([]), not None).
    let zero_ax = AssuranceDimensions {
        allowed_axioms: Some(Vec::new()),
        allowed_assumptions: Some(Vec::new()),
        ..Default::default()
    };
    let raw_zero = serde_json::to_vec(&zero_ax).expect("marshal zero_ax");
    let rt_zero: AssuranceDimensions = serde_json::from_slice(&raw_zero).expect("unmarshal zero_ax");
    assert!(
        rt_zero.allowed_axioms.is_some() && rt_zero.allowed_assumptions.is_some(),
        "P0-09 regression: empty AllowedAxioms/AllowedAssumptions turned into None on JSON roundtrip"
    );
    let obs_sorry = AssuranceDimensions {
        allowed_axioms: Some(vec!["sorryAx".to_string()]),
        ..Default::default()
    };
    assert!(
        !check_assurance_downgrade(&rt_zero, &obs_sorry, &AssuranceDimensions::default()).is_empty(),
        "P0-09 regression: zero-allowed axioms must reject sorryAx after JSON roundtrip"
    );

    // P0-10: Conflicting case commitment vs HardFloors fails reconcile_inventory.
    let mut conflict_inv = e.default_inventory(&["pkg/TestFloor"]);
    conflict_inv.cases[0].commitment = e.pol.hard_floors.clone();
    conflict_inv.cases[0].commitment.evidence_kind = "wrong_kind".to_string();
    let reconcile_bad = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: conflict_inv,
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: e.passing_obs(&["pkg/TestFloor"]),
            observed_by_candidate: false,
        })
        .expect("reconcile conflict");
    assert!(
        !reconcile_bad.passed && !reconcile_bad.downgrade_reasons.is_empty(),
        "P0-10 regression: conflicting HardFloors commitment must fail reconcile_inventory"
    );

    // Voluntary deeper run (Tier3, bound 100) passes and does NOT raise committed floor in next_inventory.
    let mut deep_out = make_good_out("run-deep");
    deep_out.actual_isolation_tier = IsolationTier::Tier3;
    deep_out.actual_isolation_props.held_out_controller = true;
    deep_out.bounds = Counter(100);
    let deep_res = e
        .evaluator
        .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, deep_out));
    assert_gate_status(&deep_res, GateStatus::Eligible, REASON_OK);
    let next_commit = &deep_res.receipt.as_ref().unwrap().next_inventory.cases[0].commitment;
    assert_eq!(next_commit.min_isolation_tier, IsolationTier::Tier2 as i32);
    assert_eq!(next_commit.min_bound, Counter(10));

    contract_registry::record_scenario(
        "R07",
        "gate blocks all assurance downgrades end-to-end (incl. axioms/assumptions/oracle/checker/bounds/replay), preserves empty slices on JSON roundtrip, and keeps voluntary depth from raising floor",
    );
}

// R08: Newly discovered leaf retained on next transition; active retired case retains ORIGINAL commitment.
#[test]
fn test_r08_retained_discovered_leaf_and_active_retired_case() {
    let e = TestEnv::new();
    let high_commitment = AssuranceDimensions {
        min_isolation_tier: IsolationTier::Tier3 as i32,
        require_verified_tier2: true,
        oracle_independence: "held_out".to_string(),
        evidence_kind: "go_test_json".to_string(),
        coverage_mode: "enumerated".to_string(),
        min_bound: Counter(50),
        replay_required: true,
        ..Default::default()
    };
    let mut accepted = e.default_inventory(&["pkg/TestExisting", "pkg/TestActiveRetired"]);
    accepted.cases[1].commitment = high_commitment;

    let obs1 = e.passing_obs(&["pkg/TestExisting", "pkg/TestActiveRetired", "pkg/TestSub/leaf_a"]);
    let mut retires = std::collections::BTreeMap::new();
    retires.insert("pkg/TestActiveRetired".to_string(), false);
    let r1 = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: accepted,
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: retires,
            approved_additions: Vec::new(),
            observed_cases: obs1,
            observed_by_candidate: false,
        })
        .expect("r1 reconcile");
    assert!(r1.passed);

    let mut found_retired = false;
    let mut found_leaf = false;
    for c in &r1.next_inventory.cases {
        if c.id == "pkg/TestActiveRetired" {
            found_retired = true;
            assert_eq!(c.commitment.min_isolation_tier, IsolationTier::Tier3 as i32);
            assert_eq!(c.commitment.oracle_independence, "held_out");
            assert_eq!(c.commitment.min_bound, Counter(50));
        }
        if c.id == "pkg/TestSub/leaf_a" {
            found_leaf = true;
        }
    }
    assert!(found_retired && found_leaf);

    let obs2 = e.passing_obs(&["pkg/TestExisting", "pkg/TestActiveRetired"]);
    let r2 = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: r1.next_inventory,
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: obs2,
            observed_by_candidate: false,
        })
        .expect("r2 reconcile");
    assert!(!r2.passed);
    assert_eq!(r2.missing_cases, vec!["pkg/TestSub/leaf_a".to_string()]);

    contract_registry::record_scenario(
        "R08",
        "newly discovered leaf retained across transitions; active retired case retains original Tier3/held_out/50 commitment",
    );
}

// R10: Failure report alone changes no policy; confirmed case enters via forward-only history.
#[test]
fn test_r10_failure_report_alone_no_policy_change_and_forward_only_regression() {
    let e = TestEnv::new();
    let orig_pol_bytes = serde_json::to_vec(&e.pol).unwrap();
    let orig_digest = e.pol.digest.clone();

    let inv = e.default_inventory(&["pkg/TestBase"]);
    let mut obs_fail = e.passing_obs(&["pkg/TestBase"]);
    obs_fail[0].status = oath_core::types::CaseOutcomeStatus::Fail;
    let r_fail = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: inv.clone(),
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: obs_fail,
            observed_by_candidate: false,
        })
        .expect("reconcile fail");
    assert!(!r_fail.passed);
    assert_eq!(serde_json::to_vec(&e.pol).unwrap(), orig_pol_bytes);
    assert_eq!(e.pol.digest, orig_digest);

    let signed_req = e.default_inventory(&["pkg/TestRegression1"]);
    let r_next = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: inv,
            signed_requirements: signed_req,
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: e.passing_obs(&["pkg/TestBase", "pkg/TestRegression1"]),
            observed_by_candidate: false,
        })
        .expect("forward-only regression addition");
    assert!(r_next.passed);

    let r_drop = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: r_next.next_inventory,
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: e.passing_obs(&["pkg/TestBase"]),
            observed_by_candidate: false,
        })
        .expect("reconcile drop");
    assert!(!r_drop.passed);

    contract_registry::record_scenario(
        "R10",
        "failure report leaves policy unchanged; confirmed regression enters via forward-only history and is retained",
    );
}

// R13: Executable baseline on B; timeout cannot substitute; failing assertion remains accounted for.
#[test]
fn test_r13_executable_baseline_on_b_and_timeout_cannot_substitute() {
    let e = TestEnv::new();

    let mode = validate_enrollment(&EnrollmentRequest {
        profile: "go-core".to_string(),
        root_manifest_absent_on_b: false,
        has_predecessor_or_history: false,
        has_inherited_obligations: false,
        baseline_lost: false,
        technical_impossibility: false,
        impossibility_evidence: String::new(),
        baseline_ran_on_b: true,
        baseline_timed_out: false,
        independent_inventory: None,
        candidate_derived_list: false,
        migration_mapped_and_auth: false,
    })
    .expect("executable baseline on B");
    assert_eq!(mode, EnrollmentMode::ExecutableOnB);

    let err = validate_enrollment(&EnrollmentRequest {
        profile: "go-core".to_string(),
        root_manifest_absent_on_b: false,
        has_predecessor_or_history: false,
        has_inherited_obligations: false,
        baseline_lost: false,
        technical_impossibility: false,
        impossibility_evidence: String::new(),
        baseline_ran_on_b: false,
        baseline_timed_out: true,
        independent_inventory: Some(Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            ..Default::default()
        }),
        candidate_derived_list: false,
        migration_mapped_and_auth: false,
    })
    .expect_err("timeout substitute must fail");
    let (_, reason, _) = err.gate_details(GateStatus::Inconclusive, "");
    assert_eq!(reason, REASON_BASELINE_UNAVAILABLE);

    let err = validate_enrollment(&EnrollmentRequest {
        profile: "go-core".to_string(),
        root_manifest_absent_on_b: false,
        has_predecessor_or_history: false,
        has_inherited_obligations: false,
        baseline_lost: false,
        technical_impossibility: false,
        impossibility_evidence: String::new(),
        baseline_ran_on_b: false,
        baseline_timed_out: false,
        independent_inventory: None,
        candidate_derived_list: false,
        migration_mapped_and_auth: false,
    })
    .expect_err("unavailable runner must fail");
    let (_, reason, _) = err.gate_details(GateStatus::Inconclusive, "");
    assert_eq!(reason, REASON_BASELINE_UNAVAILABLE);

    let inv = e.default_inventory(&["pkg/TestBaselineA"]);
    let mut obs = e.passing_obs(&["pkg/TestBaselineA"]);
    obs[0].status = oath_core::types::CaseOutcomeStatus::Fail;
    let rr = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: inv,
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: obs,
            observed_by_candidate: false,
        })
        .expect("reconcile failing baseline");
    assert!(!rr.passed && rr.failed_cases.len() == 1);

    contract_registry::record_scenario(
        "R13",
        "executable baseline accepted, timeout/unavailable runner rejected, failing assertion accounted for",
    );
}

// R14: Distinguish greenfield genuinely-new-area from incompatible toolchain migration.
#[test]
fn test_r14_greenfield_enrollment_vs_incompatible_migration() {
    let e = TestEnv::new();
    let indep_inv = e.default_inventory(&["newpkg/TestInit"]);

    let mode = validate_enrollment(&EnrollmentRequest {
        profile: "new-area".to_string(),
        root_manifest_absent_on_b: true,
        has_predecessor_or_history: false,
        has_inherited_obligations: false,
        baseline_lost: false,
        technical_impossibility: true,
        impossibility_evidence: "directory did not exist on B".to_string(),
        baseline_ran_on_b: false,
        baseline_timed_out: false,
        independent_inventory: Some(indep_inv.clone()),
        candidate_derived_list: false,
        migration_mapped_and_auth: false,
    })
    .expect("greenfield enrollment");
    assert_eq!(mode, EnrollmentMode::GenuinelyNewArea);

    let empty_inv = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        ..Default::default()
    };
    assert!(
        validate_enrollment(&EnrollmentRequest {
            profile: "empty-area".to_string(),
            root_manifest_absent_on_b: true,
            has_predecessor_or_history: false,
            has_inherited_obligations: false,
            baseline_lost: false,
            technical_impossibility: true,
            impossibility_evidence: "new".to_string(),
            baseline_ran_on_b: false,
            baseline_timed_out: false,
            independent_inventory: Some(empty_inv),
            candidate_derived_list: false,
            migration_mapped_and_auth: false,
        })
        .is_err(),
        "empty IndependentInventory must be rejected"
    );

    let err = validate_enrollment(&EnrollmentRequest {
        profile: "lost-area".to_string(),
        root_manifest_absent_on_b: true,
        has_predecessor_or_history: false,
        has_inherited_obligations: false,
        baseline_lost: true,
        technical_impossibility: true,
        impossibility_evidence: "old CI logs purged".to_string(),
        baseline_ran_on_b: false,
        baseline_timed_out: false,
        independent_inventory: Some(indep_inv.clone()),
        candidate_derived_list: false,
        migration_mapped_and_auth: false,
    })
    .expect_err("lost baseline must fail");
    let (_, reason, _) = err.gate_details(GateStatus::Inconclusive, "");
    assert_eq!(reason, REASON_BASELINE_UNAVAILABLE);

    let err = validate_enrollment(&EnrollmentRequest {
        profile: "cand-area".to_string(),
        root_manifest_absent_on_b: true,
        has_predecessor_or_history: false,
        has_inherited_obligations: false,
        baseline_lost: false,
        technical_impossibility: true,
        impossibility_evidence: "new".to_string(),
        baseline_ran_on_b: false,
        baseline_timed_out: false,
        independent_inventory: Some(indep_inv.clone()),
        candidate_derived_list: true,
        migration_mapped_and_auth: false,
    })
    .expect_err("candidate-derived inventory must fail");
    assert!(matches!(
        err,
        OathError::Gate {
            status: GateStatus::PolicyViolation,
            ..
        }
    ));

    for mapped in [false, true] {
        let err = validate_enrollment(&EnrollmentRequest {
            profile: "rust-nextest".to_string(),
            root_manifest_absent_on_b: false,
            has_predecessor_or_history: true,
            has_inherited_obligations: true,
            baseline_lost: false,
            technical_impossibility: true,
            impossibility_evidence: "toolchain upgraded from 1.75 to 1.85".to_string(),
            baseline_ran_on_b: false,
            baseline_timed_out: false,
            independent_inventory: Some(indep_inv.clone()),
            candidate_derived_list: false,
            migration_mapped_and_auth: mapped,
        })
        .expect_err("migration must stay blocked in Core");
        let (_, reason, _) = err.gate_details(GateStatus::Inconclusive, "");
        assert_eq!(reason, REASON_MIGRATION_UNSUPPORTED);
    }

    contract_registry::record_scenario(
        "R14",
        "greenfield enrollment requires non-empty independent inventory; lost baseline returns baseline_unavailable; incompatible migration stays blocked in Core",
    );
}

// R18: Extra input under unchanged rule retained without requalification;
// changed criterion requires discriminating positive + negative controls.
#[test]
fn test_r18_extra_input_retained_and_changed_criterion_requires_controls() {
    let e = TestEnv::new();
    let inv = e.default_inventory(&["pkg/TestRule1"]);
    let obs = e.passing_obs(&["pkg/TestRule1", "pkg/TestRule1_ExtraEdgeCase"]);
    let rr = e
        .pol_engine
        .reconcile_inventory(&oath_core::types::InventoryReconcileInput {
            policy: Some(e.pol.clone()),
            target_platform: test_platform(),
            accepted_inventory: inv,
            signed_requirements: Inventory::default(),
            authorized_renames: Default::default(),
            authorized_retires: Default::default(),
            approved_additions: Vec::new(),
            observed_cases: obs,
            observed_by_candidate: false,
        })
        .expect("reconcile extra input");
    assert!(rr.passed);
    assert_eq!(rr.next_inventory.cases.len(), 2);

    let err = qualify_oracle(&OracleControl {
        oracle_id: "criterion-v2".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: String::new(),
        expected_fail_reason: String::new(),
        premises_satisfiable: true,
        ..Default::default()
    })
    .expect_err("changed criterion without negative fail reason must fail");
    let (st, reason, _) = err.gate_details(GateStatus::Inconclusive, REASON_ORACLE_NOT_QUALIFIED);
    assert_eq!(st, GateStatus::Failed);
    assert_eq!(reason, REASON_ORACLE_NOT_QUALIFIED);

    let (st, reason) = qualify_oracle(&OracleControl {
        oracle_id: "criterion-v2".to_string(),
        good_witness_passed: true,
        bad_variant_passed: false,
        bad_variant_fail_reason: "boundary_off_by_one".to_string(),
        expected_fail_reason: "boundary_off_by_one".to_string(),
        premises_satisfiable: true,
        ..Default::default()
    })
    .expect("qualified changed criterion");
    assert_eq!(st, GateStatus::Eligible);
    assert_eq!(reason, REASON_OK);

    contract_registry::record_scenario(
        "R18",
        "extra input retained without requalification; changed criterion requires discriminating positive+negative controls",
    );
}
