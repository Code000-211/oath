mod contract_phase_helpers;
mod contract_registry;

use chrono::{TimeZone, Utc};
use contract_phase_helpers::{
    assert_gate_status, make_contract_graph_base, make_formal_outcome, make_node,
    make_observed_case, micropi_graph, sha256_str, test_platform, EvidenceEnvelopeVerifier,
    TEST_PROJECT_ID,
};
use oath_core::diff::GitDiffEntry;
use oath_core::profiles::formal_design::{
    derive_obligations, derive_obligations_with_prior, evaluate_profile_evidence,
    DerivedObligation, CHECK_BLACKBOX_TESTS, CHECK_PREMISE_SAT, CHECK_UI_BEHAVIOR,
};
use oath_core::profiles::micropi::{
    can_share_blind_reconstruction, convert_auditor_vote_to_test_result, reload_session,
    AuditHistoryEntry, AuditorVote, BoundAnswer, CaptureParams, DynamicCatalog,
    FormalWorkflowSession, SpecCoverageReconciler, StaticIndexScanner, StoredProjection,
    VerifyController, PURPOSE_SPEC_COV_FULL, PURPOSE_SPEC_COV_PARTIAL,
};
use oath_core::profiles::project_rules::evaluate_cargo_version_bump;
use oath_core::spec::{
    compute_affected_closure, generate_roundtrip_queries, verify_strict_lineage, ContractGraph,
    DomainFact, InterfaceCase, NodeType, RoundtripInput, SpecLineageLink, StatementMapping,
    StrictConfig, UIAssertion, SCHEMA_VERSION_SPEC_CHANGE,
};
use oath_core::types::{
    CaseOutcomeStatus, GateStatus, InTotoStatement, InTotoSubject, IsolationTier,
    SignerIdentity, VerifierOutcome, IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_SPEC_CHANGE,
    REASON_SPEC_ADVANCED, SSHSIG_NAMESPACE_SPEC,
};
use oath_evidence::{
    decode_strict_json, generate_ed25519_keypair, parse_openssh_public_key, sign_statement,
};
use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::thread;
use tempfile::TempDir;

// R05: Changed child guarantee, domain fact, edge endpoint, or removed dependency
// recomputes affected parents, edges, and transitive dependents from BOTH old & proposed
// graphs; preserves unrelated decisions; no stale evidence survives.
#[test]
fn test_r05_contract_graph_affected_closure() {
    let old_g = make_contract_graph_base();
    let mut new_g = make_contract_graph_base();
    // 1. Mutate child guarantee & domain fact F_A.
    new_g.revision = "rev-2".to_string();
    new_g.domain_facts[0].content = "int128 bounds".to_string();
    new_g.nodes[1].guarantees = vec!["g-a-v2".to_string()];

    let cl = compute_affected_closure(&old_g, &new_g).expect("compute_affected_closure");
    for must_affect in ["RULE_A", "PARENT", "DEP_A"] {
        assert!(
            cl.is_node_affected(must_affect),
            "expected node {must_affect} affected, got {:?}",
            cl.affected_node_ids
        );
    }
    assert!(cl.is_edge_affected("E_A_DEP"));
    assert!(
        !cl.is_node_affected("INDEP_C"),
        "unrelated node INDEP_C should be preserved"
    );

    // 2. Removed dependency edge recomputes old provider/consumer/parent from BOTH old & new graphs.
    let mut rm_g = make_contract_graph_base();
    rm_g.edges.clear();
    let cl_rm =
        compute_affected_closure(&old_g, &rm_g).expect("compute_affected_closure removed edge");
    assert!(
        cl_rm.is_edge_affected("E_A_DEP")
            && cl_rm.is_node_affected("DEP_A")
            && cl_rm.is_node_affected("RULE_A"),
        "removed edge must invalidate old endpoints, got {cl_rm:?}"
    );
    assert!(!cl_rm.is_node_affected("INDEP_C"));

    contract_registry::record_scenario(
        "R05",
        "changed child guarantee, domain fact, and removed edge recompute affected parents/edges/dependents across both graphs while preserving unrelated node",
    );
}

// R06: Missing formal check kind (premise_sat), unrelated equivalence query,
// untested UI behavior (platform/tolerances), or missing interface blackbox_tests
// blocks even when all other checks pass.
#[test]
fn test_r06_formal_design_missing_obligations_block() {
    let mut leaf1 = make_node("LEAF1", NodeType::FormalLeaf, "invariant holds");
    leaf1.required_cases = vec!["fix-1".to_string()];

    let mut ui1 = make_node("UI1", NodeType::UIBehavior, "button layout");
    ui1.platform = "linux/amd64".to_string();
    ui1.tolerances = "px<=1".to_string();
    ui1.required_cases = vec!["ui-1".to_string()];
    ui1.ui_assertions = vec![UIAssertion {
        id: "ua-1".to_string(),
        kind: "rendering".to_string(),
        condition: "visible".to_string(),
    }];

    let mut iface1 = make_node("IFACE1", NodeType::InterfaceContract, "api contract");
    iface1.required_cases = vec![
        "IFACE1/success".to_string(),
        "IFACE1/boundary".to_string(),
        "IFACE1/error".to_string(),
    ];
    iface1.interface_cases = vec![
        InterfaceCase {
            id: "ic-1".to_string(),
            category: "success".to_string(),
            summary: "200 OK".to_string(),
        },
        InterfaceCase {
            id: "ic-2".to_string(),
            category: "boundary".to_string(),
            summary: "max payload".to_string(),
        },
        InterfaceCase {
            id: "ic-3".to_string(),
            category: "error".to_string(),
            summary: "400 invalid".to_string(),
        },
    ];

    let g = ContractGraph {
        schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        graph_id: "g-r06".to_string(),
        revision: "rev-1".to_string(),
        nodes: vec![leaf1, ui1, iface1],
        ..Default::default()
    };
    let obls = derive_obligations(&g).expect("derive_obligations");
    let cand = "1111111111111111111111111111111111111111";

    let build_all = |skip_check_kind: &str, skip_node: &str, corrupt_query: bool| {
        let mut design = Vec::new();
        let mut impls = Vec::new();
        for o in &obls {
            if !skip_check_kind.is_empty()
                && o.check_kind == skip_check_kind
                && (skip_node.is_empty() || o.node_id == skip_node)
            {
                continue;
            }
            let mut out = make_formal_outcome(o, cand, true);
            if corrupt_query && o.check_kind == CHECK_PREMISE_SAT && out.design.is_some() {
                out.purpose = "unrelated_equiv".to_string();
            }
            if o.subject_kind == oath_core::types::SubjectKind::Design {
                design.push(out);
            } else {
                impls.push(out);
            }
        }
        (design, impls)
    };

    fn refs(v: &[VerifierOutcome]) -> Vec<&VerifierOutcome> {
        v.iter().collect()
    }

    // Positive baseline.
    let (d_all, i_all) = build_all("", "", false);
    let ev_ok = evaluate_profile_evidence(&obls, &refs(&d_all), &refs(&i_all), cand)
        .expect("evaluate_profile_evidence");
    assert!(ev_ok.passed, "expected full obligations pass, got {ev_ok:?}");

    // Missing premise_sat blocks.
    let (d, i) = build_all(CHECK_PREMISE_SAT, "LEAF1", false);
    assert!(!evaluate_profile_evidence(&obls, &refs(&d), &refs(&i), cand).unwrap().passed);

    // Unrelated equivalence query blocks.
    let (d, i) = build_all("", "", true);
    assert!(!evaluate_profile_evidence(&obls, &refs(&d), &refs(&i), cand).unwrap().passed);

    // Untested UI behavior blocks.
    let (d, i) = build_all(CHECK_UI_BEHAVIOR, "UI1", false);
    assert!(!evaluate_profile_evidence(&obls, &refs(&d), &refs(&i), cand).unwrap().passed);

    // Missing interface blackbox_tests blocks.
    let (d, i) = build_all(CHECK_BLACKBOX_TESTS, "IFACE1", false);
    assert!(!evaluate_profile_evidence(&obls, &refs(&d), &refs(&i), cand).unwrap().passed);

    // Non-distinct interface category cases must block.
    let (d_same, mut i_same) = build_all("", "", false);
    let plat = test_platform();
    for out in &mut i_same {
        if out.purpose == CHECK_BLACKBOX_TESTS
            && let Some(imp) = out.implementation.as_mut()
        {
            imp.observed_cases = Some(
                ["IFACE1/success", "IFACE1/success-2", "IFACE1/success-3"]
                    .iter()
                    .map(|id| make_observed_case(id, "pkg", &out.purpose, CaseOutcomeStatus::Pass, &plat))
                    .collect(),
            );
        }
    }
    assert!(!evaluate_profile_evidence(&obls, &refs(&d_same), &refs(&i_same), cand).unwrap().passed);

    // Exact prefix matching: leaf-10 does NOT satisfy leaf-1.
    let prefix_graph = ContractGraph {
        schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        graph_id: "g-r06-prefix".to_string(),
        revision: "rev-1".to_string(),
        nodes: vec![make_node("leaf-1", NodeType::FormalLeaf, "leaf 1")],
        ..Default::default()
    };
    let prefix_obls = derive_obligations(&prefix_graph).expect("derive_obligations prefix");
    let mut p_design = Vec::new();
    let mut p_impl = Vec::new();
    for o in &prefix_obls {
        let mut out = make_formal_outcome(o, cand, true);
        if o.subject_kind == oath_core::types::SubjectKind::Design {
            p_design.push(out);
        } else {
            out.implementation.as_mut().unwrap().observed_cases = Some(vec![
                make_observed_case("leaf-10/fixture", "pkg", &o.check_kind, CaseOutcomeStatus::Pass, &plat),
            ]);
            p_impl.push(out);
        }
    }
    assert!(!evaluate_profile_evidence(&prefix_obls, &refs(&p_design), &refs(&p_impl), cand).unwrap().passed);

    // Strict outcome invariants each block.
    type OutcomeMut = (&'static str, fn(&mut VerifierOutcome));
    let mutations: [OutcomeMut; 6] = [
        ("incomplete", |o| o.complete = false),
        ("non_independent", |o| o.independent_observer = false),
        ("tier1_not_tier2", |o| o.actual_isolation_tier = IsolationTier::Tier1),
        ("unverified_tier2", |o| o.actual_isolation_props.network_denied = false),
        ("unreplayed_status", |o| o.replay_status = "unreplayed".to_string()),
        ("empty_salt", |o| o.salt.clear()),
    ];
    for (name, mutate) in mutations {
        let (mut d_bad, i_bad) = build_all("", "", false);
        assert!(!d_bad.is_empty());
        mutate(&mut d_bad[0]);
        assert!(
            !evaluate_profile_evidence(&obls, &refs(&d_bad), &refs(&i_bad), cand).unwrap().passed,
            "strict formal-design check {name} must block"
        );
    }

    // Freeze-Review §3: pre-approval local checks stay blocking when stored eval is missing or stale.
    let mut r06_sess = FormalWorkflowSession::new("obj-r06", "g-r06", true, &g)
        .expect("FormalWorkflowSession::new");
    let (ok, gaps) = r06_sess.can_approve_plan(true);
    assert!(!ok && !gaps.is_empty());
    let mut r06_g2 = g.clone();
    r06_g2.revision = "rev-2".to_string();
    r06_sess.revise_free_text(&r06_g2).expect("revise_free_text");
    r06_sess.record_stored_evaluation("rev-1", true, &[]);
    let (ok, gaps) = r06_sess.can_approve_plan(true);
    assert!(!ok && !gaps.is_empty());
    r06_sess.record_stored_evaluation("rev-2", true, &[]);
    let (ok, gaps) = r06_sess.can_approve_plan(true);
    assert!(!ok && !gaps.is_empty());
    r06_sess
        .freeze_draft_for_approval()
        .expect("freeze_draft_for_approval");
    let (ok, gaps) = r06_sess.can_approve_plan(true);
    assert!(ok && gaps.is_empty());

    contract_registry::record_scenario(
        "R06",
        "missing premise_sat, unrelated query type, untested ui_behavior, missing/non-distinct interface blackbox_tests, prefix mismatch (leaf-10 vs leaf-1), strict outcome invariants, and Freeze-Review §3 missing/stale pre-approval blocking verified",
    );
}

// R11: Code-only fix reuses valid decoupled design proof while re-establishing
// implementation link at C; changed fact invalidates dependent design result.
#[test]
fn test_r11_decoupled_design_reuse_and_fact_invalidation() {
    let mut leaf = make_node("LEAF", NodeType::FormalLeaf, "pure invariant");
    leaf.fact_refs = vec!["F1".to_string()];
    leaf.required_cases = vec!["fix-leaf".to_string()];
    let g = ContractGraph {
        schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        graph_id: "g-r11".to_string(),
        revision: "rev-1".to_string(),
        domain_facts: vec![DomainFact {
            id: "F1".to_string(),
            content: "domain-v1".to_string(),
            ..Default::default()
        }],
        nodes: vec![leaf.clone()],
        ..Default::default()
    };
    let obls = derive_obligations(&g).expect("derive_obligations");
    let cand_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cand_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mut design = Vec::new();
    let mut impl_a = Vec::new();
    let mut impl_b = Vec::new();
    for o in &obls {
        if o.subject_kind == oath_core::types::SubjectKind::Design {
            design.push(make_formal_outcome(o, cand_a, true));
        } else {
            impl_a.push(make_formal_outcome(o, cand_a, true));
            impl_b.push(make_formal_outcome(o, cand_b, true));
        }
    }
    fn refs(v: &[VerifierOutcome]) -> Vec<&VerifierOutcome> {
        v.iter().collect()
    }
    let ev_reuse = evaluate_profile_evidence(&obls, &refs(&design), &refs(&impl_b), cand_b)
        .expect("evaluate_profile_evidence reuse");
    assert!(ev_reuse.passed && !ev_reuse.reused_design_ids.is_empty());

    assert!(!evaluate_profile_evidence(&obls, &refs(&design), &refs(&impl_a), cand_b).unwrap().passed);

    let g2 = ContractGraph {
        schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        graph_id: "g-r11".to_string(),
        revision: "rev-2".to_string(),
        domain_facts: vec![DomainFact {
            id: "F1".to_string(),
            content: "domain-v2".to_string(),
            ..Default::default()
        }],
        nodes: vec![leaf],
        ..Default::default()
    };
    let obls2 = derive_obligations(&g2).expect("derive_obligations g2");
    assert!(!evaluate_profile_evidence(&obls2, &refs(&design), &refs(&impl_b), cand_b).unwrap().passed);

    contract_registry::record_scenario(
        "R11",
        "code-only fix reuses decoupled design proofs while enforcing candidate-bound impl link, and changed fact invalidates dependent design result",
    );
}

// R12: strict raw SHA-256 + exact signed spec-commit lineage verified;
// tampering rejected (policy_violation); mid-gate protected spec advance returns Stale / spec_advanced.
#[test]
fn test_r12_strict_lineage_and_spec_advanced() {
    let raw = b"strict-spec-content-v1\n";
    let raw_sha = oath_core::jcs::sha256_hex(raw);
    let commit1 = "1111111111111111111111111111111111111111";
    let commit2 = "2222222222222222222222222222222222222222";

    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let (_, key_id) = parse_openssh_public_key(&pub_line).expect("parse_openssh_public_key");
    let signer = SignerIdentity {
        principal: "alice".to_string(),
        role: "maintainer".to_string(),
        public_key: pub_line,
        key_id: key_id.clone(),
        namespaces: vec![SSHSIG_NAMESPACE_SPEC.to_string()],
        ..Default::default()
    };
    let mut sub_digest = BTreeMap::new();
    sub_digest.insert("sha256".to_string(), raw_sha.clone());
    let pred_json = format!(
        r#"{{"commit_oid":"{commit1}","parent_commit_oid":"","raw_sha256":"{raw_sha}"}}"#
    );
    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "spec.md".to_string(),
            digest: sub_digest.clone(),
        }],
        predicate_type: PREDICATE_TYPE_SPEC_CHANGE.to_string(),
        predicate: serde_json::value::RawValue::from_string(pred_json).unwrap(),
    };
    let env = sign_statement(&stmt, SSHSIG_NAMESPACE_SPEC, &key_id, &priv_key)
        .expect("sign_statement");
    let verifier = EvidenceEnvelopeVerifier;
    let cfg = StrictConfig {
        enabled: true,
        expected_spec_commit: commit1.to_string(),
        expected_raw_sha256: raw_sha.clone(),
        signed_envelope: Some(env.clone()),
        allowed_signers: vec![signer],
        require_crypto_env: true,
        required_signer_roles: vec!["maintainer".to_string()],
        evaluation_time: Some(Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap()),
        lineage: vec![SpecLineageLink {
            commit_oid: commit1.to_string(),
            raw_sha256: raw_sha.clone(),
            signature_present: true,
            envelope: Some(env),
            ..Default::default()
        }],
    };
    verify_strict_lineage(Some(&cfg), &verifier, commit1, raw)
        .expect("expected valid strict lineage pass");

    // require_crypto_env=false MUST NOT bypass DSSE envelope verification (P0-24).
    let mut no_env = cfg.clone();
    no_env.require_crypto_env = false;
    no_env.signed_envelope = None;
    no_env.lineage = vec![SpecLineageLink {
        commit_oid: commit1.to_string(),
        raw_sha256: raw_sha.clone(),
        signature_present: true,
        envelope: None,
        ..Default::default()
    }];
    assert!(verify_strict_lineage(Some(&no_env), &verifier, commit1, raw).is_err());

    // Predicate mismatch (wrong parent_commit_oid) MUST fail closed.
    let bad_parent_stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "spec.md".to_string(),
            digest: sub_digest,
        }],
        predicate_type: PREDICATE_TYPE_SPEC_CHANGE.to_string(),
        predicate: serde_json::value::RawValue::from_string(format!(
            r#"{{"commit_oid":"{commit1}","parent_commit_oid":"deadbeef","raw_sha256":"{raw_sha}"}}"#
        ))
        .unwrap(),
    };
    let bad_parent_env =
        sign_statement(&bad_parent_stmt, SSHSIG_NAMESPACE_SPEC, &key_id, &priv_key)
            .expect("sign_statement bad parent");
    let mut bad_parent_cfg = cfg.clone();
    bad_parent_cfg.signed_envelope = Some(bad_parent_env.clone());
    bad_parent_cfg.lineage = vec![SpecLineageLink {
        commit_oid: commit1.to_string(),
        parent_commit_oid: String::new(),
        raw_sha256: raw_sha,
        signature_present: true,
        envelope: Some(bad_parent_env),
    }];
    assert!(verify_strict_lineage(Some(&bad_parent_cfg), &verifier, commit1, raw).is_err());

    // Tampered raw bytes -> PolicyViolation.
    let err = verify_strict_lineage(Some(&cfg), &verifier, commit1, b"tampered")
        .expect_err("expected PolicyViolation");
    assert_gate_status(&err, GateStatus::PolicyViolation, None);

    // Mid-gate protected spec advance -> Stale / spec_advanced.
    let err = verify_strict_lineage(Some(&cfg), &verifier, commit2, raw)
        .expect_err("expected Stale/spec_advanced");
    assert_gate_status(&err, GateStatus::Stale, Some(REASON_SPEC_ADVANCED));

    contract_registry::record_scenario(
        "R12",
        "strict raw SHA-256 and signed spec-commit lineage pass, tampered bytes return policy_violation, and mid-gate advance returns stale/spec_advanced",
    );
}

// R15: design proof succeeds while formal_fixtures missing for 1 leaf preserves
// valid design evidence and blocks implementation.
#[test]
fn test_r15_design_preserved_when_formal_fixtures_missing() {
    let mut l1 = make_node("L1", NodeType::FormalLeaf, "leaf 1");
    l1.required_cases = vec!["fix-1".to_string()];
    let mut l2 = make_node("L2", NodeType::FormalLeaf, "leaf 2");
    l2.required_cases = vec!["fix-2".to_string()];
    let g = ContractGraph {
        schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        graph_id: "g-r15".to_string(),
        revision: "rev-1".to_string(),
        nodes: vec![l1, l2],
        ..Default::default()
    };
    let obls = derive_obligations(&g).expect("derive_obligations");
    let cand = "1515151515151515151515151515151515151515";
    let mut design = Vec::new();
    let mut impls = Vec::new();
    for o in &obls {
        if o.subject_kind == oath_core::types::SubjectKind::Design {
            design.push(make_formal_outcome(o, cand, true));
        } else if o.node_id == "L1" {
            impls.push(make_formal_outcome(o, cand, true));
        }
    }
    fn refs(v: &[VerifierOutcome]) -> Vec<&VerifierOutcome> {
        v.iter().collect()
    }
    let ev = evaluate_profile_evidence(&obls, &refs(&design), &refs(&impls), cand)
        .expect("evaluate_profile_evidence r15");
    assert!(!ev.passed, "missing formal_fixtures for L2 must block");
    assert!(!ev.reused_design_ids.is_empty(), "valid design proofs must be preserved");

    contract_registry::record_scenario(
        "R15",
        "valid design evidence preserved while missing formal_fixtures for one leaf blocks implementation",
    );
}

// R16: bare backtranslation + comparison hash + pass flag refused; retained
// original+reconstructed formula bytes, signature/domain, and mapping deterministically
// reproduce equivalence & premise-SAT queries without another LLM.
#[test]
fn test_r16_deterministic_roundtrip_query_generation() {
    assert!(generate_roundtrip_queries(&RoundtripInput {
        leaf_id: "L1".to_string(),
        blind_backtranslation: "x > 0 implies y >= 0".to_string(),
        comparison_hash: sha256_str("fake"),
        reported_pass: true,
        ..Default::default()
    })
    .is_err());

    let valid = RoundtripInput {
        leaf_id: "L1".to_string(),
        shared_signature: "(declare-const x Int) (declare-const y Int)".to_string(),
        domain: "QF_LIA".to_string(),
        original_formula_bytes: b"(=> (> x 0) (>= y 0))".to_vec(),
        blind_backtranslation: "If x is positive then y is non-negative.".to_string(),
        reconstructed_formula_bytes: b"(=> (>= x 1) (>= y 0))".to_vec(),
        premise_formula_bytes: b"(> x 0)".to_vec(),
        required_statement_ids: vec!["S1".to_string()],
        statement_mappings: vec![StatementMapping {
            statement_id: "S1".to_string(),
            node_id: "L1".to_string(),
            formula_term: "(=> (> x 0) (>= y 0))".to_string(),
            kind: "guarantee".to_string(),
        }],
        original_excluded_from_reconstruction: true,
        ..Default::default()
    };
    let mut not_blind = valid.clone();
    not_blind.original_excluded_from_reconstruction = false;
    assert!(generate_roundtrip_queries(&not_blind).is_err());

    let mut leaked = valid.clone();
    leaked.reconstruction_context_included = vec!["original_formula".to_string()];
    assert!(generate_roundtrip_queries(&leaked).is_err());

    let q1 = generate_roundtrip_queries(&valid).expect("q1");
    let q2 = generate_roundtrip_queries(&valid).expect("q2");
    assert!(
        !q1.used_translation_llm
            && q1.equivalence_query_sha256 == q2.equivalence_query_sha256
            && q1.premise_sat_query_sha256 == q2.premise_sat_query_sha256
    );

    let mut bad_assert = valid.clone();
    bad_assert.domain = "(assert false)".to_string();
    assert!(generate_roundtrip_queries(&bad_assert).is_err());

    let mut bad_exit = valid;
    bad_exit.original_formula_bytes = b"( exit )".to_vec();
    assert!(generate_roundtrip_queries(&bad_exit).is_err());

    // Freeze-Review §3: pre-approval local checks stay blocking when stored eval is missing or stale.
    let mut r16_sess = FormalWorkflowSession::new(
        "obj-r16",
        "g-r16",
        true,
        &micropi_graph("g-r16", "rev-1", "roundtrip invariant"),
    )
    .expect("FormalWorkflowSession::new r16");
    let (ok, gaps) = r16_sess.can_approve_plan(true);
    assert!(!ok && !gaps.is_empty());
    r16_sess.record_stored_evaluation("rev-1", true, &[]);
    let (ok, gaps) = r16_sess.can_approve_plan(true);
    assert!(ok && gaps.is_empty());
    r16_sess
        .revise_free_text(&micropi_graph("g-r16", "rev-2", "roundtrip invariant v2"))
        .expect("revise_free_text r16");
    let (ok, gaps) = r16_sess.can_approve_plan(true);
    assert!(!ok && !gaps.is_empty());
    r16_sess.record_stored_evaluation("rev-2", true, &[]);
    r16_sess
        .freeze_draft_for_approval()
        .expect("freeze_draft_for_approval r16");
    let (ok, gaps) = r16_sess.can_approve_plan(true);
    assert!(ok && gaps.is_empty());

    contract_registry::record_scenario(
        "R16",
        "bare backtranslation/hash/pass rejected, blind reconstruction isolation enforced, (assert false)/( exit ) rejected, Freeze-Review §3 missing/stale pre-approval blocking enforced, and deterministic equivalence + premise-SAT queries verified without an LLM",
    );
}

// R17: Rule A changes while rule B proven independent keeps B's valid design evidence,
// recomputes A's affected claims, and verifies implementation at actual candidate C.
#[test]
fn test_r17_independent_rule_selective_preservation() {
    let old_g = make_contract_graph_base();
    let mut new_g = make_contract_graph_base();
    new_g.revision = "rev-2".to_string();
    new_g.domain_facts[0].content = "int128 bounds".to_string();
    new_g.nodes[1].guarantees = vec!["g-a-v2".to_string()];

    let cl = compute_affected_closure(&old_g, &new_g).expect("compute_affected_closure");
    assert!(
        cl.is_node_affected("RULE_A")
            && cl.is_node_affected("DEP_A")
            && !cl.is_node_affected("INDEP_C")
    );
    let old_obls = derive_obligations(&old_g).expect("derive_obligations old_g");
    let new_obls =
        derive_obligations_with_prior(Some(&old_g), &new_g).expect("derive_obligations_with_prior");
    let cand_c = "cccccccccccccccccccccccccccccccccccccccc";

    let mut design = Vec::new();
    for o in &old_obls {
        if o.subject_kind == oath_core::types::SubjectKind::Design && o.node_id == "INDEP_C" {
            design.push(make_formal_outcome(
                o,
                "1111111111111111111111111111111111111111",
                true,
            ));
        }
    }
    let mut impls = Vec::new();
    for o in &new_obls {
        if o.subject_kind == oath_core::types::SubjectKind::Design && o.node_id != "INDEP_C" {
            design.push(make_formal_outcome(o, cand_c, true));
        } else if o.subject_kind == oath_core::types::SubjectKind::Implementation {
            impls.push(make_formal_outcome(o, cand_c, true));
        }
    }

    let old_indep_digest = old_obls
        .iter()
        .find(|o| o.subject_kind == oath_core::types::SubjectKind::Design && o.node_id == "INDEP_C")
        .map(|o| o.domain_digest.as_str())
        .unwrap_or("");
    let new_indep_digest = new_obls
        .iter()
        .find(|o| o.subject_kind == oath_core::types::SubjectKind::Design && o.node_id == "INDEP_C")
        .map(|o| o.domain_digest.as_str())
        .unwrap_or("");
    assert!(!old_indep_digest.is_empty() && old_indep_digest == new_indep_digest);

    fn refs(v: &[VerifierOutcome]) -> Vec<&VerifierOutcome> {
        v.iter().collect()
    }
    let ev = evaluate_profile_evidence(&new_obls, &refs(&design), &refs(&impls), cand_c)
        .expect("evaluate_profile_evidence r17");
    assert!(ev.passed && !ev.reused_design_ids.is_empty());

    contract_registry::record_scenario(
        "R17",
        "mutating domain fact F_A preserves independent rule INDEP_C scoped domain_digest and design evidence while recomputing RULE_A/DEP_A and verifying implementation at actual candidate C",
    );
}

// R25: Opt-in coordinated Cargo.toml+Cargo.lock version bump proceeds ONLY when
// enabled & complete; disabled default, split edit, mixed control change (build.rs),
// altered resolver, changed third-party checksum, or [[bin]] injection all blocked.
#[test]
fn test_r25_project_rule_cargo_version_bump() {
    let old_toml = b"[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\"]\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace.dependencies]\nmoebius-core = { version = \"0.1.0\", path = \"crates/core\" }\nserde = { version = \"1.0.200\", features = [\"derive\"] }\n";
    let new_toml = b"[workspace]\nresolver = \"2\"\nmembers = [\"crates/core\"]\n\n[workspace.package]\nversion = \"0.2.0\"\nedition = \"2021\"\n\n[workspace.dependencies]\nmoebius-core = { version = \"0.2.0\", path = \"crates/core\" }\nserde = { version = \"1.0.200\", features = [\"derive\"] }\n";
    let old_lock = b"version = 4\n\n[[package]]\nname = \"moebius-core\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc123\"\n";
    let new_lock = b"version = 4\n\n[[package]]\nname = \"moebius-core\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc123\"\n";
    let mk_diff = |path: &str| GitDiffEntry {
        status: "M".to_string(),
        old_path: path.to_string(),
        new_path: path.to_string(),
        old_mode: String::new(),
        new_mode: String::new(),
        old_oid: String::new(),
        new_oid: String::new(),
        symlink_target: String::new(),
    };
    let joint_diff = vec![mk_diff("Cargo.toml"), mk_diff("Cargo.lock")];

    assert!(
        evaluate_cargo_version_bump(true, &joint_diff, old_toml, new_toml, old_lock, new_lock)
            .allowed
    );
    assert!(
        !evaluate_cargo_version_bump(false, &joint_diff, old_toml, new_toml, old_lock, new_lock)
            .allowed
    );
    assert!(
        !evaluate_cargo_version_bump(true, &joint_diff[..1], old_toml, new_toml, old_lock, old_lock)
            .allowed
    );

    let mut mixed_diff = joint_diff.clone();
    mixed_diff.push(mk_diff("build.rs"));
    assert!(
        !evaluate_cargo_version_bump(true, &mixed_diff, old_toml, new_toml, old_lock, new_lock)
            .allowed
    );

    let alt_resolver = b"[workspace]\nresolver = \"3\"\nmembers = [\"crates/core\"]\n\n[workspace.package]\nversion = \"0.2.0\"\nedition = \"2021\"\n\n[workspace.dependencies]\nmoebius-core = { version = \"0.2.0\", path = \"crates/core\" }\nserde = { version = \"1.0.200\", features = [\"derive\"] }\n";
    assert!(
        !evaluate_cargo_version_bump(true, &joint_diff, old_toml, alt_resolver, old_lock, new_lock)
            .allowed
    );

    let alt_checksum = b"version = 4\n\n[[package]]\nname = \"moebius-core\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"deadbeef\"\n";
    assert!(
        !evaluate_cargo_version_bump(true, &joint_diff, old_toml, new_toml, old_lock, alt_checksum)
            .allowed
    );

    let mut bin_inject = new_toml.to_vec();
    bin_inject.extend_from_slice(b"\n[[bin]]\nname = \"evil\"\npath = \"evil.rs\"\n");
    assert!(
        !evaluate_cargo_version_bump(true, &joint_diff, old_toml, &bin_inject, old_lock, new_lock)
            .allowed
    );

    contract_registry::record_scenario(
        "R25",
        "opt-in coordinated Cargo version bump allowed only when enabled and complete; disabled, split edit, build.rs mix, resolver change, checksum tamper, and [[bin]] injection all blocked",
    );
}

// R53 & R54: FormalWorkflowSession lifecycle, origin/frozen preservation,
// auto-verify once per revision, new objective fresh graph, late draft-A answer rejected
// for draft-B, missing UI grants zero approval, disabling auditor/µPi keeps obligations identical.
#[test]
fn test_r53_r54_micropi_formal_workflow_session() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("session.json");

    let mut s = FormalWorkflowSession::new(
        "obj-1",
        "graph-a",
        true,
        &micropi_graph("graph-a", "rev-1", "orig inv"),
    )
    .expect("FormalWorkflowSession::new");
    assert!(s.trigger_post_impl_verify().expect("first auto-verify"));
    assert!(!s.trigger_post_impl_verify().expect("second auto-verify must not fire"));

    s.revise_free_text(&micropi_graph("graph-a", "rev-2", "revised inv"))
        .expect("revise_free_text");
    s.save_atomic(&path).expect("save_atomic");

    let mut reloaded = reload_session(&path).expect("reload_session");
    reloaded.resume();
    reloaded.delegate("peer-1");
    reloaded.switch_mode("strict");
    assert!(
        reloaded.formal_design_origin
            && reloaded.frozen_revision == "rev-1"
            && reloaded.draft_revision == "rev-2"
            && reloaded.auto_verify_triggered_rev == "rev-1"
    );

    assert!(reloaded.trigger_post_impl_verify().expect("rev-2 auto-verify"));
    assert_eq!(reloaded.auto_verify_triggered_rev, "rev-2");
    assert!(!reloaded.trigger_post_impl_verify().expect("second rev-2 auto-verify"));

    let fresh = reloaded
        .start_new_objective("obj-2", "graph-b", &micropi_graph("graph-b", "rev-1", "new goal"))
        .expect("start_new_objective");
    assert!(
        fresh.graph_id == "graph-b"
            && fresh.objective_id == "obj-2"
            && fresh.auto_verify_triggered_rev.is_empty()
    );
    contract_registry::record_scenario(
        "R53",
        "free-text revision, reload, resume, and delegation preserve formal_design_origin & frozen_revision, trigger auto-verify once per revision, and new objective spawns fresh graph",
    );

    reloaded.complete_verification();
    let err = reloaded
        .submit_bound_answer(BoundAnswer {
            objective_id: reloaded.objective_id.clone(),
            graph_id: reloaded.graph_id.clone(),
            revision: "rev-1".to_string(),
            dependent_digest: reloaded.frozen_dependent_digest.clone(),
            kind: "backtranslation".to_string(),
            payload: "late draft-A answer".to_string(),
        })
        .expect_err("late draft-A answer must be rejected with Stale");
    assert_gate_status(&err, GateStatus::Stale, None);

    reloaded
        .submit_bound_answer(BoundAnswer {
            objective_id: reloaded.objective_id.clone(),
            graph_id: reloaded.graph_id.clone(),
            revision: "rev-2".to_string(),
            dependent_digest: reloaded.draft_dependent_digest.clone(),
            kind: "solver".to_string(),
            payload: "unsat".to_string(),
        })
        .expect("valid draft-B answer");

    reloaded.record_stored_evaluation("rev-2", true, &[]);
    let (ok, gaps) = reloaded.can_approve_plan(false);
    assert!(!ok && !gaps.is_empty());

    let base_obls = vec![DerivedObligation {
        id: "o1".to_string(),
        statement_id: "s1".to_string(),
        node_id: String::new(),
        edge_id: String::new(),
        node_type: None,
        check_kind: CHECK_PREMISE_SAT.to_string(),
        subject_kind: oath_core::types::SubjectKind::Design,
        protected_query_type: String::new(),
        expected_solver_verdict: String::new(),
        formula_expression: String::new(),
        target_digest: String::new(),
        domain_digest: String::new(),
        transitive_deps: Vec::new(),
        required_cases: Vec::new(),
        required_categories: Vec::new(),
        non_formal_children: Vec::new(),
        platform: String::new(),
        tolerances: String::new(),
        uncheckable: false,
        mandatory: true,
    }];
    let eff = reloaded.effective_protected_obligations(&base_obls);
    assert!(eff.len() == base_obls.len() && eff[0].id == "o1");

    contract_registry::record_scenario(
        "R54",
        "frozen_revision immutable, late draft-A answer rejected for draft-B, missing UI grants zero approval, and protected obligations remain identical without auditor/µPi",
    );
}

// R56, R57, R60: VerifyController blind reconstruction sharing, auditor vote block,
// ci_pending termination, unified zero-I/O status reads, resume preserving history,
// and concurrent off-lock persistence with stale revision guard.
#[test]
fn test_r56_r57_r60_micropi_verify_controller() {
    // R56
    let p1 = CaptureParams {
        complete: true,
        explicit_base: "base-1".to_string(),
        full_content_digest: "dig-1".to_string(),
        revision_identity: "rev-1".to_string(),
        reader: "reader-a".to_string(),
        prompt: "prompt-v1".to_string(),
        context_restrictions: vec!["no_orig".to_string()],
        isolation_tier: IsolationTier::Tier2,
        review_purpose: "blind_diff".to_string(),
    };
    let p2 = p1.clone();
    assert!(can_share_blind_reconstruction(&p1, &p2));

    let mut p_bad = p1.clone();
    p_bad.prompt = "prompt-v2".to_string();
    assert!(!can_share_blind_reconstruction(&p1, &p_bad));

    let mut p_inc = p1.clone();
    p_inc.complete = false;
    assert!(!can_share_blind_reconstruction(&p1, &p_inc));

    assert!(convert_auditor_vote_to_test_result(&AuditorVote {
        auditor_id: "llm-1".to_string(),
        vote: "approve".to_string(),
        case_id: "T1".to_string(),
    })
    .is_err());

    contract_registry::record_scenario(
        "R56",
        "blind reconstruction shares only on complete exact-parameter match and auditor votes never convert to trusted test results",
    );

    // R57
    let dir = TempDir::new().expect("tempdir");
    let report_path = dir.path().join("report.json");
    let graph_path = dir.path().join("graph.json");
    let ctrl = Arc::new(VerifyController::new(
        Some(report_path.clone()),
        Some(graph_path.clone()),
    ));
    let rev = ctrl.active_revision();
    let mut valid_results = BTreeMap::new();
    valid_results.insert("local-unit".to_string(), "pass".to_string());
    let proj = StoredProjection {
        revision: rev,
        status: "ci_pending".to_string(),
        ci_pending: true,
        open_obligations: vec!["ci-gate".to_string()],
        valid_results,
        audit_history: vec![AuditHistoryEntry {
            attempt_id: "att-1".to_string(),
            revision: rev,
            fresh: false,
            note: "local_verified".to_string(),
            timestamp: Utc::now(),
        }],
        updated_at: Utc::now(),
    };
    let ok = ctrl
        .persist_state(proj.clone(), Some(&micropi_graph("g", "rev-1", "s")))
        .expect("persist_state");
    assert!(ok);
    let (term, _) = ctrl.terminate_if_ci_pending();
    assert!(term);
    let ts = ctrl.tool_status();
    let ss = ctrl.slash_status();
    assert!(ts.status == "ci_pending" && ss.status == "ci_pending" && ts.revision == ss.revision);

    let resumed = ctrl.resume_verify(false);
    assert!(
        !resumed.fresh
            && resumed.valid_results.get("local-unit").map(String::as_str) == Some("pass")
            && resumed.audit_history.len() == 2
            && resumed.audit_history[0].attempt_id == "att-1"
    );
    contract_registry::record_scenario(
        "R57",
        "ci_pending terminates local pass, tool_status & slash_status read unified stored projection, and resume preserves valid results and audit history",
    );

    // R60
    let new_rev = ctrl.advance_revision();
    let mut stale_proj = proj;
    stale_proj.revision = rev;
    stale_proj.status = "passed".to_string();
    let accepted = ctrl
        .persist_state(stale_proj, Some(&micropi_graph("g", "rev-1", "s")))
        .expect("stale persist_state should return Ok(false)");
    assert!(!accepted, "stale revision must NOT overwrite newer revision");
    contract_registry::record_subcheck(
        "R60",
        "stale_revision_rejected",
        "stale older revision rejected without overwriting active revision",
    );

    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&ctrl);
        handles.push(thread::spawn(move || {
            for _ in 0..20 {
                let _ = c.tool_status();
                let _ = c.slash_status();
            }
        }));
    }
    let mut persist_handles = Vec::new();
    for id in 0..4 {
        let c = Arc::clone(&ctrl);
        persist_handles.push(thread::spawn(move || {
            let mut vr = BTreeMap::new();
            vr.insert(format!("k-{id}"), "pass".to_string());
            c.persist_state(
                StoredProjection {
                    revision: new_rev,
                    status: "local_complete".to_string(),
                    updated_at: Utc::now(),
                    valid_results: vr,
                    ..Default::default()
                },
                Some(&micropi_graph("g", &format!("rev-{id}"), "s")),
            )
        }));
    }
    for h in handles {
        h.join().expect("reader thread join");
    }
    for (id, h) in persist_handles.into_iter().enumerate() {
        let accepted = h
            .join()
            .expect("persist thread join")
            .unwrap_or_else(|e| panic!("concurrent persist_state[{id}] failed: {e}"));
        assert!(accepted, "concurrent persist_state[{id}] must be accepted");
    }
    contract_registry::record_subcheck(
        "R60",
        "concurrent_persist_zero_errors",
        "all 4 concurrent persist_state calls returned accepted=true with zero errors",
    );

    assert_eq!(ctrl.tool_status().revision, new_rev);
    let report_raw = fs::read(&report_path).expect("read report.json");
    let disk_report: StoredProjection =
        decode_strict_json(&report_raw).expect("decode report.json");
    assert!(
        disk_report.revision == new_rev
            && disk_report.status == "local_complete"
            && disk_report.valid_results.len() == 1
    );
    let graph_raw = fs::read(&graph_path).expect("read graph.json");
    let disk_graph: ContractGraph = decode_strict_json(&graph_raw).expect("decode graph.json");
    assert!(disk_graph.graph_id == "g" && disk_graph.nodes.len() == 1);

    contract_registry::record_subcheck(
        "R60",
        "reloaded_disk_state_consistent",
        "reloaded report.json and graph.json decoded strictly with consistent active revision",
    );
    contract_registry::record_scenario(
        "R60",
        "concurrent status reads and off-lock persistence race-free with zero errors and verified consistent disk state; stale revision rejected",
    );
}

// R58 & R59: SpecCoverageReconciler sharing one immutable StaticSpecIndex built by a REAL
// filesystem scanner (`StaticIndexScanner::scan_dir`, verified scan_count == 1 across partial + full),
// partial cannot discharge full reconciliation, and FOUR SEPARATE negative assertions preserving
// the exact real µPi 35-fixture split (30 direct Go + 4 Hub behavioral + 1 gate-record-approve runtime).
#[test]
fn test_r58_r59_micropi_spec_coverage_reconciler() {
    let claims = vec!["C1".to_string(), "C2".to_string()];
    let subtests = vec!["TestOne".to_string(), "TestTwo".to_string()];
    let direct: Vec<String> = (1..=30).map(|i| format!("dir_{i:02}")).collect();
    let hub = vec![
        "hub-incident-post-fix".to_string(),
        "hub-bug-a".to_string(),
        "hub-bug-b".to_string(),
        "hub-f5-reporter-blocked".to_string(),
    ];
    let gate_rec = vec!["gate-record-approve".to_string()];

    let scan_root = TempDir::new().expect("tempdir");
    for i in 0..5 {
        let p = scan_root.path().join(format!("mod_{i:02}_test.go"));
        fs::write(&p, format!("package mod\n// real test source {i}\n")).expect("write test file");
    }
    let scanner = Arc::new(StaticIndexScanner::new());
    let idx = scanner
        .scan_dir(scan_root.path(), &claims, &subtests, &direct, &hub, &gate_rec)
        .expect("scan_dir");
    assert!(
        scanner.scan_count() == 1
            && scanner.files_read() == 5
            && idx.files_scanned == 5
            && !idx.scanned_files_digest.is_empty()
    );
    let rec = SpecCoverageReconciler::with_scanner(idx, Some(Arc::clone(&scanner)))
        .expect("SpecCoverageReconciler::with_scanner");

    let make_full_cat = |run_id: &str| {
        let mut observed_subtests = BTreeMap::new();
        observed_subtests.insert("TestOne".to_string(), true);
        observed_subtests.insert("TestTwo".to_string(), true);
        let mut claim_mappings = BTreeMap::new();
        claim_mappings.insert("C1".to_string(), "TestOne".to_string());
        claim_mappings.insert("C2".to_string(), "TestTwo".to_string());
        let direct_fixture_results: BTreeMap<String, bool> =
            direct.iter().map(|id| (id.clone(), true)).collect();
        let hub_behavioral_results: BTreeMap<String, bool> =
            hub.iter().map(|id| (id.clone(), true)).collect();
        let mut gate_record_runtime_results = BTreeMap::new();
        gate_record_runtime_results.insert("gate-record-approve".to_string(), true);
        DynamicCatalog {
            run_id: run_id.to_string(),
            purpose: PURPOSE_SPEC_COV_FULL.to_string(),
            outer_test_passed: true,
            observed_subtests,
            claim_mappings,
            multi_claim_mappings: BTreeMap::new(),
            direct_fixture_results,
            hub_behavioral_results,
            gate_record_runtime_results,
        }
    };

    let mut env_full = BTreeMap::new();
    env_full.insert("SPEC_COV_FULL_SUITE".to_string(), "1".to_string());

    // R58
    let mut p_cat = make_full_cat("run-partial-1");
    p_cat.purpose = PURPOSE_SPEC_COV_PARTIAL.to_string();
    let p_rep = rec.reconcile_partial(&p_cat).expect("reconcile_partial");
    assert!(p_rep.passed && !p_rep.discharges_full_suite);
    assert!(
        rec.reconcile_full(&env_full, &p_cat).is_err(),
        "partial catalog must never discharge reconcile_full"
    );
    contract_registry::record_subcheck(
        "R58",
        "partial_cannot_discharge_full",
        "spec_cov_partial passes locally without discharging SPEC_COV_FULL_SUITE=1 full reconciliation",
    );

    let full_ok = rec
        .reconcile_full(&env_full, &make_full_cat("run-full-2"))
        .expect("reconcile_full");
    assert!(full_ok.passed && full_ok.discharges_full_suite);
    assert!(
        p_rep.shared_static_index_digest == full_ok.shared_static_index_digest
            && rec.static_scan_count() == 1
            && scanner.files_read() == 5
    );
    contract_registry::record_subcheck(
        "R58",
        "single_real_fs_scan_shared",
        "real filesystem StaticIndexScanner read 5 *_test.go files once (scan_count==1) across distinct partial and full runs",
    );
    contract_registry::record_scenario(
        "R58",
        "partial TestSpecCoverage and SPEC_COV_FULL_SUITE=1 share one real filesystem StaticSpecIndex (scan_count==1) and partial NEVER discharges full reconciliation",
    );

    // R59 Negative Assertion 1
    let mut cat_missing_claim = make_full_cat("run-neg-claim");
    cat_missing_claim.claim_mappings.remove("C2");
    let rep_claim = rec
        .reconcile_full(&env_full, &cat_missing_claim)
        .expect("reconcile_full neg 1");
    assert!(!rep_claim.passed && !rep_claim.missing_claim_mappings.is_empty());
    contract_registry::record_subcheck(
        "R59",
        "missing_claim_mapping_blocks",
        "removed required claim mapping blocked despite green outer Go test",
    );

    // R59 Negative Assertion 2
    let mut cat_missing_fixture = make_full_cat("run-neg-direct");
    cat_missing_fixture.direct_fixture_results.remove("dir_30");
    let rep_fix = rec
        .reconcile_full(&env_full, &cat_missing_fixture)
        .expect("reconcile_full neg 2");
    assert!(!rep_fix.passed && !rep_fix.missing_direct_fixtures.is_empty());
    contract_registry::record_subcheck(
        "R59",
        "missing_direct_fixture_blocks",
        "removed 1 of 30 direct Go fixtures blocked despite green outer Go test",
    );

    // R59 Negative Assertion 3
    let mut cat_missing_hub = make_full_cat("run-neg-hub");
    cat_missing_hub
        .hub_behavioral_results
        .remove("hub-f5-reporter-blocked");
    let rep_hub = rec
        .reconcile_full(&env_full, &cat_missing_hub)
        .expect("reconcile_full neg 3");
    assert!(!rep_hub.passed && !rep_hub.missing_hub_fixtures.is_empty());
    contract_registry::record_subcheck(
        "R59",
        "missing_hub_fixture_blocks",
        "removed 1 of 4 Hub behavioral fixtures blocked despite green outer Go test",
    );

    // R59 Negative Assertion 4
    let mut cat_missing_gate = make_full_cat("run-neg-gaterecord");
    cat_missing_gate
        .gate_record_runtime_results
        .remove("gate-record-approve");
    let rep_gate = rec
        .reconcile_full(&env_full, &cat_missing_gate)
        .expect("reconcile_full neg 4");
    assert!(!rep_gate.passed && !rep_gate.missing_gate_record_fixtures.is_empty());
    contract_registry::record_subcheck(
        "R59",
        "missing_gate_record_fixture_blocks",
        "removed gate-record-approve runtime persistence fixture blocked despite green outer Go test",
    );

    contract_registry::record_scenario(
        "R59",
        "four separate negative assertions verified removed claim mapping, direct Go fixture, Hub behavioral fixture, and gate-record-approve runtime fixture each block despite green outer test (30+4+1=35)",
    );
}
