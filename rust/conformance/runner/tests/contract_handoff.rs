mod contract_common;
mod contract_registry;

use chrono::Duration;
use contract_common::*;
use oath_core::types::{
    AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState, Counter, GateStatus,
    ReceiptBindingKey, REASON_ASSIGNMENT_ADVANCED, REASON_ASSIGNMENT_INVALID,
    REASON_ASSIGNMENT_MISSING, REASON_ASSIGNMENT_PENDING, REASON_MULTI_ASSIGNMENT_UNSUPPORTED,
    REASON_OK, REASON_SPEC_ADVANCED, REASON_SPEC_MISMATCH, REASON_SPEC_TRACKED_DETACHED_CLASH,
    REASON_SPEC_UNAPPROVED_EDIT,
};
use oath_gate::review::{Resolver, Store};
use oath_publish::binding::BindingStore;
use oath_publish::publisher::{Publisher, SessionGitPlumbing};
use std::sync::Arc;
use tempfile::TempDir;

// R37: Protected review expects a new spec, candidate still presents parent -> blocked.
#[test]
fn test_r37_candidate_presenting_parent_when_new_spec_expected_blocked() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let expected_new_spec = sha256_hex(b"spec-v2");
    let base = commit_files(&e.repo_dir, "base", &[("a.go", "package a\n")]);
    let cand = commit_files(
        &e.repo_dir,
        "cand with old spec",
        &[("a.go", "package a\n// green old suite\n")],
    );

    let key = AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-37".to_string(),
    };
    e.review_store
        .record_event(e.make_approved_assignment(
            key.clone(),
            ".oath/spec-chain/s.md",
            Counter(1),
            None,
            "ev-r37-1",
            &parent_spec,
            &expected_new_spec,
            "sshsig:alice-r37",
            e.now,
        ))
        .expect("record approved");

    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestOldGreen"]);
    let out = e.make_impl_outcome(
        "run-r37",
        &cand,
        Some(&m),
        &parent_spec,
        e.passing_obs(&["pkg/TestOldGreen"]),
    );
    let mut input = e.base_gate_input(&base, &cand, &parent_spec, m, d, inv, out);
    input.assignment_snapshot = e.review_store.snapshot("snap-r37", &[key]);

    assert_gate_status(
        &e.evaluator.evaluate(&input),
        GateStatus::Failed,
        REASON_SPEC_MISMATCH,
    );

    contract_registry::record_scenario(
        "R37",
        "candidate presenting parent spec blocked with spec_mismatch even with green old suite",
    );
}

// R38: Authoritative absence follows ordinary path; direct unapproved edit/lookup loss/cross-project replay/bad roles blocked.
#[test]
fn test_r38_authoritative_absence_unapproved_edit_and_lookup_loss() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let edited_spec = sha256_hex(b"spec-edited-unapproved");

    let abs_snap = AssignmentSnapshot {
        snapshot_id: "abs-1".to_string(),
        authoritative_lookup: true,
        authoritative_absent: true,
        assignments: None,
    };
    let r_abs = e
        .resolver
        .resolve_handoff(Some(&e.pol), &abs_snap, &parent_spec, &parent_spec, "", e.now)
        .expect("resolve absence");
    assert!(r_abs.status == GateStatus::Eligible && !r_abs.needs_spec_change);

    let r_edit = e
        .resolver
        .resolve_handoff(Some(&e.pol), &abs_snap, &parent_spec, &edited_spec, "", e.now)
        .expect("resolve unapproved edit");
    assert!(r_edit.status == GateStatus::ReviewRequired && r_edit.reason_code == REASON_SPEC_UNAPPROVED_EDIT);

    let lost_snap = AssignmentSnapshot {
        snapshot_id: "lost-1".to_string(),
        authoritative_lookup: false,
        authoritative_absent: false,
        assignments: None,
    };
    let r_lost = e
        .resolver
        .resolve_handoff(Some(&e.pol), &lost_snap, &parent_spec, &parent_spec, "", e.now)
        .expect("resolve lookup loss");
    assert!(r_lost.status == GateStatus::Inconclusive && r_lost.reason_code == REASON_ASSIGNMENT_MISSING);

    let wrong_proj_key = AssignmentKey {
        provider: "github".to_string(),
        project_id: "github.com/other/repo".to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-other".to_string(),
    };
    let wrong_proj_rec = e.make_approved_assignment(
        wrong_proj_key,
        "spec",
        Counter(1),
        None,
        "ev-other-proj",
        &parent_spec,
        &edited_spec,
        "sshsig:alice",
        e.now,
    );
    let r_other_proj = e
        .resolver
        .resolve_handoff(
            Some(&e.pol),
            &AssignmentSnapshot {
                snapshot_id: "snap-other-proj".to_string(),
                authoritative_lookup: true,
                authoritative_absent: false,
                assignments: Some(vec![wrong_proj_rec]),
            },
            &parent_spec,
            &edited_spec,
            "",
            e.now,
        )
        .expect("resolve cross-project");
    assert_ne!(r_other_proj.status, GateStatus::Eligible);

    for bad_role in ["", "Agent", "bot", "service", "workload"] {
        let bad_key = AssignmentKey {
            provider: "github".to_string(),
            project_id: TEST_PROJECT_ID.to_string(),
            target_ref: TEST_TARGET_REF.to_string(),
            change_id: format!("PR-role-{bad_role}"),
        };
        let mut bad_rec = e.make_approved_assignment(
            bad_key,
            "spec",
            Counter(1),
            None,
            &format!("ev-role-{bad_role}"),
            &parent_spec,
            &edited_spec,
            "sshsig:bad",
            e.now,
        );
        bad_rec.actor_role = bad_role.to_string();
        assert!(
            e.review_store.record_event(bad_rec).is_err(),
            "non-allowlisted ActorRole {bad_role:?} must be rejected"
        );
    }

    contract_registry::record_scenario(
        "R38",
        "authoritative absence follows ordinary path, unapproved edit/lookup loss/cross-project replay/non-allowlisted roles blocked",
    );
}

// R39: Two-step pending->approved, atomic approved, idempotent replay across timestamps, conflict & delayed rev blocked.
#[test]
fn test_r39_two_step_atomic_idempotent_replay_and_revision_ordering() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let prop_spec = sha256_hex(b"spec-v2");
    let tmp = TempDir::new().unwrap();
    let st = Arc::new(Store::open(Some(tmp.path().join("r39.json"))).expect("Store::open"));

    let key_two = AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-39-two".to_string(),
    };
    let r1 = st
        .record_event(AssignmentRecord {
            key: key_two.clone(),
            scope: "spec".to_string(),
            revision: Counter(1),
            predecessor_revision: None,
            state: AssignmentState::Pending,
            actor: e.maint_id.principal.clone(),
            actor_role: "maintainer".to_string(),
            event_id: "ev-39-pend".to_string(),
            parent_spec_digest: parent_spec.clone(),
            proposal_digest: prop_spec.clone(),
            canonical_delta_digest: String::new(),
            effective_spec_digest: String::new(),
            rendered_revision_hash: String::new(),
            authorization_proof: String::new(),
            successor_revision: None,
            revoked: false,
            expires_at: None,
            recorded_at: e.now,
        })
        .expect("record pending");
    assert_eq!(r1.state, AssignmentState::Pending);

    let res = Resolver::new(Some(Arc::clone(&st)));
    let pend_res = res
        .resolve_handoff(
            Some(&e.pol),
            &st.snapshot("s1", std::slice::from_ref(&key_two)),
            &parent_spec,
            &prop_spec,
            "",
            e.now,
        )
        .expect("resolve pending");
    assert!(
        pend_res.status == GateStatus::ReviewRequired
            && pend_res.reason_code == REASON_ASSIGNMENT_PENDING
    );

    let drift_res = res
        .resolve_handoff(
            Some(&e.pol),
            &st.snapshot("s1-drift", std::slice::from_ref(&key_two)),
            &sha256_hex(b"spec-advanced"),
            &prop_spec,
            "",
            e.now,
        )
        .expect("resolve drift");
    assert!(drift_res.status == GateStatus::Stale && drift_res.reason_code == REASON_SPEC_ADVANCED);

    let rec_approve = e.make_approved_assignment(
        key_two,
        "spec",
        Counter(2),
        Some(Counter(1)),
        "ev-39-appr",
        &parent_spec,
        &prop_spec,
        "sshsig:alice-39",
        e.now + Duration::minutes(1),
    );
    st.record_event(rec_approve.clone()).expect("approve");

    let mut retry_delivery = rec_approve.clone();
    retry_delivery.recorded_at = e.now + Duration::minutes(5);
    let replayed = st.record_event(retry_delivery).expect("idempotent replay");
    assert_eq!(replayed.revision, Counter(2));

    let mut conflict = rec_approve.clone();
    conflict.effective_spec_digest = sha256_hex(b"spec-tampered");
    let err = st
        .record_event(conflict)
        .expect_err("conflicting event_id must fail");
    assert_eq!(
        err.gate_details(GateStatus::Inconclusive, "").0,
        GateStatus::PolicyViolation
    );

    let mut older = rec_approve;
    older.event_id = "ev-39-delayed".to_string();
    older.revision = Counter(1);
    older.predecessor_revision = None;
    let err = st
        .record_event(older)
        .expect_err("delayed older revision must be stale");
    assert_eq!(
        err.gate_details(GateStatus::Inconclusive, "").0,
        GateStatus::Stale
    );

    let key_atom = AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-39-atom".to_string(),
    };
    let atom_rec = st
        .record_event(e.make_approved_assignment(
            key_atom,
            "spec",
            Counter(1),
            None,
            "ev-39-atom",
            &parent_spec,
            &prop_spec,
            "sshsig:alice-atom",
            e.now,
        ))
        .expect("atomic approved");
    assert_eq!(atom_rec.state, AssignmentState::Approved);

    contract_registry::record_scenario(
        "R39",
        "two-step pending->approved, pending parent drift stale, atomic approved, idempotent replay across timestamps, conflicting event_id rejected, delayed rev blocked",
    );
}

// R40: Multi-assignment explicitly rejected in Core; tracked vs detached conflict halts.
#[test]
fn test_r40_multi_assignment_rejected_and_tracked_detached_conflict_halts() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let spec_a = sha256_hex(b"spec-a");
    let spec_b = sha256_hex(b"spec-b");

    let multi_snap = AssignmentSnapshot {
        snapshot_id: "multi-1".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![
            AssignmentRecord {
                key: AssignmentKey {
                    provider: "github".to_string(),
                    project_id: TEST_PROJECT_ID.to_string(),
                    target_ref: TEST_TARGET_REF.to_string(),
                    change_id: "PR-1".to_string(),
                },
                scope: String::new(),
                revision: Counter(0),
                predecessor_revision: None,
                state: AssignmentState::Approved,
                actor: String::new(),
                actor_role: String::new(),
                event_id: String::new(),
                parent_spec_digest: String::new(),
                proposal_digest: String::new(),
                canonical_delta_digest: String::new(),
                effective_spec_digest: String::new(),
                rendered_revision_hash: String::new(),
                authorization_proof: String::new(),
                successor_revision: None,
                revoked: false,
                expires_at: None,
                recorded_at: e.now,
            },
            AssignmentRecord {
                key: AssignmentKey {
                    provider: "github".to_string(),
                    project_id: TEST_PROJECT_ID.to_string(),
                    target_ref: TEST_TARGET_REF.to_string(),
                    change_id: "PR-2".to_string(),
                },
                scope: String::new(),
                revision: Counter(0),
                predecessor_revision: None,
                state: AssignmentState::Approved,
                actor: String::new(),
                actor_role: String::new(),
                event_id: String::new(),
                parent_spec_digest: String::new(),
                proposal_digest: String::new(),
                canonical_delta_digest: String::new(),
                effective_spec_digest: String::new(),
                rendered_revision_hash: String::new(),
                authorization_proof: String::new(),
                successor_revision: None,
                revoked: false,
                expires_at: None,
                recorded_at: e.now,
            },
        ]),
    };
    let r_multi = e
        .resolver
        .resolve_handoff(Some(&e.pol), &multi_snap, &parent_spec, &spec_a, "", e.now)
        .expect("resolve multi");
    assert!(
        r_multi.status == GateStatus::Inconclusive
            && r_multi.reason_code == REASON_MULTI_ASSIGNMENT_UNSUPPORTED
    );

    let abs_snap = AssignmentSnapshot {
        snapshot_id: "abs-40".to_string(),
        authoritative_lookup: true,
        authoritative_absent: true,
        assignments: None,
    };
    let r_clash = e
        .resolver
        .resolve_handoff(Some(&e.pol), &abs_snap, &parent_spec, &spec_a, &spec_b, e.now)
        .expect("resolve clash");
    assert!(
        r_clash.status == GateStatus::PolicyViolation
            && r_clash.reason_code == REASON_SPEC_TRACKED_DETACHED_CLASH
    );

    contract_registry::record_scenario(
        "R40",
        "multi-assignment explicitly rejected in Core; tracked vs detached spec conflict halted with policy_violation",
    );
}

// R41: Withdrawal, supersession, first registration fence old results; returned_to_parent cannot resurrect.
#[test]
fn test_r41_fencing_lifecycle_transitions_and_no_resurrection() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let new_spec = sha256_hex(b"spec-v2");
    let base = commit_files(&e.repo_dir, "base", &[("f.go", "package f\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("f.go", "package f\n// v2\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestF"]);
    let out = e.make_impl_outcome(
        "run-r41",
        &cand,
        Some(&m),
        &new_spec,
        e.passing_obs(&["pkg/TestF"]),
    );

    let key = AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-41".to_string(),
    };
    e.review_store
        .record_event(e.make_approved_assignment(
            key.clone(),
            "spec",
            Counter(1),
            None,
            "ev-r41-appr",
            &parent_spec,
            &new_spec,
            "sshsig:alice-41",
            e.now,
        ))
        .expect("approve");

    e.review_store
        .record_event(AssignmentRecord {
            key: key.clone(),
            scope: "spec".to_string(),
            revision: Counter(2),
            predecessor_revision: Some(Counter(1)),
            state: AssignmentState::Withdrawn,
            actor: e.maint_id.principal.clone(),
            actor_role: "maintainer".to_string(),
            event_id: "ev-r41-wd".to_string(),
            parent_spec_digest: parent_spec.clone(),
            proposal_digest: String::new(),
            canonical_delta_digest: String::new(),
            effective_spec_digest: String::new(),
            rendered_revision_hash: String::new(),
            authorization_proof: "sshsig:alice-wd".to_string(),
            successor_revision: None,
            revoked: false,
            expires_at: None,
            recorded_at: e.now + Duration::minutes(1),
        })
        .expect("withdraw");
    let mut in_wd = e.base_gate_input(
        &base,
        &cand,
        &new_spec,
        m.clone(),
        d.clone(),
        inv.clone(),
        out,
    );
    in_wd.assignment_snapshot = e.review_store.snapshot("s-wd", std::slice::from_ref(&key));
    assert_gate_status(
        &e.evaluator.evaluate(&in_wd),
        GateStatus::Failed,
        REASON_ASSIGNMENT_INVALID,
    );

    e.review_store
        .record_event(AssignmentRecord {
            key: key.clone(),
            scope: "spec".to_string(),
            revision: Counter(3),
            predecessor_revision: Some(Counter(2)),
            state: AssignmentState::Superseded,
            actor: e.maint_id.principal.clone(),
            actor_role: "maintainer".to_string(),
            event_id: "ev-r41-sup".to_string(),
            parent_spec_digest: parent_spec.clone(),
            proposal_digest: String::new(),
            canonical_delta_digest: String::new(),
            effective_spec_digest: String::new(),
            rendered_revision_hash: String::new(),
            authorization_proof: "sshsig:alice-sup".to_string(),
            successor_revision: None,
            revoked: false,
            expires_at: None,
            recorded_at: e.now + Duration::minutes(2),
        })
        .expect("supersede");
    let r_sup = e
        .resolver
        .resolve_handoff(
            Some(&e.pol),
            &e.review_store.snapshot("s-sup", std::slice::from_ref(&key)),
            &parent_spec,
            &new_spec,
            "",
            e.now,
        )
        .expect("resolve superseded");
    assert_eq!(r_sup.status, GateStatus::Failed);

    e.review_store
        .record_event(AssignmentRecord {
            key: key.clone(),
            scope: "spec".to_string(),
            revision: Counter(4),
            predecessor_revision: Some(Counter(3)),
            state: AssignmentState::ReturnedToParent,
            actor: e.maint_id.principal.clone(),
            actor_role: "maintainer".to_string(),
            event_id: "ev-r41-ret".to_string(),
            parent_spec_digest: parent_spec.clone(),
            proposal_digest: String::new(),
            canonical_delta_digest: String::new(),
            effective_spec_digest: String::new(),
            rendered_revision_hash: String::new(),
            authorization_proof: "sshsig:alice-ret".to_string(),
            successor_revision: None,
            revoked: false,
            expires_at: None,
            recorded_at: e.now + Duration::minutes(3),
        })
        .expect("return_to_parent");
    let r_ret = e
        .resolver
        .resolve_handoff(
            Some(&e.pol),
            &e.review_store.snapshot("s-ret", &[key]),
            &parent_spec,
            &new_spec,
            "",
            e.now,
        )
        .expect("resolve returned");
    assert!(r_ret.status != GateStatus::Eligible && !r_ret.spec_approved);

    let out_view = e.make_impl_outcome(
        "run-r41-view",
        &cand,
        Some(&m),
        &parent_spec,
        e.passing_obs(&["pkg/TestF"]),
    );
    let mut in_first_reg = e.base_gate_input(&base, &cand, &parent_spec, m, d, inv, out_view);
    in_first_reg.live_view_digest = sha256_hex(b"new-view-after-first-registration");
    assert_gate_status(
        &e.evaluator.evaluate(&in_first_reg),
        GateStatus::Stale,
        REASON_ASSIGNMENT_ADVANCED,
    );

    contract_registry::record_scenario(
        "R41",
        "withdrawal, supersession, and first registration fence old results; returned_to_parent never resurrects old approval",
    );
}

// R42: Assignment change before binding recomputes & after binding fences/reconciles; lost ack idempotent.
#[test]
fn test_r42_assignment_change_before_and_after_binding() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("g.go", "package g\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("g.go", "package g\n// v2\n")]);
    run_git(&e.repo_dir, &["update-ref", TEST_TARGET_REF, &base]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestG"]);
    let out = e.make_impl_outcome(
        "run-r42",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestG"]),
    );

    let mut in_before = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        m.clone(),
        d.clone(),
        inv.clone(),
        out.clone(),
    );
    in_before.live_view_digest = sha256_hex(b"updated-assignment-view");
    assert_gate_status(
        &e.evaluator.evaluate(&in_before),
        GateStatus::Stale,
        REASON_ASSIGNMENT_ADVANCED,
    );

    let new_view = e.make_view(&base, "reg-rev-2");
    let mut in_clean = e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out);
    in_clean.view = new_view;
    let res_clean = e.evaluator.evaluate(&in_clean);
    assert_gate_status(&res_clean, GateStatus::Eligible, REASON_OK);

    let tmp = TempDir::new().unwrap();
    let b_store = Arc::new(BindingStore::open(tmp.path().join("bindings.json")).unwrap());
    let pub_ = Publisher::new(
        Some(Arc::new(SessionGitPlumbing::new(&e.repo_dir))),
        Some(Arc::clone(&b_store)),
        e.pol.trust_epoch,
    );
    let rec = res_clean.receipt.as_ref().unwrap();
    let rec_digest = sha256_canonical(rec);
    let bind_key = ReceiptBindingKey {
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        base_commit: base.clone(),
        candidate_commit: cand,
    };
    let (_, created) = b_store
        .bind_eligible(&bind_key, rec, &rec_digest)
        .expect("bind_eligible");
    assert!(created);

    let advanced_view = e.make_view(&base, "reg-rev-3");
    let (pub_res, err) = pub_.publish_transition(
        TEST_TARGET_REF,
        rec,
        &rec_digest,
        &advanced_view,
        e.pol.trust_epoch,
        Some(e.now),
    );
    assert!(
        err.is_some()
            && pub_res.status == GateStatus::Stale
            && pub_res.reason_code == REASON_ASSIGNMENT_ADVANCED
    );

    let (_, created2) = b_store
        .bind_eligible(&bind_key, rec, &rec_digest)
        .expect("idempotent re-bind");
    assert!(!created2);

    contract_registry::record_scenario(
        "R42",
        "assignment/view advance fences both before and after binding; lost ack is idempotent on same commit",
    );
}

// R43: review_required pauses without burning binding and resumes automatically on same C.
#[test]
fn test_r43_review_required_preserves_binding_and_resumes_same_commit() {
    let e = TestEnv::new();
    let parent_spec = sha256_hex(b"spec-v1");
    let new_spec = sha256_hex(b"spec-v2");
    let base = commit_files(&e.repo_dir, "base", &[("h.go", "package h\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("h.go", "package h\n// v2\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestH"]);
    let out = e.make_impl_outcome(
        "run-r43",
        &cand,
        Some(&m),
        &new_spec,
        e.passing_obs(&["pkg/TestH"]),
    );

    let tmp = TempDir::new().unwrap();
    let b_store = BindingStore::open(tmp.path().join("b43.json")).unwrap();
    let bind_key = ReceiptBindingKey {
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        base_commit: base.clone(),
        candidate_commit: cand.clone(),
    };

    let key = AssignmentKey {
        provider: "github".to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        change_id: "PR-43".to_string(),
    };
    e.review_store
        .record_event(AssignmentRecord {
            key: key.clone(),
            scope: "spec".to_string(),
            revision: Counter(1),
            predecessor_revision: None,
            state: AssignmentState::Pending,
            actor: e.maint_id.principal.clone(),
            actor_role: "maintainer".to_string(),
            event_id: "ev-43-pend".to_string(),
            parent_spec_digest: parent_spec.clone(),
            proposal_digest: new_spec.clone(),
            canonical_delta_digest: String::new(),
            effective_spec_digest: String::new(),
            rendered_revision_hash: String::new(),
            authorization_proof: String::new(),
            successor_revision: None,
            revoked: false,
            expires_at: None,
            recorded_at: e.now,
        })
        .expect("record pending");

    let mut in_pend = e.base_gate_input(
        &base,
        &cand,
        &new_spec,
        m.clone(),
        d.clone(),
        inv.clone(),
        out.clone(),
    );
    in_pend.parent_spec_digest = parent_spec.clone();
    in_pend.candidate_spec_digest = new_spec.clone();
    in_pend.assignment_snapshot = e.review_store.snapshot("s-43-pend", std::slice::from_ref(&key));
    let res_pend = e.evaluator.evaluate(&in_pend);
    assert_gate_status(&res_pend, GateStatus::ReviewRequired, REASON_ASSIGNMENT_PENDING);

    b_store
        .record_evaluation(res_pend.evaluation.as_ref().unwrap())
        .expect("record_evaluation");
    assert!(b_store.lookup_binding(&bind_key).is_none());

    let appr_rec = e.make_approved_assignment(
        key.clone(),
        "spec",
        Counter(2),
        Some(Counter(1)),
        "ev-43-appr",
        &parent_spec,
        &new_spec,
        "sshsig:alice-43",
        e.now + Duration::minutes(1),
    );
    e.review_store.record_event(appr_rec.clone()).expect("approve");
    e.review_store.record_event(appr_rec).expect("duplicate ack idempotent");

    let mut in_resume = e.base_gate_input(
        &base,
        &cand,
        &new_spec,
        m.clone(),
        d.clone(),
        inv.clone(),
        out.clone(),
    );
    in_resume.parent_spec_digest = parent_spec;
    in_resume.candidate_spec_digest = new_spec.clone();
    in_resume.assignment_snapshot = e.review_store.snapshot("s-43-appr", &[key]);
    let res_resume = e.evaluator.evaluate(&in_resume);
    assert_gate_status(&res_resume, GateStatus::Eligible, REASON_OK);
    let rec_resume = res_resume.receipt.as_ref().unwrap();
    let rec_digest = sha256_canonical(rec_resume);
    let (_, created) = b_store
        .bind_eligible(&bind_key, rec_resume, &rec_digest)
        .expect("bind on resumed C");
    assert!(created);
    assert_eq!(b_store.evaluations_for(&bind_key).len(), 1);
    contract_registry::record_subcheck(
        "R43",
        "review_required_preserves_eval",
        "intermediate review_required evaluation persisted without burning write-once eligible binding",
    );

    assert_eq!(rec_resume.candidate_commit, cand);
    assert_eq!(
        rec_resume.sealed_run_ids.as_deref().unwrap_or(&[]),
        &["run-r43".to_string()]
    );
    let (_, created_dup) = b_store
        .bind_eligible(&bind_key, rec_resume, &rec_digest)
        .expect("duplicate ack bind");
    assert!(!created_dup);
    contract_registry::record_subcheck(
        "R43",
        "resume_same_c_after_approval_once",
        "resumed cleanly on exact same commit C with single run and idempotent duplicate ack",
    );

    let mut in_inc = e.base_gate_input(&base, &cand, &new_spec, m, d, inv, out);
    in_inc.assignment_snapshot = AssignmentSnapshot {
        snapshot_id: "lost".to_string(),
        authoritative_lookup: false,
        authoritative_absent: false,
        assignments: None,
    };
    let res_inc = e.evaluator.evaluate(&in_inc);
    assert_gate_status(&res_inc, GateStatus::Inconclusive, REASON_ASSIGNMENT_MISSING);
    assert!(!res_inc.retryable);

    contract_registry::record_scenario(
        "R43",
        "review_required preserved binding slot, resumed on same C after approval, duplicate ack idempotent, inconclusive non-retryable",
    );
}
