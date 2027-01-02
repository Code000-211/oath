//! Port of `internal/review/review_test.go`.

use chrono::{DateTime, Duration, TimeZone, Utc};
use oath_core::types::{
    AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState, Counter, GateStatus,
    OathError, Policy, REASON_ASSIGNMENT_INVALID, REASON_ASSIGNMENT_MISSING,
    REASON_ASSIGNMENT_PENDING, REASON_AUTHORITATIVE_CONFLICT, REASON_MULTI_ASSIGNMENT_UNSUPPORTED,
    REASON_OK, REASON_SPEC_ADVANCED, REASON_SPEC_MISMATCH, REASON_SPEC_TRACKED_DETACHED_CLASH,
    REASON_SPEC_UNAPPROVED_EDIT, REASON_WAIVER_EXPIRED,
};
use oath_gate::review::{Resolver, Store};
use std::sync::Arc;
use std::thread;
use tempfile::TempDir;

fn base_key(change_id: &str) -> AssignmentKey {
    AssignmentKey {
        provider: "github".to_string(),
        project_id: "proj-oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        change_id: change_id.to_string(),
    }
}

fn go_zero() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(-62_135_596_800, 0).unwrap()
}

fn base_record(key: AssignmentKey, state: AssignmentState, event_id: &str, now: DateTime<Utc>) -> AssignmentRecord {
    AssignmentRecord {
        key,
        scope: "spec".to_string(),
        revision: Counter(1),
        predecessor_revision: None,
        state,
        actor: "alice".to_string(),
        actor_role: "contributor".to_string(),
        event_id: event_id.to_string(),
        parent_spec_digest: "sha256:parent1".to_string(),
        proposal_digest: String::new(),
        canonical_delta_digest: String::new(),
        effective_spec_digest: String::new(),
        rendered_revision_hash: String::new(),
        authorization_proof: String::new(),
        successor_revision: None,
        revoked: false,
        expires_at: None,
        recorded_at: now,
    }
}

#[test]
fn test_store_two_step_and_atomic_flows() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().join("review_store.json");
    let s = Store::open(Some(&store_path)).unwrap();
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();

    // R39 two-step flow: pending durably persisted first, then approved referencing predecessor.
    let k1 = base_key("pr-101");
    let mut pending = base_record(k1.clone(), AssignmentState::Pending, "ev-101-1", now);
    pending.proposal_digest = "sha256:prop1".to_string();
    let got = s.record_event(pending.clone()).unwrap();
    assert_eq!(got.state, AssignmentState::Pending);
    assert_eq!(got.revision, Counter(1));

    // Idempotent replay of exact same event_id returns recorded outcome without error.
    let replayed = s.record_event(pending.clone()).unwrap();
    assert_eq!(replayed.event_id, pending.event_id);
    assert_eq!(replayed.revision, Counter(1));

    // Conflicting reuse of same event_id must be rejected.
    let mut conflict = pending.clone();
    conflict.proposal_digest = "sha256:prop-tampered".to_string();
    match s.record_event(conflict) {
        Err(OathError::Gate { reason_code, .. }) => {
            assert_eq!(reason_code, REASON_AUTHORITATIVE_CONFLICT);
        }
        other => panic!("expected authoritative_conflict, got {other:?}"),
    }

    // Approved without predecessor revision must be rejected.
    let mut bad_pred = base_record(
        k1.clone(),
        AssignmentState::Approved,
        "ev-101-2-bad",
        now + Duration::minutes(1),
    );
    bad_pred.revision = Counter(2);
    bad_pred.actor = "bob".to_string();
    bad_pred.actor_role = "maintainer".to_string();
    bad_pred.proposal_digest = "sha256:prop1".to_string();
    bad_pred.canonical_delta_digest = "sha256:delta1".to_string();
    bad_pred.rendered_revision_hash = "sha256:render1".to_string();
    bad_pred.effective_spec_digest = "sha256:spec2".to_string();
    bad_pred.authorization_proof = "ssh:sig-bob".to_string();
    assert!(s.record_event(bad_pred.clone()).is_err());

    // Idempotent replay with updated recorded_at timestamp succeeds (P1-15).
    let mut replayed_new_ts = pending.clone();
    replayed_new_ts.recorded_at = now + Duration::minutes(5);
    assert!(s.record_event(replayed_new_ts).is_ok());

    // Approved referencing predecessor revision 1 succeeds.
    let mut approved = bad_pred;
    approved.event_id = "ev-101-2".to_string();
    approved.predecessor_revision = Some(Counter(1));
    assert!(s.record_event(approved).is_ok());

    // Delayed older event cannot overwrite revision 2.
    let mut delayed = base_record(
        k1.clone(),
        AssignmentState::Withdrawn,
        "ev-101-delayed",
        now + Duration::minutes(2),
    );
    delayed.actor = "bob".to_string();
    delayed.actor_role = "maintainer".to_string();
    delayed.authorization_proof = "ssh:sig-bob".to_string();
    match s.record_event(delayed) {
        Err(OathError::Gate { status, .. }) => assert_eq!(status, GateStatus::Stale),
        other => panic!("expected stale error for delayed event, got {other:?}"),
    }

    // R39 atomic flow: approved directly as initial revision.
    let k2 = base_key("pr-102");
    let mut atomic = base_record(k2.clone(), AssignmentState::Approved, "ev-102-1", now);
    atomic.actor = "carol".to_string();
    atomic.actor_role = "maintainer".to_string();
    atomic.proposal_digest = "sha256:prop2".to_string();
    atomic.canonical_delta_digest = "sha256:delta2".to_string();
    atomic.rendered_revision_hash = "sha256:render2".to_string();
    atomic.effective_spec_digest = "sha256:spec2b".to_string();
    atomic.authorization_proof = "ssh:sig-carol".to_string();
    assert!(s.record_event(atomic).is_ok());

    // Persistence reload check.
    let reloaded = Store::open(Some(&store_path)).unwrap();
    let got_k1 = reloaded.latest(&k1).unwrap();
    assert_eq!(got_k1.revision, Counter(2));
    assert_eq!(got_k1.state, AssignmentState::Approved);
    assert_eq!(reloaded.history(&k1).len(), 2);
    let got_k2 = reloaded.latest(&k2).unwrap();
    assert_eq!(got_k2.revision, Counter(1));
    assert_eq!(got_k2.state, AssignmentState::Approved);
    assert!(reloaded.record_event(pending).is_ok());
}

#[test]
fn test_store_lifecycle_transitions_and_authorization() {
    let s = Arc::new(Store::in_memory());
    let k = base_key("pr-200");
    let now = Utc.with_ymd_and_hms(2027, 1, 2, 0, 0, 0).unwrap();

    // Non-allowlisted roles cannot approve (P0-13).
    for bad_role in ["", "agent", "Agent", "bot", "service", "workload", "contributor"] {
        let mut bad = base_record(k.clone(), AssignmentState::Approved, &format!("ev-bad-{bad_role}"), now);
        bad.actor = "agent-bot".to_string();
        bad.actor_role = bad_role.to_string();
        bad.parent_spec_digest = "sha256:p".to_string();
        bad.proposal_digest = "sha256:prop".to_string();
        bad.canonical_delta_digest = "sha256:delta".to_string();
        bad.rendered_revision_hash = "sha256:render".to_string();
        bad.effective_spec_digest = "sha256:s".to_string();
        bad.authorization_proof = "fake".to_string();
        assert!(s.record_event(bad).is_err(), "role {bad_role:?} should be rejected");
    }

    // Missing mandatory approval digests rejected (P1-23).
    let mut missing_digest = base_record(k.clone(), AssignmentState::Approved, "ev-missing-digest", now);
    missing_digest.actor = "maintainer".to_string();
    missing_digest.actor_role = "maintainer".to_string();
    missing_digest.parent_spec_digest = "sha256:p".to_string();
    missing_digest.proposal_digest = "sha256:prop".to_string();
    missing_digest.rendered_revision_hash = "sha256:render".to_string();
    missing_digest.effective_spec_digest = "sha256:s".to_string();
    missing_digest.authorization_proof = "ssh:sig-m".to_string();
    assert!(s.record_event(missing_digest.clone()).is_err());

    // Valid atomic approval.
    let mut approved = missing_digest;
    approved.canonical_delta_digest = "sha256:delta".to_string();
    approved.event_id = "ev-200-1".to_string();
    assert!(s.record_event(approved).is_ok());

    // Lifecycle transition without authorization proof must fail.
    let mut no_proof = base_record(
        k.clone(),
        AssignmentState::ReturnedToParent,
        "ev-200-2-noproof",
        now + Duration::minutes(1),
    );
    no_proof.revision = Counter(2);
    no_proof.predecessor_revision = Some(Counter(1));
    no_proof.actor = "maintainer".to_string();
    no_proof.actor_role = "maintainer".to_string();
    no_proof.parent_spec_digest = "sha256:p".to_string();
    assert!(s.record_event(no_proof.clone()).is_err());

    // Authorized return to parent succeeds and never resurrects earlier approval (R41).
    let mut returned = no_proof;
    returned.event_id = "ev-200-2".to_string();
    returned.authorization_proof = "ssh:sig-m-return".to_string();
    assert!(s.record_event(returned).is_ok());

    let resolver = Resolver::new(Some(s.clone()));
    let snap = s.snapshot("snap-1", &[k]);

    let pol = Policy::default_empty();
    let res = resolver
        .resolve_handoff(Some(&pol), &snap, "sha256:p", "sha256:s", "", now + Duration::minutes(2))
        .unwrap();
    assert_eq!(res.status, GateStatus::ReviewRequired);
    assert_eq!(res.reason_code, REASON_SPEC_UNAPPROVED_EDIT);
    assert!(!res.spec_approved);

    let res = resolver
        .resolve_handoff(Some(&pol), &snap, "sha256:p", "sha256:p", "", now + Duration::minutes(2))
        .unwrap();
    assert_eq!(res.status, GateStatus::Eligible);
    assert_eq!(res.reason_code, REASON_OK);
    assert!(!res.spec_approved);
}

#[test]
fn test_resolve_handoff_scenarios() {
    let resolver = Resolver::new(None);
    let pol = Policy {
        allow_multi_assignment: false,
        ..Policy::default_empty()
    };
    let now = Utc.with_ymd_and_hms(2027, 1, 3, 10, 0, 0).unwrap();
    let exp_past = now - Duration::minutes(1);
    let exp_future = now + Duration::hours(1);

    let mut approved = base_record(base_key("pr-1"), AssignmentState::Approved, "ev-approve", now);
    approved.revision = Counter(2);
    approved.predecessor_revision = Some(Counter(1));
    approved.actor = "maintainer".to_string();
    approved.actor_role = "maintainer".to_string();
    approved.parent_spec_digest = "sha256:parent".to_string();
    approved.proposal_digest = "sha256:prop".to_string();
    approved.canonical_delta_digest = "sha256:delta".to_string();
    approved.rendered_revision_hash = "sha256:render".to_string();
    approved.effective_spec_digest = "sha256:new".to_string();
    approved.authorization_proof = "ssh:sig".to_string();
    approved.expires_at = Some(exp_future);

    // 1. Tracked vs detached conflict (R40).
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                authoritative_absent: true,
                ..Default::default()
            },
            "sha256:parent",
            "sha256:a",
            "sha256:b",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::PolicyViolation);
    assert_eq!(res.reason_code, REASON_SPEC_TRACKED_DETACHED_CLASH);

    // 2. Non-authoritative lookup MUST NOT infer ordinary fix (R38).
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: false,
                ..Default::default()
            },
            "sha256:parent",
            "sha256:parent",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Inconclusive);
    assert_eq!(res.reason_code, REASON_ASSIGNMENT_MISSING);

    // 3. Multi-assignment rejected in Core (R40).
    let mut rec2 = approved.clone();
    rec2.key = base_key("pr-2");
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone(), rec2]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Inconclusive);
    assert_eq!(res.reason_code, REASON_MULTI_ASSIGNMENT_UNSUPPORTED);

    // 4. Authoritative absence + unchanged parent -> ordinary fix path (R38).
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                authoritative_absent: true,
                ..Default::default()
            },
            "sha256:parent",
            "sha256:parent",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Eligible);
    assert_eq!(res.reason_code, REASON_OK);
    assert!(!res.needs_spec_change);

    // 5. Authoritative absence + unapproved edit -> blocked (R38).
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                authoritative_absent: true,
                ..Default::default()
            },
            "sha256:parent",
            "sha256:edited",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::ReviewRequired);
    assert_eq!(res.reason_code, REASON_SPEC_UNAPPROVED_EDIT);

    // 6. Pending -> ReviewRequired (R39).
    let mut pending = approved.clone();
    pending.state = AssignmentState::Pending;
    pending.proposal_digest = "sha256:new".to_string();
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![pending.clone()]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::ReviewRequired);
    assert_eq!(res.reason_code, REASON_ASSIGNMENT_PENDING);

    // 7. Withdrawn / superseded / revoked -> assignment_invalid (R41).
    for kind in ["withdrawn", "superseded", "revoked"] {
        let mut r = approved.clone();
        match kind {
            "withdrawn" => r.state = AssignmentState::Withdrawn,
            "superseded" => r.state = AssignmentState::Superseded,
            _ => r.revoked = true,
        }
        let res = resolver
            .resolve_handoff(
                Some(&pol),
                &AssignmentSnapshot {
                    authoritative_lookup: true,
                    assignments: Some(vec![r]),
                    ..Default::default()
                },
                "sha256:parent",
                "sha256:new",
                "",
                now,
            )
            .unwrap();
        assert_ne!(res.status, GateStatus::Eligible, "{kind}");
        assert_eq!(res.reason_code, REASON_ASSIGNMENT_INVALID, "{kind}");
    }

    // 8. Expired -> waiver_expired.
    let mut exp_rec = approved.clone();
    exp_rec.expires_at = Some(exp_past);
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![exp_rec]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_ne!(res.status, GateStatus::Eligible);
    assert_eq!(res.reason_code, REASON_WAIVER_EXPIRED);

    // 9. Parent spec changed -> Stale / spec_advanced (R42).
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone()]),
                ..Default::default()
            },
            "sha256:parent-v2",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Stale);
    assert_eq!(res.reason_code, REASON_SPEC_ADVANCED);

    // 10. Candidate still presents parent when new spec expected -> block (R37).
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone()]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:parent",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Failed);
    assert_eq!(res.reason_code, REASON_SPEC_MISMATCH);

    // 11. Approved exact match -> eligible with spec_approved and approval_refs (R04, R37).
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone()]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Eligible);
    assert!(res.spec_approved);
    assert!(!res.approval_refs.is_empty());

    let res2 = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone()]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "sha256:new",
            now + Duration::minutes(1),
        )
        .unwrap();
    assert_eq!(res2.status, GateStatus::Eligible);
    assert!(res2.spec_approved);

    // 12. P0-13: Cross-project and cross-branch replay blocked.
    let other_proj = Policy {
        project_id: "other-proj".to_string(),
        target_ref: "refs/heads/main".to_string(),
        ..Policy::default_empty()
    };
    let res = resolver
        .resolve_handoff(
            Some(&other_proj),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone()]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::PolicyViolation);
    assert_eq!(res.reason_code, REASON_ASSIGNMENT_INVALID);

    let other_branch = Policy {
        project_id: "proj-oath".to_string(),
        target_ref: "refs/heads/release".to_string(),
        ..Policy::default_empty()
    };
    let res = resolver
        .resolve_handoff(
            Some(&other_branch),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone()]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::PolicyViolation);
    assert_eq!(res.reason_code, REASON_ASSIGNMENT_INVALID);

    // 13. P1-23: Pending assignment with parent spec drift returns stale/spec_advanced.
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![pending]),
                ..Default::default()
            },
            "sha256:parent-advanced",
            "sha256:new",
            "",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Stale);
    assert_eq!(res.reason_code, REASON_SPEC_ADVANCED);

    // 14. P1-23: Unauthenticated detached candidate spec rejected when candidate_spec_digest == "".
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                authoritative_absent: true,
                ..Default::default()
            },
            "sha256:parent",
            "",
            "sha256:detached-unauth",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::PolicyViolation);
    assert_eq!(res.reason_code, REASON_SPEC_UNAPPROVED_EDIT);

    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![approved.clone()]),
                ..Default::default()
            },
            "sha256:parent",
            "",
            "sha256:new",
            now,
        )
        .unwrap();
    assert_eq!(res.status, GateStatus::Eligible);
    assert!(res.spec_approved);

    // 15. P1-12: zero time does NOT skip expiry checks.
    let mut exp_zero = approved;
    exp_zero.expires_at = Some(Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).unwrap());
    let res = resolver
        .resolve_handoff(
            Some(&pol),
            &AssignmentSnapshot {
                authoritative_lookup: true,
                assignments: Some(vec![exp_zero]),
                ..Default::default()
            },
            "sha256:parent",
            "sha256:new",
            "",
            go_zero(),
        )
        .unwrap();
    assert_ne!(res.status, GateStatus::Eligible);
    assert_eq!(res.reason_code, REASON_WAIVER_EXPIRED);
}

#[test]
fn test_store_cross_process_reload_merge() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().join("shared.json");
    let s1 = Store::open(Some(&store_path)).unwrap();
    let s2 = Store::open(Some(&store_path)).unwrap();
    let now = Utc::now();

    let mut ra = base_record(base_key("pr-a"), AssignmentState::Pending, "ev-a", now);
    ra.parent_spec_digest = "sha256:p".to_string();
    ra.proposal_digest = "sha256:pa".to_string();
    s1.record_event(ra).unwrap();

    let mut rb = base_record(base_key("pr-b"), AssignmentState::Pending, "ev-b", now);
    rb.actor = "bob".to_string();
    rb.parent_spec_digest = "sha256:p".to_string();
    rb.proposal_digest = "sha256:pb".to_string();
    s2.record_event(rb).unwrap();

    let reloaded = Store::open(Some(&store_path)).unwrap();
    let snap = reloaded.snapshot("final", &[]);
    assert_eq!(snap.assignments.unwrap().len(), 2);
}

#[test]
fn test_store_concurrent_reads_and_writes() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().join("concurrent.json");
    let s = Arc::new(Store::open(Some(&store_path)).unwrap());
    let mut handles = Vec::new();
    for i in 0..8u8 {
        let ch = (b'a' + i) as char;
        let k = base_key(&format!("pr-{ch}"));
        let sw = s.clone();
        let kw = k.clone();
        handles.push(thread::spawn(move || {
            let mut r = base_record(kw.clone(), AssignmentState::Pending, &format!("ev-{}", kw.change_id), Utc::now());
            r.parent_spec_digest = "sha256:p".to_string();
            r.proposal_digest = "sha256:prop".to_string();
            let _ = sw.record_event(r);
        }));
        let sr = s.clone();
        handles.push(thread::spawn(move || {
            let _ = sr.snapshot("snap", &[]);
            let _ = sr.latest(&k);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let snap = s.snapshot("final", &[]);
    assert_eq!(snap.assignments.unwrap().len(), 8);
}

trait PolicyTestExt {
    fn default_empty() -> Self;
}

impl PolicyTestExt for Policy {
    fn default_empty() -> Self {
        serde_json::from_str("{}").unwrap()
    }
}
