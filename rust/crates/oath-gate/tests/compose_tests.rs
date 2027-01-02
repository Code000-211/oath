//! Port of `internal/review/compose_test.go`.

use chrono::{DateTime, Duration, TimeZone, Utc};
use oath_core::types::{
    AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState, Counter, DeploymentMode,
    GateStatus, Policy, SignerIdentity, REASON_ASSIGNMENT_MISSING, REASON_AUTHORITATIVE_CONFLICT,
    REASON_MULTI_ASSIGNMENT_UNSUPPORTED, REASON_SPEC_MISMATCH, REASON_SPEC_TRACKED_DETACHED_CLASH,
    REASON_WAIVER_EXPIRED, SSHSIG_NAMESPACE_APPROVAL,
};
use oath_evidence::keys::{generate_ed25519_keypair, parse_openssh_public_key};
use oath_evidence::sshsig::sign_sshsig;
use oath_gate::review::{
    assignment_approval_payload, compose_assignments, composition_rule_payload,
    compute_default_combined_spec_digest, CompositionRule, Resolver,
};
use std::sync::Arc;

fn base_key(change_id: &str) -> AssignmentKey {
    AssignmentKey {
        provider: "github".to_string(),
        project_id: "proj-oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        change_id: change_id.to_string(),
    }
}

fn empty_policy() -> Policy {
    serde_json::from_str("{}").unwrap()
}

type SignFn = Box<dyn Fn(&[u8]) -> String>;

fn make_approver(principal: &str, role: &str) -> (SignFn, SignerIdentity) {
    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let (_, key_id) = parse_openssh_public_key(&pub_line).unwrap();
    let sign_fn: SignFn = Box::new(move |msg: &[u8]| {
        let sig = sign_sshsig(&priv_key, SSHSIG_NAMESPACE_APPROVAL, msg).unwrap();
        String::from_utf8(sig).unwrap()
    });
    (
        sign_fn,
        SignerIdentity {
            principal: principal.to_string(),
            role: role.to_string(),
            public_key: pub_line,
            key_id,
            revoked: false,
            namespaces: vec![SSHSIG_NAMESPACE_APPROVAL.to_string()],
            valid_after: None,
            valid_before: None,
        },
    )
}

fn sign_assignment(rec: &mut AssignmentRecord, sign_fn: &SignFn) {
    let msg = assignment_approval_payload(rec).unwrap();
    rec.authorization_proof = sign_fn(&msg);
}

fn sign_composition_rule(
    parent_spec: &str,
    rule: &mut CompositionRule,
    sign_fn: &SignFn,
    actor: &str,
    role: &str,
) {
    rule.rule_actor = actor.to_string();
    rule.rule_actor_role = role.to_string();
    let msg = composition_rule_payload(parent_spec, rule).unwrap();
    rule.rule_authorization_proof = sign_fn(&msg);
}

#[allow(clippy::too_many_arguments)]
fn approved_assignment(
    sign_fn: &SignFn,
    change_id: &str,
    scope: &str,
    parent_spec: &str,
    delta: &str,
    effective: &str,
    exp: Option<DateTime<Utc>>,
) -> AssignmentRecord {
    let mut rec = AssignmentRecord {
        key: base_key(change_id),
        scope: scope.to_string(),
        revision: Counter(1),
        predecessor_revision: None,
        state: AssignmentState::Approved,
        actor: "alice".to_string(),
        actor_role: "maintainer".to_string(),
        event_id: format!("ev-{change_id}"),
        parent_spec_digest: parent_spec.to_string(),
        proposal_digest: format!("prop-{change_id}"),
        canonical_delta_digest: delta.to_string(),
        effective_spec_digest: effective.to_string(),
        rendered_revision_hash: format!("render-{change_id}"),
        authorization_proof: String::new(),
        successor_revision: None,
        revoked: false,
        expires_at: exp,
        recorded_at: Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap(),
    };
    sign_assignment(&mut rec, sign_fn);
    rec
}

#[test]
fn test_compose_assignments_core_rejects_multi_assignment() {
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let exp = Some(now + Duration::hours(1));
    let (priv_key, signer) = make_approver("alice", "maintainer");
    let a1 = approved_assignment(&priv_key, "pr-1", "spec/auth", "parent", "d1", "e1", exp);
    let a2 = approved_assignment(&priv_key, "pr-2", "spec/billing", "parent", "d2", "e2", exp);

    let snap = AssignmentSnapshot {
        snapshot_id: "snap-1".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![a1, a2]),
    };
    let pol = Policy {
        project_id: "proj-oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: DeploymentMode::Enforced.as_str().to_string(),
        require_personal_sig: true,
        allow_multi_assignment: false,
        ..empty_policy()
    };
    let rule = CompositionRule {
        allow_disjoint_parallel: true,
        allowed_signers: vec![signer],
        ..Default::default()
    };
    let res = compose_assignments(Some(&pol), &snap, "parent", "cand", "", &rule, now).unwrap();
    assert_eq!(res.status, GateStatus::Inconclusive);
    assert_eq!(res.reason_code, REASON_MULTI_ASSIGNMENT_UNSUPPORTED);
}

#[test]
fn test_compose_assignments_disjoint_parallel_and_omission_extra_and_clash() {
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let exp = Some(now + Duration::hours(1));
    let (priv_key, signer) = make_approver("alice", "maintainer");
    let pol = Policy {
        project_id: "proj-oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: DeploymentMode::Enforced.as_str().to_string(),
        require_personal_sig: true,
        allow_multi_assignment: true,
        ..empty_policy()
    };
    let a1 = approved_assignment(&priv_key, "pr-1", "spec/auth", "parent", "d1", "e1", exp);
    let a2 = approved_assignment(&priv_key, "pr-2", "spec/billing", "parent", "d2", "e2", exp);
    let a3 = approved_assignment(&priv_key, "pr-3", "spec/extra", "parent", "d3", "e3", exp);

    let expected_combined = compute_default_combined_spec_digest("parent", &[a1.clone(), a2.clone()]);
    let snap = AssignmentSnapshot {
        snapshot_id: "snap-disjoint".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![a2.clone(), a1.clone()]), // intentionally unsorted
    };
    let rule = CompositionRule {
        allow_disjoint_parallel: true,
        expected_assignment_ids: vec!["pr-1".to_string(), "pr-2".to_string()],
        allowed_signers: vec![signer],
        ..Default::default()
    };

    // Valid disjoint parallel composition succeeds via Resolver::with_composition_rule.
    let res = Resolver::new(None)
        .with_composition_rule(rule.clone())
        .resolve_handoff(Some(&pol), &snap, "parent", &expected_combined, "", now)
        .unwrap();
    assert_eq!(res.status, GateStatus::Eligible);
    assert!(res.spec_approved);
    assert_eq!(res.approval_refs.len(), 2);
    assert!(res
        .approval_refs
        .iter()
        .any(|r| r == "assignment:github:pr-1:rev=1:event=ev-pr-1"));
    assert!(res
        .approval_refs
        .iter()
        .any(|r| r == "assignment:github:pr-2:rev=1:event=ev-pr-2"));

    // Missing allowed_signers in ModeEnforced / require_personal_sig fails closed (P0-04).
    let mut no_signers = rule.clone();
    no_signers.allowed_signers.clear();
    let r = compose_assignments(Some(&pol), &snap, "parent", &expected_combined, "", &no_signers, now).unwrap();
    assert_eq!(r.status, GateStatus::PolicyViolation);

    // Forged or whitespace authorization_proof rejected (P0-04).
    let mut forged = a2.clone();
    forged.authorization_proof = "   ".to_string();
    let mut forged_snap = snap.clone();
    forged_snap.assignments = Some(vec![a1.clone(), forged.clone()]);
    let r = compose_assignments(Some(&pol), &forged_snap, "parent", &expected_combined, "", &rule, now).unwrap();
    assert_ne!(r.status, GateStatus::Eligible);

    forged.authorization_proof = "ssh:fake-sig".to_string();
    forged_snap.assignments = Some(vec![a1.clone(), forged]);
    let r = compose_assignments(Some(&pol), &forged_snap, "parent", &expected_combined, "", &rule, now).unwrap();
    assert_eq!(r.status, GateStatus::PolicyViolation);

    // Dropped contributing assignment rejected (omission detection even when len == 1!).
    let omitted_snap = AssignmentSnapshot {
        snapshot_id: "snap-omitted".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![a1.clone()]),
    };
    let r = compose_assignments(Some(&pol), &omitted_snap, "parent", &expected_combined, "", &rule, now).unwrap();
    assert_eq!(r.status, GateStatus::PolicyViolation);
    assert_eq!(r.reason_code, REASON_ASSIGNMENT_MISSING);

    // Unexpected EXTRA contributing assignment rejected when expected_assignment_ids is set (P1-05).
    let extra_snap = AssignmentSnapshot {
        snapshot_id: "snap-extra".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![a1.clone(), a2.clone(), a3]),
    };
    let r = compose_assignments(Some(&pol), &extra_snap, "parent", &expected_combined, "", &rule, now).unwrap();
    assert_eq!(r.status, GateStatus::PolicyViolation);
    assert_eq!(r.reason_code, REASON_AUTHORITATIVE_CONFLICT);

    // Pending assignment on index 0 MUST NOT mask policy violation on index 1 (P1-05).
    let mut pend = a1.clone();
    pend.state = AssignmentState::Pending;
    let mut bad_proj = a2.clone();
    bad_proj.key.project_id = "evil-other-project".to_string();
    let mask_snap = AssignmentSnapshot {
        snapshot_id: "snap-mask".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![pend, bad_proj]),
    };
    let r = compose_assignments(Some(&pol), &mask_snap, "parent", &expected_combined, "", &rule, now).unwrap();
    assert_eq!(r.status, GateStatus::PolicyViolation);

    // authorized_disjoint_spec_digest mismatch MUST be caught even when compute_combined_spec_digest is None (P0-04).
    let mut bad_auth_disjoint = rule.clone();
    bad_auth_disjoint.authorized_disjoint_spec_digest = "forged-digest".to_string();
    bad_auth_disjoint.compute_combined_spec_digest = None;
    let r = compose_assignments(Some(&pol), &snap, "parent", "forged-digest", "", &bad_auth_disjoint, now).unwrap();
    assert_eq!(r.status, GateStatus::PolicyViolation);
    assert_eq!(r.reason_code, REASON_SPEC_MISMATCH);

    // Tracked vs detached candidate conflict rejected.
    let r = compose_assignments(Some(&pol), &snap, "parent", &expected_combined, "detached-conflict", &rule, now).unwrap();
    assert_eq!(r.status, GateStatus::PolicyViolation);
    assert_eq!(r.reason_code, REASON_SPEC_TRACKED_DETACHED_CLASH);

    // One expired contributing assignment rejects entire composition.
    let mut a2_exp = a2;
    a2_exp.expires_at = Some(now - Duration::minutes(1));
    sign_assignment(&mut a2_exp, &priv_key);
    let exp_snap = AssignmentSnapshot {
        snapshot_id: "snap-exp".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![a1, a2_exp]),
    };
    let r = compose_assignments(Some(&pol), &exp_snap, "parent", &expected_combined, "", &rule, now).unwrap();
    assert_eq!(r.status, GateStatus::Failed);
    assert_eq!(r.reason_code, REASON_WAIVER_EXPIRED);

    // Wrong candidate spec digest rejected.
    let r = compose_assignments(Some(&pol), &snap, "parent", "wrong-cand-spec", "", &rule, now).unwrap();
    assert_eq!(r.status, GateStatus::Failed);
    assert_eq!(r.reason_code, REASON_SPEC_MISMATCH);
}

#[test]
fn test_compose_assignments_scope_traversal_wildcard_and_overlapping_proof() {
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let exp = Some(now + Duration::hours(1));
    let (priv_key, signer) = make_approver("alice", "maintainer");
    let pol = Policy {
        project_id: "proj-oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: DeploymentMode::Enforced.as_str().to_string(),
        require_personal_sig: true,
        allow_multi_assignment: true,
        ..empty_policy()
    };

    // Traversal, wildcard, comma, and control-char scopes MUST fail closed (P0-04).
    for bad_scope in ["spec/other/../core", "spec/*", "spec/a,b", "spec/a\x07b", "spec/./auth"] {
        let a1 = approved_assignment(&priv_key, "pr-1", "spec/core", "parent", "d1", "e1", exp);
        let a2 = approved_assignment(&priv_key, "pr-2", bad_scope, "parent", "d2", "e2", exp);
        let snap = AssignmentSnapshot {
            snapshot_id: "s".to_string(),
            authoritative_lookup: true,
            authoritative_absent: false,
            assignments: Some(vec![a1, a2]),
        };
        let rule = CompositionRule {
            allow_disjoint_parallel: true,
            allowed_signers: vec![signer.clone()],
            ..Default::default()
        };
        let res = compose_assignments(Some(&pol), &snap, "parent", "cand", "", &rule, now).unwrap();
        assert_eq!(res.status, GateStatus::PolicyViolation, "scope {bad_scope:?}");
    }

    // Overlapping scopes.
    let a1 = approved_assignment(&priv_key, "pr-1", "spec/core", "parent", "d1", "e1", exp);
    let a2 = approved_assignment(&priv_key, "pr-2", "spec/core/rules", "parent", "d2", "e2", exp);
    let snap = AssignmentSnapshot {
        snapshot_id: "snap-overlap".to_string(),
        authoritative_lookup: true,
        authoritative_absent: false,
        assignments: Some(vec![a1.clone(), a2.clone()]),
    };

    // Unresolved overlap without ordering + authorized combined digest MUST fail closed!
    let res = compose_assignments(
        Some(&pol),
        &snap,
        "parent",
        "cand",
        "",
        &CompositionRule {
            allow_disjoint_parallel: true,
            allowed_signers: vec![signer.clone()],
            ..Default::default()
        },
        now,
    )
    .unwrap();
    assert_eq!(res.status, GateStatus::PolicyViolation);
    assert_eq!(res.reason_code, REASON_MULTI_ASSIGNMENT_UNSUPPORTED);

    // Overlapping with None compute_combined_spec_digest and bogus authorized_combined_spec_digest MUST fail!
    let mut bogus_rule = CompositionRule {
        allow_disjoint_parallel: false,
        expected_assignment_ids: vec!["pr-1".to_string(), "pr-2".to_string()],
        ordered_change_ids: vec!["pr-2".to_string(), "pr-1".to_string()],
        authorized_combined_spec_digest: "bogus-combined-digest".to_string(),
        allowed_signers: vec![signer.clone()],
        compute_combined_spec_digest: None,
        ..Default::default()
    };
    sign_composition_rule("parent", &mut bogus_rule, &priv_key, "alice", "maintainer");
    let res = compose_assignments(Some(&pol), &snap, "parent", "bogus-combined-digest", "", &bogus_rule, now).unwrap();
    assert_eq!(res.status, GateStatus::Failed);
    assert_eq!(res.reason_code, REASON_SPEC_MISMATCH);

    // Overlapping with correct combined digest BUT missing rule_authorization_proof MUST fail!
    let authorized_digest = compute_default_combined_spec_digest("parent", &[a2, a1]);
    let unsigned_rule = CompositionRule {
        allow_disjoint_parallel: false,
        expected_assignment_ids: vec!["pr-1".to_string(), "pr-2".to_string()],
        ordered_change_ids: vec!["pr-2".to_string(), "pr-1".to_string()],
        authorized_combined_spec_digest: authorized_digest.clone(),
        allowed_signers: vec![signer],
        compute_combined_spec_digest: Some(Arc::new(compute_default_combined_spec_digest)),
        ..Default::default()
    };
    let res = compose_assignments(Some(&pol), &snap, "parent", &authorized_digest, "", &unsigned_rule, now).unwrap();
    assert_eq!(res.status, GateStatus::PolicyViolation);

    // Explicit authorized ordering + combined delta digest + signed rule proof succeeds!
    let mut signed_rule = unsigned_rule;
    sign_composition_rule("parent", &mut signed_rule, &priv_key, "alice", "maintainer");
    let res = compose_assignments(Some(&pol), &snap, "parent", &authorized_digest, "", &signed_rule, now).unwrap();
    assert_eq!(res.status, GateStatus::Eligible);
    assert!(res.spec_approved);
}
