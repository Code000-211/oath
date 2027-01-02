//! Multi-assignment composition rules and SSHSIG rule verification (R40).

use crate::review::handoff::{
    verify_approval_sshsig, verify_assignment_approval_proof, HandoffResolution, Resolver,
};
use crate::review::store::{effective_now, is_allowed_human_role};
use chrono::{DateTime, Utc};
use git_core::collisions::{canonical_collision_key, is_escaping_rel_path};
use oath_core::jcs::{canonical_json_and_sha256, canonicalize_json};
use oath_core::types::{
    AssignmentRecord, AssignmentSnapshot, AssignmentState, DeploymentMode, GateStatus, OathError,
    OpenDecision, Policy, SignerIdentity, REASON_ASSIGNMENT_INVALID, REASON_ASSIGNMENT_MISSING,
    REASON_ASSIGNMENT_PENDING, REASON_AUTHORITATIVE_CONFLICT, REASON_MULTI_ASSIGNMENT_UNSUPPORTED,
    REASON_OK, REASON_SPEC_ADVANCED, REASON_SPEC_MISMATCH, REASON_SPEC_TRACKED_DETACHED_CLASH,
    REASON_SPEC_UNAPPROVED_EDIT, REASON_WAIVER_EXPIRED,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Callback computing a combined expected spec digest from `parent_spec_digest`
/// and ordered contributing assignments.
pub type CombinedSpecDigestFn = Arc<dyn Fn(&str, &[AssignmentRecord]) -> String + Send + Sync>;

/// Explicit authorization rule for composing multiple contributing assignments
/// when `pol.allow_multi_assignment` is true (R40).
#[derive(Clone, Default)]
pub struct CompositionRule {
    pub allow_disjoint_parallel: bool,
    pub project_id: String,
    pub target_ref: String,
    pub expected_assignment_ids: Vec<String>,
    pub ordered_change_ids: Vec<String>,
    pub authorized_combined_spec_digest: String,
    pub authorized_disjoint_spec_digest: String,
    pub allowed_signers: Vec<SignerIdentity>,
    pub rule_actor: String,
    pub rule_actor_role: String,
    pub rule_authorization_proof: String,
    pub compute_combined_spec_digest: Option<CombinedSpecDigestFn>,
}

impl std::fmt::Debug for CompositionRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositionRule")
            .field("allow_disjoint_parallel", &self.allow_disjoint_parallel)
            .field("project_id", &self.project_id)
            .field("target_ref", &self.target_ref)
            .field("expected_assignment_ids", &self.expected_assignment_ids)
            .field("ordered_change_ids", &self.ordered_change_ids)
            .field(
                "authorized_combined_spec_digest",
                &self.authorized_combined_spec_digest,
            )
            .field(
                "authorized_disjoint_spec_digest",
                &self.authorized_disjoint_spec_digest,
            )
            .field("allowed_signers", &self.allowed_signers)
            .field("rule_actor", &self.rule_actor)
            .field("rule_actor_role", &self.rule_actor_role)
            .field(
                "compute_combined_spec_digest",
                &self.compute_combined_spec_digest.is_some(),
            )
            .finish()
    }
}

/// Produces the canonical RFC 8785 JSON payload signed by a human approver
/// authorizing an overlapping multi-assignment composition rule.
pub fn composition_rule_payload(
    parent_spec_digest: &str,
    rule: &CompositionRule,
) -> Result<Vec<u8>, OathError> {
    #[derive(Serialize)]
    struct Payload<'a> {
        #[serde(skip_serializing_if = "str::is_empty")]
        project_id: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        target_ref: &'a str,
        parent_spec_digest: &'a str,
        ordered_change_ids: &'a [String],
        authorized_combined_spec_digest: &'a str,
        actor: &'a str,
        actor_role: &'a str,
    }
    let payload = Payload {
        project_id: &rule.project_id,
        target_ref: &rule.target_ref,
        parent_spec_digest,
        ordered_change_ids: &rule.ordered_change_ids,
        authorized_combined_spec_digest: &rule.authorized_combined_spec_digest,
        actor: &rule.rule_actor,
        actor_role: &rule.rule_actor_role,
    };
    let raw = serde_json::to_vec(&payload).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            format!("marshal composition rule payload: {e}"),
            false,
        )
    })?;
    canonicalize_json(&raw)
}

/// Cryptographically verifies `rule.rule_authorization_proof` against
/// `rule.allowed_signers` for overlapping multi-assignment composition rules.
pub fn verify_composition_rule_proof(
    parent_spec_digest: &str,
    rule: &CompositionRule,
    now: DateTime<Utc>,
) -> Result<(), OathError> {
    let proof = rule.rule_authorization_proof.trim();
    if proof.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            "missing composition rule authorization_proof for overlapping assignments",
            false,
        ));
    }
    if !is_allowed_human_role(&rule.rule_actor_role) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            format!(
                "unauthorized composition rule actor_role {:?}",
                rule.rule_actor_role
            ),
            false,
        ));
    }
    if rule.rule_actor.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            "missing composition rule actor",
            false,
        ));
    }
    let now = effective_now(now);
    let msg = composition_rule_payload(parent_spec_digest, rule).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            format!("canonicalize composition rule payload: {e}"),
            false,
        )
    })?;

    verify_approval_sshsig(
        proof,
        &rule.rule_actor,
        &rule.allowed_signers,
        &msg,
        now,
        "composition rule authorization_proof",
    )
}

/// Resolves multiple contributing protected assignments when opted in via
/// `pol.allow_multi_assignment` (R40 positive path). When multi-assignment is
/// not opted in and `snap.assignments.len() > 1`, preserves Core rejection with
/// `REASON_MULTI_ASSIGNMENT_UNSUPPORTED`.
pub fn compose_assignments(
    pol: Option<&Policy>,
    snap: &AssignmentSnapshot,
    parent_spec_digest: &str,
    candidate_spec_digest: &str,
    detached_spec_digest: &str,
    rule: &CompositionRule,
    now: DateTime<Utc>,
) -> Result<HandoffResolution, OathError> {
    let now = effective_now(now);
    let mut res = HandoffResolution {
        snapshot: snap.clone(),
        status: GateStatus::Inconclusive,
        reason_code: REASON_ASSIGNMENT_MISSING.to_string(),
        expected_spec_digest: parent_spec_digest.to_string(),
        actual_spec_digest: String::new(),
        needs_spec_change: false,
        spec_approved: false,
        approval_refs: Vec::new(),
        open_decisions: Vec::new(),
    };

    // Tracked vs detached candidate conflict halts admission immediately (R40).
    if !candidate_spec_digest.is_empty()
        && !detached_spec_digest.is_empty()
        && candidate_spec_digest != detached_spec_digest
    {
        res.status = GateStatus::PolicyViolation;
        res.reason_code = REASON_SPEC_TRACKED_DETACHED_CLASH.to_string();
        res.actual_spec_digest = candidate_spec_digest.to_string();
        return Ok(res);
    }

    let detached_only = candidate_spec_digest.is_empty() && !detached_spec_digest.is_empty();
    let actual_spec = if !candidate_spec_digest.is_empty() {
        candidate_spec_digest
    } else {
        detached_spec_digest
    };
    res.actual_spec_digest = actual_spec.to_string();

    if !snap.authoritative_lookup {
        res.status = GateStatus::Inconclusive;
        res.reason_code = REASON_ASSIGNMENT_MISSING.to_string();
        return Ok(res);
    }
    let assignments = snap.assignments.as_deref().unwrap_or(&[]);
    if snap.authoritative_absent && !assignments.is_empty() {
        res.status = GateStatus::Inconclusive;
        res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
        return Ok(res);
    }

    // Reject multi-assignment when not opted in (preserves Core behavior).
    if assignments.len() > 1 && pol.is_none_or(|p| !p.allow_multi_assignment) {
        res.status = GateStatus::Inconclusive;
        res.reason_code = REASON_MULTI_ASSIGNMENT_UNSUPPORTED.to_string();
        return Ok(res);
    }

    // Detect duplicate, omitted, AND unexpected extra contributing assignments.
    let Ok(by_change_id) = index_assignments_by_change_id(assignments) else {
        res.status = GateStatus::PolicyViolation;
        res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
        return Ok(res);
    };
    if !rule.expected_assignment_ids.is_empty() {
        let mut expected_seen = HashSet::with_capacity(rule.expected_assignment_ids.len());
        for raw_id in &rule.expected_assignment_ids {
            let id = raw_id.trim();
            if id.is_empty() {
                continue;
            }
            if !expected_seen.insert(id) {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return Ok(res);
            }
            if !by_change_id.contains_key(id) {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_ASSIGNMENT_MISSING.to_string();
                res.open_decisions = vec![OpenDecision {
                    id: format!("assignment-omitted:{id}"),
                    kind: "prerequisite".to_string(),
                    summary: format!(
                        "contributing assignment {id:?} was omitted from composition snapshot"
                    ),
                    scope: String::new(),
                    reason_code: REASON_ASSIGNMENT_MISSING.to_string(),
                }];
                return Ok(res);
            }
        }
        if by_change_id.len() != expected_seen.len() {
            let mut extra: Vec<&str> = by_change_id
                .keys()
                .copied()
                .filter(|id| !expected_seen.contains(id))
                .collect();
            extra.sort_unstable();
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
            for id in extra {
                res.open_decisions.push(OpenDecision {
                    id: format!("assignment-unexpected:{id}"),
                    kind: "prerequisite".to_string(),
                    summary: format!(
                        "unexpected extra contributing assignment {id:?} not in expected_assignment_ids"
                    ),
                    scope: String::new(),
                    reason_code: REASON_AUTHORITATIVE_CONFLICT.to_string(),
                });
            }
            return Ok(res);
        }
    }

    // Cryptographic verification is required in Mode B2, when require_personal_sig is set,
    // or whenever allowed_signers is provided.
    let require_crypto = !rule.allowed_signers.is_empty()
        || pol.is_some_and(|p| p.mode == DeploymentMode::Enforced.as_str() || p.require_personal_sig);

    // Single-assignment or empty snapshot delegates to single-assignment Core resolver
    // and enforces cryptographic authorization_proof when require_crypto is active (NEW-P2-04).
    if assignments.len() <= 1 {
        let mut single_res = Resolver::new(None).resolve_handoff(
            pol,
            snap,
            parent_spec_digest,
            candidate_spec_digest,
            detached_spec_digest,
            now,
        )?;
        if assignments.is_empty() || !require_crypto {
            return Ok(single_res);
        }
        if matches!(
            single_res.status,
            GateStatus::Eligible | GateStatus::ReviewRequired
        ) {
            if rule.allowed_signers.is_empty() {
                single_res.status = GateStatus::PolicyViolation;
                single_res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                return Ok(single_res);
            }
            let rec = &assignments[0];
            if rec.state == AssignmentState::Approved
                && verify_assignment_approval_proof(rec, &rule.allowed_signers, now).is_err()
            {
                single_res.status = GateStatus::PolicyViolation;
                single_res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                return Ok(single_res);
            }
        }
        return Ok(single_res);
    }

    if let Some(p) = pol {
        if !rule.project_id.is_empty() && rule.project_id != p.project_id {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
            return Ok(res);
        }
        if !p.target_ref.is_empty() && !rule.target_ref.is_empty() && rule.target_ref != p.target_ref
        {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
            return Ok(res);
        }
    }
    if require_crypto && rule.allowed_signers.is_empty() {
        res.status = GateStatus::PolicyViolation;
        res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
        return Ok(res);
    }

    // Validate ALL contributing assignments BEFORE returning AssignmentPending so
    // PolicyViolation / Failed / Stale / Inconclusive ALWAYS take precedence over ReviewRequired!
    let mut first_failed: Option<HandoffResolution> = None;
    let mut first_stale: Option<HandoffResolution> = None;
    let mut first_inconclusive: Option<HandoffResolution> = None;
    let mut pending_decisions: Vec<OpenDecision> = Vec::new();

    for rec in assignments {
        if let Some(p) = pol {
            if !p.project_id.is_empty() && rec.key.project_id != p.project_id {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                return Ok(res);
            }
            if !p.target_ref.is_empty() && rec.key.target_ref != p.target_ref {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                return Ok(res);
            }
        }
        if rec.key.provider.is_empty()
            || rec.key.change_id.is_empty()
            || rec.event_id.is_empty()
            || rec.actor.is_empty()
        {
            if first_inconclusive.is_none() {
                first_inconclusive = Some(HandoffResolution {
                    snapshot: snap.clone(),
                    status: GateStatus::Inconclusive,
                    reason_code: REASON_ASSIGNMENT_INVALID.to_string(),
                    expected_spec_digest: parent_spec_digest.to_string(),
                    actual_spec_digest: actual_spec.to_string(),
                    needs_spec_change: false,
                    spec_approved: false,
                    approval_refs: Vec::new(),
                    open_decisions: Vec::new(),
                });
            }
            continue;
        }
        // Strictly validate scope before disjointness checks.
        if validate_and_normalize_scope(&rec.scope).is_none() {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
            return Ok(res);
        }
        match rec.state {
            AssignmentState::Pending => {
                if rec.parent_spec_digest != parent_spec_digest {
                    if first_stale.is_none() {
                        first_stale = Some(HandoffResolution {
                            snapshot: snap.clone(),
                            status: GateStatus::Stale,
                            reason_code: REASON_SPEC_ADVANCED.to_string(),
                            expected_spec_digest: parent_spec_digest.to_string(),
                            actual_spec_digest: actual_spec.to_string(),
                            needs_spec_change: true,
                            spec_approved: false,
                            approval_refs: Vec::new(),
                            open_decisions: Vec::new(),
                        });
                    }
                    continue;
                }
                pending_decisions.push(OpenDecision {
                    id: format!("assignment-pending:{}", rec.key.change_id),
                    kind: "meaning".to_string(),
                    summary: format!(
                        "contributing assignment {} (rev {}) is pending approval",
                        rec.key.change_id, rec.revision.0
                    ),
                    scope: rec.scope.clone(),
                    reason_code: REASON_ASSIGNMENT_PENDING.to_string(),
                });
                continue;
            }
            AssignmentState::Approved => {}
            _ => {
                if first_failed.is_none() {
                    first_failed = Some(HandoffResolution {
                        snapshot: snap.clone(),
                        status: GateStatus::Failed,
                        reason_code: REASON_ASSIGNMENT_INVALID.to_string(),
                        expected_spec_digest: parent_spec_digest.to_string(),
                        actual_spec_digest: actual_spec.to_string(),
                        needs_spec_change: false,
                        spec_approved: false,
                        approval_refs: Vec::new(),
                        open_decisions: Vec::new(),
                    });
                }
                continue;
            }
        }

        if rec.revoked {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
            return Ok(res);
        }
        if let Some(exp) = rec.expires_at
            && now >= exp
        {
            if first_failed.is_none() {
                first_failed = Some(HandoffResolution {
                    snapshot: snap.clone(),
                    status: GateStatus::Failed,
                    reason_code: REASON_WAIVER_EXPIRED.to_string(),
                    expected_spec_digest: parent_spec_digest.to_string(),
                    actual_spec_digest: actual_spec.to_string(),
                    needs_spec_change: false,
                    spec_approved: false,
                    approval_refs: Vec::new(),
                    open_decisions: Vec::new(),
                });
            }
            continue;
        }
        if !is_allowed_human_role(&rec.actor_role) || rec.authorization_proof.trim().is_empty() {
            if first_failed.is_none() {
                first_failed = Some(HandoffResolution {
                    snapshot: snap.clone(),
                    status: GateStatus::Failed,
                    reason_code: REASON_ASSIGNMENT_INVALID.to_string(),
                    expected_spec_digest: parent_spec_digest.to_string(),
                    actual_spec_digest: actual_spec.to_string(),
                    needs_spec_change: false,
                    spec_approved: false,
                    approval_refs: Vec::new(),
                    open_decisions: Vec::new(),
                });
            }
            continue;
        }
        if require_crypto
            && verify_assignment_approval_proof(rec, &rule.allowed_signers, now).is_err()
        {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
            return Ok(res);
        }
        if rec.effective_spec_digest.is_empty()
            || rec.proposal_digest.is_empty()
            || rec.canonical_delta_digest.is_empty()
            || rec.rendered_revision_hash.is_empty()
        {
            if first_inconclusive.is_none() {
                first_inconclusive = Some(HandoffResolution {
                    snapshot: snap.clone(),
                    status: GateStatus::Inconclusive,
                    reason_code: REASON_ASSIGNMENT_INVALID.to_string(),
                    expected_spec_digest: parent_spec_digest.to_string(),
                    actual_spec_digest: actual_spec.to_string(),
                    needs_spec_change: false,
                    spec_approved: false,
                    approval_refs: Vec::new(),
                    open_decisions: Vec::new(),
                });
            }
            continue;
        }
        if rec.parent_spec_digest != parent_spec_digest {
            if first_stale.is_none() {
                first_stale = Some(HandoffResolution {
                    snapshot: snap.clone(),
                    status: GateStatus::Stale,
                    reason_code: REASON_SPEC_ADVANCED.to_string(),
                    expected_spec_digest: parent_spec_digest.to_string(),
                    actual_spec_digest: actual_spec.to_string(),
                    needs_spec_change: true,
                    spec_approved: false,
                    approval_refs: Vec::new(),
                    open_decisions: Vec::new(),
                });
            }
            continue;
        }
    }

    if let Some(failed) = first_failed {
        return Ok(failed);
    }
    if let Some(stale) = first_stale {
        return Ok(stale);
    }
    if let Some(inc) = first_inconclusive {
        return Ok(inc);
    }
    if !pending_decisions.is_empty() {
        res.status = GateStatus::ReviewRequired;
        res.reason_code = REASON_ASSIGNMENT_PENDING.to_string();
        res.needs_spec_change = true;
        res.open_decisions = pending_decisions;
        return Ok(res);
    }

    // Determine scope disjointness across all contributing assignments using strictly normalized scopes.
    let disjoint = all_scopes_pairwise_disjoint(assignments);

    let (ordered_records, expected_digest) = if disjoint && rule.allow_disjoint_parallel {
        let mut ordered: Vec<AssignmentRecord> = assignments.to_vec();
        ordered.sort_by(|a, b| a.key.change_id.cmp(&b.key.change_id));
        let computed = compute_expected_combined_spec_digest(
            parent_spec_digest,
            &ordered,
            rule.compute_combined_spec_digest.as_ref(),
        );
        if !rule.authorized_disjoint_spec_digest.is_empty()
            && computed != rule.authorized_disjoint_spec_digest
        {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_SPEC_MISMATCH.to_string();
            res.expected_spec_digest = rule.authorized_disjoint_spec_digest.clone();
            res.needs_spec_change = true;
            return Ok(res);
        }
        (ordered, computed)
    } else {
        // Overlapping scopes (or parallel disjoint mode disabled) require explicit
        // authorized ordering, explicit authorized combined delta digest, recomputation,
        // AND authorization proof for the overlapping composition rule.
        if rule.ordered_change_ids.is_empty()
            || rule.authorized_combined_spec_digest.trim().is_empty()
        {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_MULTI_ASSIGNMENT_UNSUPPORTED.to_string();
            res.needs_spec_change = true;
            return Ok(res);
        }
        let Ok(ordered) = order_assignments_exactly(&by_change_id, &rule.ordered_change_ids) else {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_MULTI_ASSIGNMENT_UNSUPPORTED.to_string();
            res.needs_spec_change = true;
            return Ok(res);
        };
        let computed = compute_expected_combined_spec_digest(
            parent_spec_digest,
            &ordered,
            rule.compute_combined_spec_digest.as_ref(),
        );
        if computed != rule.authorized_combined_spec_digest {
            res.status = GateStatus::Failed;
            res.reason_code = REASON_SPEC_MISMATCH.to_string();
            res.expected_spec_digest = rule.authorized_combined_spec_digest.clone();
            res.needs_spec_change = true;
            return Ok(res);
        }
        if require_crypto {
            if verify_composition_rule_proof(parent_spec_digest, rule, now).is_err() {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                res.needs_spec_change = true;
                return Ok(res);
            }
        } else if rule.rule_authorization_proof.trim().is_empty() {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
            res.needs_spec_change = true;
            return Ok(res);
        }
        (ordered, rule.authorized_combined_spec_digest.clone())
    };

    res.expected_spec_digest = expected_digest.clone();
    res.needs_spec_change = expected_digest != parent_spec_digest;

    if actual_spec != expected_digest {
        if detached_only {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_SPEC_UNAPPROVED_EDIT.to_string();
            return Ok(res);
        }
        res.status = GateStatus::Failed;
        res.reason_code = REASON_SPEC_MISMATCH.to_string();
        return Ok(res);
    }

    res.status = GateStatus::Eligible;
    res.reason_code = REASON_OK.to_string();
    res.spec_approved = true;
    res.approval_refs = ordered_records
        .iter()
        .map(|rec| {
            format!(
                "assignment:{}:{}:rev={}:event={}",
                rec.key.provider, rec.key.change_id, rec.revision.0, rec.event_id
            )
        })
        .collect();
    Ok(res)
}

/// Deterministically hashes `parent_spec_digest` and the ordered contributing
/// deltas via RFC 8785 SHA-256.
pub fn compute_default_combined_spec_digest(
    parent_spec_digest: &str,
    ordered: &[AssignmentRecord],
) -> String {
    #[derive(Serialize)]
    struct DeltaItem<'a> {
        change_id: &'a str,
        scope: String,
        canonical_delta_digest: &'a str,
        effective_spec_digest: &'a str,
    }
    #[derive(Serialize)]
    struct Payload<'a> {
        parent_spec_digest: &'a str,
        deltas: Vec<DeltaItem<'a>>,
    }
    let deltas = ordered
        .iter()
        .map(|rec| DeltaItem {
            change_id: &rec.key.change_id,
            scope: validate_and_normalize_scope(&rec.scope).unwrap_or_default(),
            canonical_delta_digest: &rec.canonical_delta_digest,
            effective_spec_digest: &rec.effective_spec_digest,
        })
        .collect();
    let payload = Payload {
        parent_spec_digest,
        deltas,
    };
    canonical_json_and_sha256(&payload)
        .map(|(_, d)| d)
        .unwrap_or_default()
}

fn compute_expected_combined_spec_digest(
    parent_spec_digest: &str,
    ordered: &[AssignmentRecord],
    f: Option<&CombinedSpecDigestFn>,
) -> String {
    if let Some(cb) = f {
        cb(parent_spec_digest, ordered)
    } else {
        compute_default_combined_spec_digest(parent_spec_digest, ordered)
    }
}

fn index_assignments_by_change_id(
    assignments: &[AssignmentRecord],
) -> Result<HashMap<&str, &AssignmentRecord>, ()> {
    let mut out = HashMap::with_capacity(assignments.len());
    for rec in assignments {
        if out.insert(rec.key.change_id.as_str(), rec).is_some() {
            return Err(());
        }
    }
    Ok(out)
}

fn order_assignments_exactly(
    by_id: &HashMap<&str, &AssignmentRecord>,
    ordered_ids: &[String],
) -> Result<Vec<AssignmentRecord>, ()> {
    if ordered_ids.len() != by_id.len() {
        return Err(());
    }
    let mut seen = HashSet::with_capacity(ordered_ids.len());
    let mut out = Vec::with_capacity(ordered_ids.len());
    for id in ordered_ids {
        if !seen.insert(id.as_str()) {
            return Err(());
        }
        let rec = by_id.get(id.as_str()).ok_or(())?;
        out.push((*rec).clone());
    }
    Ok(out)
}

fn all_scopes_pairwise_disjoint(assignments: &[AssignmentRecord]) -> bool {
    for i in 0..assignments.len() {
        let Some(sa) = validate_and_normalize_scope(&assignments[i].scope) else {
            return false;
        };
        for rec_b in &assignments[(i + 1)..] {
            let Some(sb) = validate_and_normalize_scope(&rec_b.scope) else {
                return false;
            };
            if scopes_overlap(&sa, &sb) {
                return false;
            }
        }
    }
    true
}

fn validate_and_normalize_scope(s: &str) -> Option<String> {
    if s.is_empty() || s.trim() != s {
        return None;
    }
    for ch in s.chars() {
        if (ch as u32) < 0x20 || ch == '\x7f' {
            return None;
        }
        if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}' | ',' | '\\') {
            return None;
        }
    }
    if is_escaping_rel_path(s) {
        return None;
    }
    Some(canonical_collision_key(s))
}

fn scopes_overlap(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}
