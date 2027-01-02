//! Protected assignment handoff resolution and SSHSIG approval verification
//! (R37, R38, R40, R41, R42).

use crate::review::compose::{compose_assignments, CompositionRule};
use crate::review::store::{effective_now, is_allowed_human_role, Store};
use chrono::{DateTime, Utc};
use oath_core::jcs::canonicalize_json;
use oath_core::types::{
    AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState, Counter, GateStatus,
    OathError, OpenDecision, Policy, SignerIdentity, REASON_ASSIGNMENT_INVALID,
    REASON_ASSIGNMENT_MISSING, REASON_ASSIGNMENT_PENDING, REASON_AUTHORITATIVE_CONFLICT,
    REASON_MULTI_ASSIGNMENT_UNSUPPORTED, REASON_OK, REASON_SPEC_ADVANCED, REASON_SPEC_MISMATCH,
    REASON_SPEC_TRACKED_DETACHED_CLASH, REASON_SPEC_UNAPPROVED_EDIT, REASON_WAIVER_EXPIRED,
    SSHSIG_NAMESPACE_APPROVAL,
};
use oath_evidence::keys::parse_openssh_public_key;
use oath_evidence::sshsig::verify_sshsig;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

/// Output of resolving an authoritative assignment snapshot against parent and
/// candidate spec representations (R37-R42).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffResolution {
    pub snapshot: AssignmentSnapshot,
    pub status: GateStatus,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_spec_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actual_spec_digest: String,
    #[serde(default)]
    pub needs_spec_change: bool,
    #[serde(default)]
    pub spec_approved: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_decisions: Vec<OpenDecision>,
}

/// Evaluates protected assignment snapshots against candidate specs following
/// R37, R38, R40, R41, and R42.
#[derive(Debug, Clone, Default)]
pub struct Resolver {
    store: Option<Arc<Store>>,
    composition_rule: Option<CompositionRule>,
}

impl Resolver {
    /// Constructs a `Resolver` optionally backed by a `Store`.
    pub fn new(store: Option<Arc<Store>>) -> Self {
        Self {
            store,
            composition_rule: None,
        }
    }

    /// Attaches a `CompositionRule` used when `pol.allow_multi_assignment` is true
    /// and multiple contributing assignments are present (R40).
    pub fn with_composition_rule(mut self, rule: CompositionRule) -> Self {
        self.composition_rule = Some(rule);
        self
    }

    /// Returns the backing `Store`, or `None` if stateless.
    pub fn store(&self) -> Option<&Arc<Store>> {
        self.store.as_ref()
    }

    /// Resolves the authoritative assignment snapshot against the parent spec and
    /// candidate (tracked and/or detached) spec representations.
    pub fn resolve_handoff(
        &self,
        pol: Option<&Policy>,
        snap: &AssignmentSnapshot,
        parent_spec_digest: &str,
        candidate_spec_digest: &str,
        detached_spec_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<HandoffResolution, OathError> {
        let now = effective_now(now);
        let mut res = HandoffResolution {
            snapshot: snap.clone(),
            status: GateStatus::Inconclusive,
            reason_code: REASON_ASSIGNMENT_MISSING.to_string(),
            expected_spec_digest: String::new(),
            actual_spec_digest: String::new(),
            needs_spec_change: false,
            spec_approved: false,
            approval_refs: Vec::new(),
            open_decisions: Vec::new(),
        };

        // Tracked vs detached candidate conflict halts admission immediately (R40, §2.4).
        if !candidate_spec_digest.is_empty()
            && !detached_spec_digest.is_empty()
            && candidate_spec_digest != detached_spec_digest
        {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_SPEC_TRACKED_DETACHED_CLASH.to_string();
            res.expected_spec_digest = parent_spec_digest.to_string();
            res.actual_spec_digest = candidate_spec_digest.to_string();
            return Ok(res);
        }

        // Do NOT silently adopt an unauthenticated detached candidate spec when tracked
        // candidate_spec_digest is empty; it is permitted only if backed by an authorized
        // AssignmentState::Approved record referencing it (P1-23).
        let detached_only = candidate_spec_digest.is_empty() && !detached_spec_digest.is_empty();
        let actual_spec = if !candidate_spec_digest.is_empty() {
            candidate_spec_digest
        } else {
            detached_spec_digest
        };
        res.actual_spec_digest = actual_spec.to_string();

        // Non-authoritative lookup NEVER infers an ordinary fix (R38).
        if !snap.authoritative_lookup {
            res.status = GateStatus::Inconclusive;
            res.reason_code = REASON_ASSIGNMENT_MISSING.to_string();
            res.expected_spec_digest = parent_spec_digest.to_string();
            return Ok(res);
        }

        let assignments = snap.assignments.as_deref().unwrap_or(&[]);

        // Contradictory snapshot flags fail closed.
        if snap.authoritative_absent && !assignments.is_empty() {
            res.status = GateStatus::Inconclusive;
            res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
            res.expected_spec_digest = parent_spec_digest.to_string();
            return Ok(res);
        }

        // Multi-assignment rejection in Core (R40), or delegate to compose_assignments
        // when opted in via pol.allow_multi_assignment and a CompositionRule is supplied.
        if assignments.len() > 1 {
            if let (Some(p), Some(rule)) = (pol, self.composition_rule.as_ref())
                && p.allow_multi_assignment
            {
                return compose_assignments(
                    pol,
                    snap,
                    parent_spec_digest,
                    candidate_spec_digest,
                    detached_spec_digest,
                    rule,
                    now,
                );
            }
            res.status = GateStatus::Inconclusive;
            res.reason_code = REASON_MULTI_ASSIGNMENT_UNSUPPORTED.to_string();
            res.expected_spec_digest = parent_spec_digest.to_string();
            return Ok(res);
        }

        // Confirmed authoritative absence (R38).
        if assignments.is_empty() {
            if !snap.authoritative_absent {
                res.status = GateStatus::Inconclusive;
                res.reason_code = REASON_ASSIGNMENT_MISSING.to_string();
                res.expected_spec_digest = parent_spec_digest.to_string();
                return Ok(res);
            }
            if detached_only {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_SPEC_UNAPPROVED_EDIT.to_string();
                res.expected_spec_digest = parent_spec_digest.to_string();
                return Ok(res);
            }
            return Ok(resolve_no_delta(res, parent_spec_digest, actual_spec));
        }

        let rec = &assignments[0];

        // Block cross-project / cross-branch assignment replay (P0-13).
        if let Some(p) = pol {
            if !p.project_id.is_empty() && rec.key.project_id != p.project_id {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                res.expected_spec_digest = parent_spec_digest.to_string();
                return Ok(res);
            }
            if !p.target_ref.is_empty() && rec.key.target_ref != p.target_ref {
                res.status = GateStatus::PolicyViolation;
                res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                res.expected_spec_digest = parent_spec_digest.to_string();
                return Ok(res);
            }
        }

        match rec.state {
            AssignmentState::None => {
                if detached_only {
                    res.status = GateStatus::PolicyViolation;
                    res.reason_code = REASON_SPEC_UNAPPROVED_EDIT.to_string();
                    res.expected_spec_digest = parent_spec_digest.to_string();
                    return Ok(res);
                }
                Ok(resolve_no_delta(res, parent_spec_digest, actual_spec))
            }
            AssignmentState::ReturnedToParent => {
                if rec.authorization_proof.is_empty() || !is_allowed_human_role(&rec.actor_role) {
                    res.status = GateStatus::Failed;
                    res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                    res.expected_spec_digest = parent_spec_digest.to_string();
                    return Ok(res);
                }
                if detached_only {
                    res.status = GateStatus::PolicyViolation;
                    res.reason_code = REASON_SPEC_UNAPPROVED_EDIT.to_string();
                    res.expected_spec_digest = parent_spec_digest.to_string();
                    return Ok(res);
                }
                // Returned to parent contributes no spec delta and NEVER resurrects an earlier approval (R41).
                Ok(resolve_no_delta(res, parent_spec_digest, actual_spec))
            }
            AssignmentState::Pending => {
                // Parent spec drift on pending assignment surfaces stale (P1-23).
                if rec.parent_spec_digest != parent_spec_digest {
                    res.status = GateStatus::Stale;
                    res.reason_code = REASON_SPEC_ADVANCED.to_string();
                    res.expected_spec_digest = if !rec.effective_spec_digest.is_empty() {
                        rec.effective_spec_digest.clone()
                    } else {
                        rec.proposal_digest.clone()
                    };
                    res.needs_spec_change = true;
                    return Ok(res);
                }
                if detached_only {
                    res.status = GateStatus::PolicyViolation;
                    res.reason_code = REASON_SPEC_UNAPPROVED_EDIT.to_string();
                    res.expected_spec_digest = parent_spec_digest.to_string();
                    return Ok(res);
                }
                let expected = if !rec.effective_spec_digest.is_empty() {
                    rec.effective_spec_digest.clone()
                } else {
                    rec.proposal_digest.clone()
                };
                res.status = GateStatus::ReviewRequired;
                res.reason_code = REASON_ASSIGNMENT_PENDING.to_string();
                res.expected_spec_digest = expected;
                res.needs_spec_change = true;
                res.open_decisions = vec![OpenDecision {
                    id: format!("assignment-pending:{}", rec.key.change_id),
                    kind: "meaning".to_string(),
                    summary: format!(
                        "protected assignment {} (rev {}) is pending approval",
                        rec.key.change_id, rec.revision.0
                    ),
                    scope: rec.scope.clone(),
                    reason_code: REASON_ASSIGNMENT_PENDING.to_string(),
                }];
                Ok(res)
            }
            AssignmentState::Withdrawn | AssignmentState::Superseded => {
                res.status = GateStatus::Failed;
                res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                res.expected_spec_digest = parent_spec_digest.to_string();
                Ok(res)
            }
            AssignmentState::Approved => {
                if rec.revoked {
                    res.status = GateStatus::Failed;
                    res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                    res.expected_spec_digest = parent_spec_digest.to_string();
                    return Ok(res);
                }
                if let Some(exp) = rec.expires_at
                    && now >= exp
                {
                    res.status = GateStatus::Failed;
                    res.reason_code = REASON_WAIVER_EXPIRED.to_string();
                    res.expected_spec_digest = rec.effective_spec_digest.clone();
                    return Ok(res);
                }
                if !is_allowed_human_role(&rec.actor_role) || rec.authorization_proof.is_empty() {
                    res.status = GateStatus::Failed;
                    res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                    res.expected_spec_digest = rec.effective_spec_digest.clone();
                    return Ok(res);
                }
                if rec.effective_spec_digest.is_empty()
                    || rec.proposal_digest.is_empty()
                    || rec.canonical_delta_digest.is_empty()
                    || rec.rendered_revision_hash.is_empty()
                {
                    res.status = GateStatus::Inconclusive;
                    res.reason_code = REASON_ASSIGNMENT_INVALID.to_string();
                    res.expected_spec_digest = parent_spec_digest.to_string();
                    return Ok(res);
                }
                // Parent spec drift invalidates prior approval binding (R37, R42).
                if rec.parent_spec_digest != parent_spec_digest {
                    res.status = GateStatus::Stale;
                    res.reason_code = REASON_SPEC_ADVANCED.to_string();
                    res.expected_spec_digest = rec.effective_spec_digest.clone();
                    res.needs_spec_change = true;
                    return Ok(res);
                }
                // Candidate (or authorized detached candidate) must match the exact approved effective spec (R37).
                if actual_spec != rec.effective_spec_digest {
                    if detached_only {
                        res.status = GateStatus::PolicyViolation;
                        res.reason_code = REASON_SPEC_UNAPPROVED_EDIT.to_string();
                        res.expected_spec_digest = rec.effective_spec_digest.clone();
                        res.needs_spec_change = true;
                        return Ok(res);
                    }
                    res.status = GateStatus::Failed;
                    res.reason_code = REASON_SPEC_MISMATCH.to_string();
                    res.expected_spec_digest = rec.effective_spec_digest.clone();
                    res.needs_spec_change = true;
                    return Ok(res);
                }
                res.status = GateStatus::Eligible;
                res.reason_code = REASON_OK.to_string();
                res.expected_spec_digest = rec.effective_spec_digest.clone();
                res.needs_spec_change = rec.effective_spec_digest != parent_spec_digest;
                res.spec_approved = true;
                res.approval_refs = vec![format!(
                    "assignment:{}:{}:rev={}:event={}",
                    rec.key.provider, rec.key.change_id, rec.revision.0, rec.event_id
                )];
                Ok(res)
            }
        }
    }
}

fn resolve_no_delta(
    mut res: HandoffResolution,
    parent_spec_digest: &str,
    actual_spec: &str,
) -> HandoffResolution {
    res.expected_spec_digest = parent_spec_digest.to_string();
    res.spec_approved = false;
    if actual_spec != parent_spec_digest {
        res.status = GateStatus::ReviewRequired;
        res.reason_code = REASON_SPEC_UNAPPROVED_EDIT.to_string();
        res.needs_spec_change = true;
        res.open_decisions = vec![OpenDecision {
            id: "spec-unapproved-edit".to_string(),
            kind: "meaning".to_string(),
            summary: "candidate spec differs from protected parent without an approved assignment"
                .to_string(),
            scope: String::new(),
            reason_code: REASON_SPEC_UNAPPROVED_EDIT.to_string(),
        }];
        return res;
    }
    res.status = GateStatus::Eligible;
    res.reason_code = REASON_OK.to_string();
    res.needs_spec_change = false;
    res
}

/// Produces the canonical RFC 8785 JSON payload signed by a human approver's
/// SSHSIG `authorization_proof` (P1-R3).
pub fn assignment_approval_payload(rec: &AssignmentRecord) -> Result<Vec<u8>, OathError> {
    #[derive(Serialize)]
    struct Payload<'a> {
        key: &'a AssignmentKey,
        scope: &'a str,
        revision: Counter,
        state: AssignmentState,
        actor: &'a str,
        actor_role: &'a str,
        event_id: &'a str,
        parent_spec_digest: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        proposal_digest: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        canonical_delta_digest: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        effective_spec_digest: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        rendered_revision_hash: &'a str,
    }
    let payload = Payload {
        key: &rec.key,
        scope: &rec.scope,
        revision: rec.revision,
        state: rec.state,
        actor: &rec.actor,
        actor_role: &rec.actor_role,
        event_id: &rec.event_id,
        parent_spec_digest: &rec.parent_spec_digest,
        proposal_digest: &rec.proposal_digest,
        canonical_delta_digest: &rec.canonical_delta_digest,
        effective_spec_digest: &rec.effective_spec_digest,
        rendered_revision_hash: &rec.rendered_revision_hash,
    };
    let raw = serde_json::to_vec(&payload).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            format!("marshal assignment approval payload: {e}"),
            false,
        )
    })?;
    canonicalize_json(&raw)
}

/// Cryptographically verifies `rec.authorization_proof` against `allowed_signers`
/// (enforcing global revocation, namespace, validity window, human role allowlist,
/// and principal match with `rec.actor` — P1-R3).
pub fn verify_assignment_approval_proof(
    rec: &AssignmentRecord,
    allowed: &[SignerIdentity],
    now: DateTime<Utc>,
) -> Result<(), OathError> {
    let proof = rec.authorization_proof.trim();
    if proof.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            "missing assignment authorization_proof",
            false,
        ));
    }
    if !is_allowed_human_role(&rec.actor_role) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            format!("unauthorized assignment actor_role {:?}", rec.actor_role),
            false,
        ));
    }
    let now = effective_now(now);
    let msg = assignment_approval_payload(rec).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            format!("canonicalize assignment approval payload: {e}"),
            false,
        )
    })?;

    verify_approval_sshsig(
        proof,
        &rec.actor,
        allowed,
        &msg,
        now,
        "assignment authorization_proof",
    )
}

/// Shared SSHSIG verifier for human approval proofs (assignments and composition rules).
pub(crate) fn verify_approval_sshsig(
    proof: &str,
    expected_actor: &str,
    allowed: &[SignerIdentity],
    msg: &[u8],
    now: DateTime<Utc>,
    label: &str,
) -> Result<(), OathError> {
    let mut revoked_keys = HashSet::new();
    for s in allowed {
        if !s.revoked {
            continue;
        }
        if let Ok((_, key_id)) = parse_openssh_public_key(&s.public_key) {
            revoked_keys.insert(key_id);
        }
    }

    let mut matched_revoked = false;
    for s in allowed {
        let Ok((pub_key, key_id)) = parse_openssh_public_key(&s.public_key) else {
            continue;
        };
        if verify_sshsig(proof.as_bytes(), &pub_key, SSHSIG_NAMESPACE_APPROVAL, msg).is_err() {
            continue;
        }
        if s.revoked || revoked_keys.contains(&key_id) {
            matched_revoked = true;
            continue;
        }
        if !is_allowed_human_role(&s.role) {
            continue;
        }
        if !s.namespaces.is_empty()
            && !s
                .namespaces
                .iter()
                .any(|ns| ns == SSHSIG_NAMESPACE_APPROVAL)
        {
            continue;
        }
        if let Some(after) = s.valid_after
            && now < after
        {
            continue;
        }
        if let Some(before) = s.valid_before
            && now >= before
        {
            continue;
        }
        if s.principal != expected_actor {
            continue;
        }
        return Ok(());
    }

    if matched_revoked {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            format!("{label} signed by revoked key"),
            false,
        ));
    }
    Err(OathError::gate(
        GateStatus::PolicyViolation,
        REASON_ASSIGNMENT_INVALID,
        format!("{label} failed cryptographic SSHSIG verification against allowed_signers"),
        false,
    ))
}
