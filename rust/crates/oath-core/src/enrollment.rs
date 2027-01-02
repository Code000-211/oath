//! 3-path profile enrollment (R13, R14), canonical authoritative view digests,
//! and signed external regression-set pointer validation (R10, R42), matching
//! `internal/policy/policy.go` (`ValidateEnrollment`) and `internal/policy/regression.go`.

use crate::jcs::{canonical_json_and_sha256, validate_strict_json_no_case_collisions};
use crate::types::{
    AuthoritativeView, Counter, DSSEEnvelope, EnrollmentMode, EnrollmentRequest, GateStatus,
    InTotoStatement, OathError, Policy, SignerIdentity, PREDICATE_TYPE_SPEC_CHANGE,
    REASON_AUTHORITATIVE_CONFLICT, REASON_BASELINE_UNAVAILABLE, REASON_DUPLICATE_JSON_KEY,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_MIGRATION_UNSUPPORTED,
    REASON_MISSING_INDEPENDENT_OBSERVER, REASON_POLICY_VIOLATION, REASON_SPEC_ADVANCED,
    REASON_WAIVER_EXPIRED, SSHSIG_NAMESPACE_SPEC,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Canonical schema version for signed external regression-set pointers.
pub const SCHEMA_VERSION_REGRESSION_SET: &str = "oath.regression-set/v1";

/// Signer roles permitted to sign external regression-set pointers (R10).
pub const ALLOWED_REGRESSION_PUBLISHER_ROLES: &[&str] =
    &["maintainer", "publisher", "owner", "security"];

/// Trait abstracting cryptographic DSSE quorum verification (implemented by `oath-evidence`)
/// so `oath-core` stays free of circular crate dependencies while unconditionally enforcing
/// signature verification in both `enrollment` (R10) and `spec::lineage` (R12).
pub trait EnvelopeVerifier {
    fn verify_envelope_quorum(
        &self,
        env: &DSSEEnvelope,
        namespace: &str,
        allowed: &[SignerIdentity],
        allowed_roles: &[&str],
        min_quorum: usize,
        now: DateTime<Utc>,
    ) -> Result<(InTotoStatement, Vec<SignerIdentity>), OathError>;
}

/// One confirmed regression case in an external signed regression set.
/// Unconfirmed failure reports MUST NEVER be admitted (R10).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionCaseEntry {
    #[serde(default)]
    pub case_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub confirmed_by: String,
    #[serde(default)]
    pub confirmation_evidence_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub severity: String,
}

/// External, versioned, DSSE-signed regression-set pointer bound into authoritative view V (R10, R42).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionSetPointer {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub revision: Counter,
    #[serde(default)]
    pub set_digest: String,
    #[serde(default)]
    pub cases: Vec<RegressionCaseEntry>,
    pub published_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Result of verifying and binding a signed external regression-set pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundRegressionSet {
    pub pointer: RegressionSetPointer,
    pub signer: SignerIdentity,
    pub view: AuthoritativeView,
}

/// Enforces the exact 3-path profile enrollment rules (R13, R14).
pub fn validate_enrollment(req: &EnrollmentRequest) -> Result<EnrollmentMode, OathError> {
    if req.baseline_lost {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
            format!(
                "profile {:?} has a lost baseline; cannot enroll as greenfield",
                req.profile
            ),
            false,
        ));
    }
    if req.candidate_derived_list {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "profile {:?} cannot enroll using a candidate-derived inventory",
                req.profile
            ),
            false,
        ));
    }
    if req.baseline_timed_out {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
            format!(
                "profile {:?} baseline timed out on B; timeout cannot substitute for baseline run",
                req.profile
            ),
            false,
        ));
    }
    if req.baseline_ran_on_b {
        return Ok(EnrollmentMode::ExecutableOnB);
    }

    // Path 2: Genuinely new area (root manifest absent on B is NOT proof alone).
    if req.root_manifest_absent_on_b {
        if req.has_predecessor_or_history || req.has_inherited_obligations {
            if req.technical_impossibility {
                return Err(OathError::gate(
                    GateStatus::ReviewRequired,
                    REASON_MIGRATION_UNSUPPORTED,
                    format!(
                        "profile {:?} has predecessor/inherited obligations; incompatible migration is unsupported in Core and stays blocked",
                        req.profile
                    ),
                    false,
                ));
            }
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_BASELINE_UNAVAILABLE,
                format!(
                    "profile {:?} root manifest absent on B but predecessor/inherited obligations exist",
                    req.profile
                ),
                false,
            ));
        }
        if !req.technical_impossibility || req.impossibility_evidence.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_BASELINE_UNAVAILABLE,
                format!(
                    "profile {:?} requires evidenced technical impossibility to enroll without running on B",
                    req.profile
                ),
                false,
            ));
        }
        if req
            .independent_inventory
            .as_ref()
            .is_none_or(|inv| inv.cases.is_empty())
        {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_MISSING_INDEPENDENT_OBSERVER,
                format!(
                    "profile {:?} requires non-empty independent starting inventory for new area enrollment",
                    req.profile
                ),
                false,
            ));
        }
        return Ok(EnrollmentMode::GenuinelyNewArea);
    }

    // Path 3: Incompatible migration is explicitly unsupported in Core (Freeze-Review §3, P1-22).
    if req.technical_impossibility {
        if req.impossibility_evidence.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_MIGRATION_UNSUPPORTED,
                format!(
                    "profile {:?} migration requires technical impossibility evidence",
                    req.profile
                ),
                false,
            ));
        }
        if req
            .independent_inventory
            .as_ref()
            .is_none_or(|inv| inv.cases.is_empty())
        {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_MIGRATION_UNSUPPORTED,
                format!(
                    "profile {:?} incompatible migration requires non-empty independent inventory",
                    req.profile
                ),
                false,
            ));
        }
        return Err(OathError::gate(
            GateStatus::ReviewRequired,
            REASON_MIGRATION_UNSUPPORTED,
            format!(
                "profile {:?} incompatible migration is unsupported in Core and stays blocked until predecessor-to-successor obligation mapping is implemented",
                req.profile
            ),
            false,
        ));
    }

    // Runner unavailable / baseline did not run on B without proven impossibility.
    Err(OathError::gate(
        GateStatus::Inconclusive,
        REASON_BASELINE_UNAVAILABLE,
        format!(
            "profile {:?} baseline did not run on B and no substitute is permitted",
            req.profile
        ),
        false,
    ))
}

/// Computes the RFC 8785 canonical SHA-256 digest over cases sorted deterministically by `case_id`.
pub fn compute_regression_set_digest(cases: &[RegressionCaseEntry]) -> Result<String, OathError> {
    let mut sorted = cases.to_vec();
    sorted.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    let (_, digest) = canonical_json_and_sha256(&sorted)?;
    Ok(digest)
}

#[derive(Serialize)]
struct ViewDigestTuple<'a> {
    mode: &'a str,
    base_commit: &'a str,
    ledger_commit: &'a str,
    regression_set_revision: &'a str,
    regression_set_digest: &'a str,
}

/// Computes the canonical authoritative `view_digest` binding
/// `(mode, base_commit, ledger_commit, revision, set_digest)` so advancing the
/// external regression-set revision invalidates pending decisions even when B is unchanged (R10, R42).
pub fn compute_bound_view_digest(
    base_view: &AuthoritativeView,
    revision: &str,
    set_digest: &str,
) -> Result<String, OathError> {
    let tuple = ViewDigestTuple {
        mode: &base_view.mode,
        base_commit: &base_view.base_commit,
        ledger_commit: &base_view.ledger_commit,
        regression_set_revision: revision,
        regression_set_digest: set_digest,
    };
    let (_, digest) = canonical_json_and_sha256(&tuple)?;
    Ok(digest)
}

/// Canonical helper delegating to [`compute_bound_view_digest`] using `view`'s own
/// `regression_set_revision` and `regression_set_digest` fields.
pub fn compute_authoritative_view_digest(view: &AuthoritativeView) -> Result<String, OathError> {
    compute_bound_view_digest(view, &view.regression_set_revision, &view.regression_set_digest)
}

/// Resolves and validates an authoritative view by verifying its required fields and
/// recomputing (or validating) its canonical `view_digest`.
pub fn resolve_authoritative_view(view: &AuthoritativeView) -> Result<AuthoritativeView, OathError> {
    if view.mode.trim().is_empty() || view.base_commit.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "authoritative view must specify mode and base_commit",
            false,
        ));
    }
    let prev = view.regression_set_revision.trim();
    if !prev.is_empty() {
        parse_strict_u64(prev).map_err(|_| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "bound regression set revision {prev:?} is not a valid unsigned integer"
                ),
                false,
            )
        })?;
    }
    let computed = compute_authoritative_view_digest(view)?;
    if !view.view_digest.is_empty() && view.view_digest != computed {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_AUTHORITATIVE_CONFLICT,
            format!(
                "authoritative view_digest mismatch: declared {:?} vs computed {:?}",
                view.view_digest, computed
            ),
            false,
        ));
    }
    let mut resolved = view.clone();
    resolved.view_digest = computed;
    Ok(resolved)
}

/// Cryptographically verifies an external signed regression-set pointer against
/// `expected_project_id` and `expected_target_ref`, enforces independent confirmation
/// evidence and monotonic revision (rejecting rollback, non-numeric prior revisions,
/// and same-revision equivocation), and returns a fresh `AuthoritativeView` binding
/// the new revision and set digest (R10, R42).
pub fn verify_and_bind_regression_pointer(
    env: Option<&DSSEEnvelope>,
    verifier: &dyn EnvelopeVerifier,
    allowed: &[SignerIdentity],
    base_view: &AuthoritativeView,
    expected_project_id: &str,
    expected_target_ref: &str,
    now: Option<DateTime<Utc>>,
) -> Result<BoundRegressionSet, OathError> {
    let now = now.unwrap_or_else(Utc::now);
    if base_view.base_commit.trim().is_empty() || base_view.mode.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "base authoritative view must specify mode and base_commit",
            false,
        ));
    }
    if expected_project_id.trim().is_empty() || expected_target_ref.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "expected project_id and target_ref are required for regression pointer verification",
            false,
        ));
    }
    let env = env.ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "regression-set DSSE envelope must not be nil",
            false,
        )
    })?;

    let (stmt, signers) = verifier.verify_envelope_quorum(
        env,
        SSHSIG_NAMESPACE_SPEC,
        allowed,
        ALLOWED_REGRESSION_PUBLISHER_ROLES,
        1,
        now,
    )?;
    if stmt.predicate_type != PREDICATE_TYPE_SPEC_CHANGE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "regression pointer requires predicateType {PREDICATE_TYPE_SPEC_CHANGE:?}, got {:?}",
                stmt.predicate_type
            ),
            false,
        ));
    }

    let pred_bytes = stmt.predicate.get().as_bytes();
    validate_strict_json_no_case_collisions(pred_bytes)?;
    let ptr: RegressionSetPointer = serde_json::from_slice(pred_bytes).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("strict JSON decode failed for regression pointer: {e}"),
            false,
        )
    })?;
    validate_regression_pointer(&ptr, now)?;

    // Block cross-project and cross-branch regression-set replay (P0-05).
    if ptr.project_id != expected_project_id {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "regression pointer project_id {:?} does not match expected {expected_project_id:?}",
                ptr.project_id
            ),
            false,
        ));
    }
    if ptr.target_ref != expected_target_ref {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "regression pointer target_ref {:?} does not match expected {expected_target_ref:?}",
                ptr.target_ref
            ),
            false,
        ));
    }

    // Recompute canonical set digest and confirm exact binding to both ptr.set_digest and in-toto subject.
    let computed_digest = compute_regression_set_digest(&ptr.cases)?;
    if ptr.set_digest != computed_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "regression set_digest mismatch: declared {:?} vs computed {:?}",
                ptr.set_digest, computed_digest
            ),
            false,
        ));
    }
    let subject_matched = stmt
        .subject
        .iter()
        .any(|subj| subj.digest.get("sha256").map(String::as_str) == Some(computed_digest.as_str()));
    if !subject_matched {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "in-toto statement subject sha256 does not bind regression set_digest",
            false,
        ));
    }

    let rev_str = ptr.revision.0.to_string();
    let view_digest = compute_bound_view_digest(base_view, &rev_str, &computed_digest)?;

    // Fail closed on non-numeric prior revision, rollback, and same-revision equivocation.
    let prev = base_view.regression_set_revision.trim();
    if !prev.is_empty() {
        let prev_num = parse_strict_u64(prev).map_err(|_| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "bound regression set revision {prev:?} is not a valid unsigned integer"
                ),
                false,
            )
        })?;
        if ptr.revision.0 < prev_num {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_SPEC_ADVANCED,
                format!(
                    "regression set revision {} regresses below bound revision {prev_num}",
                    ptr.revision.0
                ),
                false,
            ));
        }
        if ptr.revision.0 == prev_num
            && (view_digest != base_view.view_digest
                || (!base_view.regression_set_digest.is_empty()
                    && base_view.regression_set_digest != computed_digest))
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "equivocating regression set pointer at revision {} (view_digest mismatch)",
                    ptr.revision.0
                ),
                false,
            ));
        }
    }

    let mut next_view = base_view.clone();
    next_view.regression_set_revision = rev_str;
    next_view.regression_set_digest = computed_digest;
    next_view.view_digest = view_digest;

    Ok(BoundRegressionSet {
        pointer: ptr,
        signer: signers[0].clone(),
        view: next_view,
    })
}

/// Verifies and binds a regression pointer using `project_id` and `target_ref` from `pol`.
pub fn verify_and_bind_regression_pointer_for_policy(
    env: Option<&DSSEEnvelope>,
    verifier: &dyn EnvelopeVerifier,
    allowed: &[SignerIdentity],
    base_view: &AuthoritativeView,
    pol: Option<&Policy>,
    now: Option<DateTime<Utc>>,
) -> Result<BoundRegressionSet, OathError> {
    let pol = pol.ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "policy is required for regression pointer verification",
            false,
        )
    })?;
    verify_and_bind_regression_pointer(
        env,
        verifier,
        allowed,
        base_view,
        &pol.project_id,
        &pol.target_ref,
        now,
    )
}

fn validate_regression_pointer(
    ptr: &RegressionSetPointer,
    now: DateTime<Utc>,
) -> Result<(), OathError> {
    if ptr.schema_version != SCHEMA_VERSION_REGRESSION_SET {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid regression pointer schema_version {:?}, want {SCHEMA_VERSION_REGRESSION_SET:?}",
                ptr.schema_version
            ),
            false,
        ));
    }
    if ptr.project_id.trim().is_empty() || ptr.target_ref.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "regression pointer requires project_id and target_ref",
            false,
        ));
    }
    if ptr.revision.0 == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "regression pointer revision must be >= 1",
            false,
        ));
    }
    if !is_lower_hex_64(&ptr.set_digest) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "regression pointer set_digest must be a 64-hex sha256 digest",
            false,
        ));
    }
    if now < ptr.published_at {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "regression pointer published_at is in the future",
            false,
        ));
    }
    if let Some(exp) = ptr.expires_at {
        if exp <= ptr.published_at {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "regression pointer expires_at must be after published_at",
                false,
            ));
        }
        if now >= exp {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_WAIVER_EXPIRED,
                "regression pointer has expired",
                false,
            ));
        }
    }
    if ptr.cases.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "regression pointer must contain at least one confirmed case",
            false,
        ));
    }

    let mut seen = HashSet::with_capacity(ptr.cases.len());
    for c in &ptr.cases {
        if c.case_id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "regression case_id must not be empty",
                false,
            ));
        }
        if !seen.insert(c.case_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_DUPLICATE_JSON_KEY,
                format!("duplicate regression case_id {:?}", c.case_id),
                false,
            ));
        }
        if !c.confirmed {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "unconfirmed regression failure report {:?} cannot enter signed regression set",
                    c.case_id
                ),
                false,
            ));
        }
        if c.confirmed_by.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("regression case {:?} missing confirmed_by", c.case_id),
                false,
            ));
        }
        if !is_lower_hex_64(&c.confirmation_evidence_digest) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "regression case {:?} missing valid 64-hex confirmation_evidence_digest",
                    c.case_id
                ),
                false,
            ));
        }
    }
    Ok(())
}

pub(crate) fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_strict_u64(s: &str) -> Result<u64, ()> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse::<u64>().map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcs::sha256_hex;
    use crate::types::{Inventory, InventoryCase, InTotoSubject, IN_TOTO_STATEMENT_TYPE_V1};
    use chrono::Duration;
    use serde_json::value::RawValue;
    use std::collections::BTreeMap;

    struct MockVerifier {
        signer: SignerIdentity,
        allowed_roles: &'static [&'static str],
    }

    impl EnvelopeVerifier for MockVerifier {
        fn verify_envelope_quorum(
            &self,
            env: &DSSEEnvelope,
            _namespace: &str,
            allowed: &[SignerIdentity],
            allowed_roles: &[&str],
            _min_quorum: usize,
            _now: DateTime<Utc>,
        ) -> Result<(InTotoStatement, Vec<SignerIdentity>), OathError> {
            let matched = allowed
                .iter()
                .find(|s| s.principal == self.signer.principal)
                .ok_or_else(|| {
                    OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        "signer not in allowed list",
                        false,
                    )
                })?;
            if matched.revoked {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "signer revoked",
                    false,
                ));
            }
            if !allowed_roles.contains(&matched.role.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "signer role not allowed",
                    false,
                ));
            }
            let _ = self.allowed_roles;
            let raw = serde_json::from_str::<InTotoStatement>(&env.payload).map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("bad mock payload: {e}"),
                    false,
                )
            })?;
            Ok((raw, vec![matched.clone()]))
        }
    }

    fn make_mock_env(ptr: &RegressionSetPointer) -> DSSEEnvelope {
        let raw = serde_json::to_string(ptr).unwrap();
        let stmt = InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: ptr.project_id.clone(),
                digest: BTreeMap::from([("sha256".to_string(), ptr.set_digest.clone())]),
            }],
            predicate_type: PREDICATE_TYPE_SPEC_CHANGE.to_string(),
            predicate: RawValue::from_string(raw).unwrap(),
        };
        DSSEEnvelope {
            payload_type: crate::types::DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
            payload: serde_json::to_string(&stmt).unwrap(),
            signatures: vec![],
        }
    }

    fn expect_gate(err: OathError, want_status: GateStatus, want_reason: &str) {
        match err {
            OathError::Gate {
                status,
                reason_code,
                ..
            } => {
                assert_eq!(status, want_status);
                assert_eq!(reason_code, want_reason);
            }
            other => panic!("expected Gate error, got {other:?}"),
        }
    }

    #[test]
    fn validate_enrollment_three_paths() {
        let inv = Some(Inventory {
            cases: vec![InventoryCase {
                id: "t1".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let empty_inv = Some(Inventory::default());

        // Path 1: executable on B.
        assert_eq!(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                baseline_ran_on_b: true,
                ..Default::default()
            })
            .unwrap(),
            EnrollmentMode::ExecutableOnB
        );

        // Lost baseline / timed out / root manifest absent alone.
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                baseline_lost: true,
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
        );
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                baseline_timed_out: true,
                baseline_ran_on_b: true,
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
        );
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                root_manifest_absent_on_b: true,
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
        );

        // Predecessor / inherited blocks greenfield.
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                root_manifest_absent_on_b: true,
                has_inherited_obligations: true,
                technical_impossibility: true,
                impossibility_evidence: "ev".into(),
                independent_inventory: inv.clone(),
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::ReviewRequired,
            REASON_MIGRATION_UNSUPPORTED,
        );
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                root_manifest_absent_on_b: true,
                has_predecessor_or_history: true,
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
        );

        // Candidate-derived list rejected.
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                root_manifest_absent_on_b: true,
                technical_impossibility: true,
                impossibility_evidence: "ev".into(),
                independent_inventory: inv.clone(),
                candidate_derived_list: true,
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );

        // Empty independent inventory rejected for greenfield.
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                root_manifest_absent_on_b: true,
                technical_impossibility: true,
                impossibility_evidence: "new crate absent on B".into(),
                independent_inventory: empty_inv,
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::Inconclusive,
            REASON_MISSING_INDEPENDENT_OBSERVER,
        );

        // Valid Path 2.
        assert_eq!(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                root_manifest_absent_on_b: true,
                technical_impossibility: true,
                impossibility_evidence: "new crate absent on B".into(),
                independent_inventory: inv.clone(),
                ..Default::default()
            })
            .unwrap(),
            EnrollmentMode::GenuinelyNewArea
        );

        // Path 3: incompatible migration stays blocked in Core (even with migration_mapped_and_auth=true).
        for mapped in [false, true] {
            expect_gate(
                validate_enrollment(&EnrollmentRequest {
                    profile: "p".into(),
                    technical_impossibility: true,
                    impossibility_evidence: "go1.27 syntax".into(),
                    independent_inventory: inv.clone(),
                    migration_mapped_and_auth: mapped,
                    ..Default::default()
                })
                .unwrap_err(),
                GateStatus::ReviewRequired,
                REASON_MIGRATION_UNSUPPORTED,
            );
        }

        // Runner unavailable without impossibility evidence.
        expect_gate(
            validate_enrollment(&EnrollmentRequest {
                profile: "p".into(),
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::Inconclusive,
            REASON_BASELINE_UNAVAILABLE,
        );
    }

    #[test]
    fn regression_pointer_invalidates_view_and_blocks_equivocation() {
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let exp = now + Duration::hours(1);
        let maintainer = SignerIdentity {
            principal: "alice".into(),
            role: "maintainer".into(),
            public_key: "ssh-ed25519 AAAA".into(),
            key_id: "kid1".into(),
            namespaces: vec![SSHSIG_NAMESPACE_SPEC.into()],
            ..Default::default()
        };
        let verifier = MockVerifier {
            signer: maintainer.clone(),
            allowed_roles: ALLOWED_REGRESSION_PUBLISHER_ROLES,
        };
        let base_view = AuthoritativeView {
            mode: "git_only".into(),
            base_commit: "1".repeat(40),
            ledger_commit: "2".repeat(40),
            view_digest: sha256_hex(b"initial-view"),
            ..Default::default()
        };

        let cases_v1 = vec![RegressionCaseEntry {
            case_id: "REG-001".into(),
            title: "boundary overflow regression".into(),
            confirmed: true,
            confirmed_by: "alice".into(),
            confirmation_evidence_digest: sha256_hex(b"repro-1"),
            severity: "high".into(),
        }];
        let set_digest_v1 = compute_regression_set_digest(&cases_v1).unwrap();
        let ptr_v1 = RegressionSetPointer {
            schema_version: SCHEMA_VERSION_REGRESSION_SET.into(),
            project_id: "proj-oath".into(),
            target_ref: "refs/heads/main".into(),
            revision: Counter(1),
            set_digest: set_digest_v1.clone(),
            cases: cases_v1.clone(),
            published_at: now - Duration::minutes(1),
            expires_at: Some(exp),
        };
        let env_v1 = make_mock_env(&ptr_v1);

        let bound_v1 = verify_and_bind_regression_pointer(
            Some(&env_v1),
            &verifier,
            std::slice::from_ref(&maintainer),
            &base_view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .unwrap();
        assert_eq!(bound_v1.view.regression_set_revision, "1");
        assert_eq!(bound_v1.view.regression_set_digest, set_digest_v1);
        assert_ne!(bound_v1.view.view_digest, base_view.view_digest);
        assert_eq!(
            compute_authoritative_view_digest(&bound_v1.view).unwrap(),
            bound_v1.view.view_digest
        );
        assert_eq!(
            resolve_authoritative_view(&bound_v1.view).unwrap(),
            bound_v1.view
        );

        // Idempotent replay succeeds.
        verify_and_bind_regression_pointer(
            Some(&env_v1),
            &verifier,
            std::slice::from_ref(&maintainer),
            &bound_v1.view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .unwrap();

        // Same-revision equivocation rejected!
        let mut equiv_cases = cases_v1.clone();
        equiv_cases.push(RegressionCaseEntry {
            case_id: "REG-EQUIV".into(),
            confirmed: true,
            confirmed_by: "alice".into(),
            confirmation_evidence_digest: sha256_hex(b"repro-equiv"),
            ..Default::default()
        });
        let ptr_equiv = RegressionSetPointer {
            set_digest: compute_regression_set_digest(&equiv_cases).unwrap(),
            cases: equiv_cases,
            ..ptr_v1.clone()
        };
        expect_gate(
            verify_and_bind_regression_pointer(
                Some(&make_mock_env(&ptr_equiv)),
                &verifier,
                std::slice::from_ref(&maintainer),
                &bound_v1.view,
                "proj-oath",
                "refs/heads/main",
                Some(now),
            )
            .unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_AUTHORITATIVE_CONFLICT,
        );

        // Non-numeric prior revision fails closed.
        let mut non_num = base_view.clone();
        non_num.regression_set_revision = "v99".into();
        expect_gate(
            verify_and_bind_regression_pointer(
                Some(&env_v1),
                &verifier,
                std::slice::from_ref(&maintainer),
                &non_num,
                "proj-oath",
                "refs/heads/main",
                Some(now),
            )
            .unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        // Cross-project / cross-branch / empty expected rejected.
        expect_gate(
            verify_and_bind_regression_pointer(
                Some(&env_v1),
                &verifier,
                std::slice::from_ref(&maintainer),
                &base_view,
                "other-proj",
                "refs/heads/main",
                Some(now),
            )
            .unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
        expect_gate(
            verify_and_bind_regression_pointer(
                Some(&env_v1),
                &verifier,
                std::slice::from_ref(&maintainer),
                &base_view,
                "proj-oath",
                "refs/heads/other",
                Some(now),
            )
            .unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
        expect_gate(
            verify_and_bind_regression_pointer(
                Some(&env_v1),
                &verifier,
                std::slice::from_ref(&maintainer),
                &base_view,
                "",
                "refs/heads/main",
                Some(now),
            )
            .unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );

        // Advancing revision at same B produces fresh ViewDigest.
        let mut cases_v2 = cases_v1;
        cases_v2.push(RegressionCaseEntry {
            case_id: "REG-002".into(),
            title: "dup key bypass".into(),
            confirmed: true,
            confirmed_by: "alice".into(),
            confirmation_evidence_digest: sha256_hex(b"repro-2"),
            ..Default::default()
        });
        let ptr_v2 = RegressionSetPointer {
            revision: Counter(2),
            set_digest: compute_regression_set_digest(&cases_v2).unwrap(),
            cases: cases_v2,
            ..ptr_v1.clone()
        };
        let bound_v2 = verify_and_bind_regression_pointer(
            Some(&make_mock_env(&ptr_v2)),
            &verifier,
            std::slice::from_ref(&maintainer),
            &bound_v1.view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .unwrap();
        assert_eq!(bound_v2.view.regression_set_revision, "2");
        assert_ne!(bound_v2.view.view_digest, bound_v1.view.view_digest);

        // Rollback rejected as Stale / spec_advanced.
        expect_gate(
            verify_and_bind_regression_pointer(
                Some(&env_v1),
                &verifier,
                &[maintainer],
                &bound_v2.view,
                "proj-oath",
                "refs/heads/main",
                Some(now),
            )
            .unwrap_err(),
            GateStatus::Stale,
            REASON_SPEC_ADVANCED,
        );
    }

    #[test]
    fn regression_pointer_rejects_unconfirmed_revoked_unauthorized_and_bad_timestamps() {
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let exp = now + Duration::hours(1);
        let maintainer = SignerIdentity {
            principal: "alice".into(),
            role: "maintainer".into(),
            public_key: "ssh-ed25519 AAAA".into(),
            key_id: "kid1".into(),
            namespaces: vec![SSHSIG_NAMESPACE_SPEC.into()],
            ..Default::default()
        };
        let verifier = MockVerifier {
            signer: maintainer.clone(),
            allowed_roles: ALLOWED_REGRESSION_PUBLISHER_ROLES,
        };
        let base_view = AuthoritativeView {
            mode: "git_only".into(),
            base_commit: "1".repeat(40),
            view_digest: sha256_hex(b"v0"),
            ..Default::default()
        };

        // 1. Unconfirmed failure report rejected.
        let unconf = vec![RegressionCaseEntry {
            case_id: "REG-UNCONF".into(),
            confirmed: false,
            confirmed_by: "alice".into(),
            confirmation_evidence_digest: sha256_hex(b"report"),
            ..Default::default()
        }];
        let ptr_unconf = RegressionSetPointer {
            schema_version: SCHEMA_VERSION_REGRESSION_SET.into(),
            project_id: "proj-oath".into(),
            target_ref: "refs/heads/main".into(),
            revision: Counter(1),
            set_digest: compute_regression_set_digest(&unconf).unwrap(),
            cases: unconf,
            published_at: now - Duration::minutes(1),
            expires_at: Some(exp),
        };
        assert!(verify_and_bind_regression_pointer(
            Some(&make_mock_env(&ptr_unconf)),
            &verifier,
            std::slice::from_ref(&maintainer),
            &base_view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .is_err());

        // Good pointer for signer/timestamp tests.
        let good = vec![RegressionCaseEntry {
            case_id: "REG-GOOD".into(),
            confirmed: true,
            confirmed_by: "alice".into(),
            confirmation_evidence_digest: sha256_hex(b"proof"),
            ..Default::default()
        }];
        let good_digest = compute_regression_set_digest(&good).unwrap();
        let good_ptr = RegressionSetPointer {
            schema_version: SCHEMA_VERSION_REGRESSION_SET.into(),
            project_id: "proj-oath".into(),
            target_ref: "refs/heads/main".into(),
            revision: Counter(1),
            set_digest: good_digest.clone(),
            cases: good.clone(),
            published_at: now - Duration::minutes(1),
            expires_at: Some(exp),
        };
        let good_env = make_mock_env(&good_ptr);

        // 2. Revoked signer rejected.
        let mut revoked = maintainer.clone();
        revoked.revoked = true;
        assert!(verify_and_bind_regression_pointer(
            Some(&good_env),
            &verifier,
            &[revoked],
            &base_view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .is_err());

        // 3. Unauthorized role rejected.
        let mut agent = maintainer.clone();
        agent.role = "agent".into();
        assert!(verify_and_bind_regression_pointer(
            Some(&good_env),
            &verifier,
            &[agent],
            &base_view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .is_err());

        // 4. Tampered set_digest mismatch rejected.
        let bad_ptr = RegressionSetPointer {
            set_digest: sha256_hex(b"wrong-digest"),
            ..good_ptr.clone()
        };
        assert!(verify_and_bind_regression_pointer(
            Some(&make_mock_env(&bad_ptr)),
            &verifier,
            std::slice::from_ref(&maintainer),
            &base_view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .is_err());

        // 5. Future published_at rejected.
        let future_ptr = RegressionSetPointer {
            published_at: now + Duration::minutes(10),
            ..good_ptr.clone()
        };
        assert!(verify_and_bind_regression_pointer(
            Some(&make_mock_env(&future_ptr)),
            &verifier,
            std::slice::from_ref(&maintainer),
            &base_view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .is_err());

        // 6. expires_at <= published_at rejected.
        let pub_ts = now - Duration::minutes(1);
        let bad_exp = RegressionSetPointer {
            published_at: pub_ts,
            expires_at: Some(pub_ts),
            ..good_ptr
        };
        assert!(verify_and_bind_regression_pointer(
            Some(&make_mock_env(&bad_exp)),
            &verifier,
            &[maintainer],
            &base_view,
            "proj-oath",
            "refs/heads/main",
            Some(now),
        )
        .is_err());
    }
}
