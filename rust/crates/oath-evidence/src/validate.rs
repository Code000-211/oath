//! Strict schema, semantic, cryptographic, and waiver validation matching
//! `internal/receipt/validate.go` and `cmd/oath/helpers.go` (admission envelope helpers).

use crate::dsse::{decode_strict_json, is_lower_hex64, verify_envelope};
#[cfg(feature = "signing")]
use crate::dsse::sign_statement;
use chrono::{DateTime, Datelike, Timelike, Utc};
#[cfg(feature = "signing")]
use ed25519_dalek::SigningKey;
#[cfg(feature = "signing")]
use oath_core::jcs::canonicalize_json;
use oath_core::jcs::sha256_hex;
#[cfg(feature = "signing")]
use oath_core::{InTotoStatement, InTotoSubject, IN_TOTO_STATEMENT_TYPE_V1};
use oath_core::{
    is_allowlisted_reason_code, AdmissionReceipt, DSSEEnvelope, DomainVerdict, GateEvaluation,
    GateStatus, OathError, Policy, SignerIdentity, SubjectKind, VerifierOutcome, Waiver,
    PREDICATE_TYPE_ADMISSION, REASON_BASELINE_UNAVAILABLE, REASON_HARD_FLOOR_VIOLATION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_MISSING_EXECUTION_ERROR_FIELD,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_SALT_MISMATCH, REASON_SPEC_MISMATCH,
    REASON_SUBJECT_KIND_MISMATCH, REASON_WAIVER_EXPIRED, REASON_WAIVER_INVALID,
    SCHEMA_VERSION_ADMISSION, SCHEMA_VERSION_GATE_EVALUATION, SCHEMA_VERSION_VERIFIER_OUTCOME,
    SCHEMA_VERSION_WAIVER, SSHSIG_NAMESPACE_ADMISSION,
};
#[cfg(feature = "signing")]
use serde_json::value::RawValue;
#[cfg(feature = "signing")]
use std::collections::BTreeMap;
use std::collections::{HashMap, HashSet};

/// Strict human role allowlist for waiver signers (P0-12).
pub const ALLOWED_WAIVER_ROLES: &[&str] = &["maintainer", "publisher", "owner", "security"];

/// Strict publisher/gate role allowlist for DSSE-signed AdmissionReceipt envelopes (P0-11).
/// Never includes `"agent"` or `"untrusted"`.
pub const ALLOWED_ADMISSION_ROLES: &[&str] =
    &["publisher", "ci-gate", "gate", "admin", "maintainer"];

const PROHIBITED_HARD_FLOORS: &[&str] = &[
    "min_isolation",
    "isolation_tier",
    "isolation_floor",
    "protected_oracle",
    "oracle_floor",
    "signing",
    "mandatory_replay",
    "replay_required",
    "replay_floor",
    "axiom_floor",
    "allowed_axioms",
    "sorryax",
];

fn is_zero_time(ts: DateTime<Utc>) -> bool {
    ts.year() == 1 && ts.month() == 1 && ts.day() == 1 && ts.hour() == 0 && ts.minute() == 0 && ts.second() == 0 && ts.nanosecond() == 0
}

/// Strictly validates Record 1 (`VerifierOutcome`) per R36, R45, R46, P0-02, P0-04.
pub fn validate_verifier_outcome(
    raw: &[u8],
    expected_salt: &str,
    expected_observable_digest: &str,
) -> Result<VerifierOutcome, OathError> {
    let out: VerifierOutcome = decode_strict_json(raw)?;
    if out.schema_version != SCHEMA_VERSION_VERIFIER_OUTCOME {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid verifier outcome schema_version {:?}, want {:?}",
                out.schema_version, SCHEMA_VERSION_VERIFIER_OUTCOME
            ),
            false,
        ));
    }

    let required = [
        ("project_id", out.project_id.as_str()),
        ("subject_kind", out.subject_kind.as_str()),
        ("manifest_digest", out.manifest_digest.as_str()),
        ("purpose", out.purpose.as_str()),
        ("group", out.group.as_str()),
        ("obligation_revision", out.obligation_revision.as_str()),
        (
            "dependency_manifest_digest",
            out.dependency_manifest_digest.as_str(),
        ),
        ("policy_digest", out.policy_digest.as_str()),
        ("spec_identity", out.spec_identity.as_str()),
        ("salt", out.salt.as_str()),
        (
            "observable_inputs_digest",
            out.observable_inputs_digest.as_str(),
        ),
        ("run_id", out.run_id.as_str()),
        ("shard_id", out.shard_id.as_str()),
        ("verifier_id", out.verifier_id.as_str()),
        (
            "verifier_binary_digest",
            out.verifier_binary_digest.as_str(),
        ),
        ("checker_id", out.checker_id.as_str()),
        ("checker_digest", out.checker_digest.as_str()),
        ("invocation_digest", out.invocation_digest.as_str()),
        ("environment_digest", out.environment_digest.as_str()),
        ("platform", out.platform.as_str()),
        ("profile", out.profile.as_str()),
        ("trust_domain", out.trust_domain.as_str()),
        ("evidence_kind", out.evidence_kind.as_str()),
        ("oracle_independence", out.oracle_independence.as_str()),
        ("replay_status", out.replay_status.as_str()),
        ("domain_verdict", out.domain_verdict.as_str()),
    ];
    for (name, val) in required {
        if val.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("missing mandatory verifier outcome header field {name:?}"),
                false,
            ));
        }
    }
    if !is_lower_hex64(&out.manifest_digest) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "verifier outcome manifest_digest must be a 64-hex sha256 digest",
            false,
        ));
    }

    match out.replay_status.as_str() {
        "replayed" | "unreplayed" | "not_applicable" => {}
        other => {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid replay_status {other:?}"),
                false,
            ));
        }
    }

    // Explicit nullable execution_error: absent key is NEVER treated as JSON null (R36, R46).
    if !out.execution_error.present {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_MISSING_EXECUTION_ERROR_FIELD,
            "execution_error field must be explicitly present (null or non-empty string)",
            false,
        ));
    }

    // Salt is validated even with no result cache (R45).
    if !expected_salt.is_empty() && out.salt != expected_salt {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SALT_MISMATCH,
            format!(
                "verifier outcome salt mismatch: got {:?}, want {:?}",
                out.salt, expected_salt
            ),
            false,
        ));
    }
    if !expected_observable_digest.is_empty()
        && out.observable_inputs_digest != expected_observable_digest
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            format!(
                "observable_inputs_digest mismatch: got {:?}, want {:?}",
                out.observable_inputs_digest, expected_observable_digest
            ),
            false,
        ));
    }

    match out.subject_kind {
        SubjectKind::Design => {
            if out.design.is_none() || out.implementation.is_some() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_SUBJECT_KIND_MISMATCH,
                    "design outcome must include design payload and omit implementation payload",
                    false,
                ));
            }
            let d = out.design.as_ref().unwrap();
            if d.statement_id.trim().is_empty()
                || d.target_digest.trim().is_empty()
                || d.domain_digest.trim().is_empty()
                || d.qualification_digest.trim().is_empty()
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "design outcome missing required design payload fields",
                    false,
                ));
            }
            match d.observed_solver_verdict.as_str() {
                "" | "sat" | "unsat" => {}
                "unknown" => {
                    if out.domain_verdict == DomainVerdict::Pass {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            "design outcome cannot report domain_verdict=pass with observed_solver_verdict=unknown",
                            false,
                        ));
                    }
                }
                other => {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("design outcome invalid observed_solver_verdict {other:?}"),
                        false,
                    ));
                }
            }
        }
        SubjectKind::Implementation => {
            if out.implementation.is_none() || out.design.is_some() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_SUBJECT_KIND_MISMATCH,
                    "implementation outcome must include implementation payload and omit design payload",
                    false,
                ));
            }
            let imp = out.implementation.as_ref().unwrap();
            if imp.producing_commit.trim().is_empty() || imp.candidate_tree.trim().is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "implementation outcome missing producing_commit or candidate_tree",
                    false,
                ));
            }
            if !is_lower_hex64(&imp.source_manifest.digest) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "implementation outcome missing valid 64-hex source_manifest.digest",
                    false,
                ));
            }
            if imp.source_manifest.digest != out.manifest_digest {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "implementation outcome source_manifest.digest does not match manifest_digest",
                    false,
                ));
            }
            if imp.tested_object_digest.trim().is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "implementation outcome missing tested_object_digest",
                    false,
                ));
            }
            if imp.effective_config_digest.trim().is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "implementation outcome missing effective_config_digest",
                    false,
                ));
            }
        }
    }

    Ok(out)
}

/// Strictly validates Record 3 (`AdmissionReceipt`) per R36, R46, P1-13.
/// Restricted exclusively to `GateStatus::Eligible` and `GateStatus::Landed`.
pub fn validate_admission_receipt(raw: &[u8]) -> Result<AdmissionReceipt, OathError> {
    let rec: AdmissionReceipt = decode_strict_json(raw)?;
    if rec.schema_version != SCHEMA_VERSION_ADMISSION {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid admission schema_version {:?}, want {:?}",
                rec.schema_version, SCHEMA_VERSION_ADMISSION
            ),
            false,
        ));
    }

    let required = [
        ("project_id", rec.project_id.as_str()),
        ("target_ref", rec.target_ref.as_str()),
        ("base_commit", rec.base_commit.as_str()),
        ("candidate_commit", rec.candidate_commit.as_str()),
        ("candidate_tree", rec.candidate_tree.as_str()),
        ("source_manifest_digest", rec.source_manifest_digest.as_str()),
        ("view.mode", rec.view.mode.as_str()),
        ("view.base_commit", rec.view.base_commit.as_str()),
        ("view.view_digest", rec.view.view_digest.as_str()),
        ("active_policy_digest", rec.active_policy_digest.as_str()),
        ("proposed_policy_digest", rec.proposed_policy_digest.as_str()),
        ("expected_spec_digest", rec.expected_spec_digest.as_str()),
        ("actual_spec_digest", rec.actual_spec_digest.as_str()),
    ];
    for (name, val) in required {
        if val.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("missing mandatory admission receipt field {name:?}"),
                false,
            ));
        }
    }
    if rec.view.base_commit != rec.base_commit {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt view.base_commit must match base_commit",
            false,
        ));
    }
    if is_zero_time(rec.issued_at) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt issued_at must be set",
            false,
        ));
    }

    match rec.status {
        GateStatus::Eligible | GateStatus::Landed => {}
        other => {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("admission receipt status {other:?} invalid (only eligible/landed allowed)"),
                false,
            ));
        }
    }

    if rec.expected_spec_digest != rec.actual_spec_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            "admission receipt requires expected_spec_digest == actual_spec_digest",
            false,
        ));
    }
    if rec.required_profiles.as_deref().is_none_or(<[_]>::is_empty)
        || rec.required_verifiers.as_deref().is_none_or(<[_]>::is_empty)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt requires non-empty required_profiles and required_verifiers",
            false,
        ));
    }
    if rec.sealed_group_ids.as_deref().is_none_or(<[_]>::is_empty)
        || rec.sealed_run_ids.as_deref().is_none_or(<[_]>::is_empty)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt requires non-empty sealed_group_ids and sealed_run_ids",
            false,
        ));
    }
    if rec.impl_evidence_digests.as_deref().is_none_or(<[_]>::is_empty) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt requires non-empty impl_evidence_digests",
            false,
        ));
    }
    if rec.expected_inventory.schema_version.trim().is_empty()
        || rec.expected_inventory.cases.is_empty()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt requires non-empty expected_inventory",
            false,
        ));
    }
    if rec.observed_cases.as_deref().is_none_or(<[_]>::is_empty) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt requires non-empty observed_cases",
            false,
        ));
    }
    if rec.next_inventory.schema_version.trim().is_empty() || rec.next_inventory.cases.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission receipt requires non-empty next_inventory",
            false,
        ));
    }

    Ok(rec)
}

/// Strictly validates Record 2 (`GateEvaluation`) for intermediate/open/blocked evaluations.
pub fn validate_gate_evaluation(raw: &[u8]) -> Result<GateEvaluation, OathError> {
    let ev: GateEvaluation = decode_strict_json(raw)?;
    if ev.schema_version != SCHEMA_VERSION_GATE_EVALUATION {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid gate evaluation schema_version {:?}, want {:?}",
                ev.schema_version, SCHEMA_VERSION_GATE_EVALUATION
            ),
            false,
        ));
    }
    match ev.status {
        GateStatus::Failed
        | GateStatus::ReviewRequired
        | GateStatus::Inconclusive
        | GateStatus::Stale
        | GateStatus::PolicyViolation => {}
        GateStatus::Eligible | GateStatus::Landed => {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("gate evaluation must not carry terminal status {:?}", ev.status),
                false,
            ));
        }
    }

    let required = [
        ("eval_id", ev.eval_id.as_str()),
        ("project_id", ev.project_id.as_str()),
        ("target_ref", ev.target_ref.as_str()),
        ("base_commit", ev.base_commit.as_str()),
        ("candidate_commit", ev.candidate_commit.as_str()),
        ("candidate_tree", ev.candidate_tree.as_str()),
        ("view.mode", ev.view.mode.as_str()),
        ("view.base_commit", ev.view.base_commit.as_str()),
        ("view.view_digest", ev.view.view_digest.as_str()),
        ("reason_code", ev.reason_code.as_str()),
        ("active_policy_digest", ev.active_policy_digest.as_str()),
        ("expected_spec_digest", ev.expected_spec_digest.as_str()),
        ("actual_spec_digest", ev.actual_spec_digest.as_str()),
    ];
    for (name, val) in required {
        if val.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("missing mandatory gate evaluation field {name:?}"),
                false,
            ));
        }
    }
    if !is_allowlisted_reason_code(&ev.reason_code) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("non-allowlisted gate evaluation reason_code {:?}", ev.reason_code),
            false,
        ));
    }
    Ok(ev)
}

/// Validates standalone structural and semantic invariants of a waiver even when
/// policy/transition context is not yet supplied (P1-19).
pub fn validate_waiver_structure(waiver: &Waiver, now: DateTime<Utc>) -> Result<(), OathError> {
    if waiver.schema_version != SCHEMA_VERSION_WAIVER {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            format!(
                "invalid waiver schema_version {:?}, want {:?}",
                waiver.schema_version, SCHEMA_VERSION_WAIVER
            ),
            false,
        ));
    }
    if waiver.waiver_id.trim().is_empty()
        || waiver.reason.trim().is_empty()
        || waiver.signer_id.trim().is_empty()
        || waiver.signer_role.trim().is_empty()
        || waiver.old_policy_digest.trim().is_empty()
        || waiver.new_policy_digest.trim().is_empty()
        || waiver.old_spec_digest.trim().is_empty()
        || waiver.new_spec_digest.trim().is_empty()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver missing required metadata or identity fields",
            false,
        ));
    }

    // Strict human role allowlist (P0-12).
    let role = waiver.signer_role.trim().to_ascii_lowercase();
    if !ALLOWED_WAIVER_ROLES.contains(&role.as_str()) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            format!(
                "waiver signer_role {:?} is not in authorized human role allowlist",
                waiver.signer_role
            ),
            false,
        ));
    }

    let perm = waiver.permitted_change.trim().to_ascii_lowercase();
    if perm.is_empty() || matches!(perm.as_str(), "*" | "all" | "any" | "generic") {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver permitted_change must be specific, not generic",
            false,
        ));
    }

    let cases = waiver.affected_cases.as_deref().unwrap_or(&[]);
    let controls = waiver.affected_controls.as_deref().unwrap_or(&[]);
    if cases.is_empty() && controls.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver must specify at least one affected case or control",
            false,
        ));
    }
    for c in cases {
        let norm = c.trim().to_ascii_lowercase();
        if norm.is_empty() || matches!(norm.as_str(), "*" | "all" | "any" | "generic") {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_WAIVER_INVALID,
                format!("waiver affected_cases contains generic entry {c:?}"),
                false,
            ));
        }
    }
    for c in controls {
        let norm = c.trim().to_ascii_lowercase();
        if norm.is_empty() || matches!(norm.as_str(), "*" | "all" | "any" | "generic") {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_WAIVER_INVALID,
                format!("waiver affected_controls contains generic entry {c:?}"),
                false,
            ));
        }
    }

    let Some(expires_at) = waiver.expires_at else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver must declare an explicit expiration timestamp",
            false,
        ));
    };
    if now >= expires_at {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_EXPIRED,
            "waiver has expired",
            false,
        ));
    }

    if !waiver.distinct_from_meaning {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver must be explicitly distinct from meaning approval",
            false,
        ));
    }

    if let Some(floor) = attempted_hard_floor_waiver(&waiver.permitted_change, controls) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_HARD_FLOOR_VIOLATION,
            format!("waiver cannot relax hard floor {floor:?}"),
            false,
        ));
    }
    Ok(())
}

/// Validates a detached, transition-specific exception envelope (R47, P0-05, P0-12).
pub fn validate_waiver(
    waiver: &Waiver,
    pol: &Policy,
    base_commit: &str,
    cand_commit: &str,
    tree_digest: &str,
    diff_digest: &str,
    now: DateTime<Utc>,
) -> Result<(), OathError> {
    validate_waiver_structure(waiver, now)?;

    if waiver.project_id != pol.project_id
        || waiver.target_ref != pol.target_ref
        || base_commit.is_empty()
        || waiver.base_commit != base_commit
        || cand_commit.is_empty()
        || waiver.candidate_commit != cand_commit
        || tree_digest.is_empty()
        || waiver.tree_digest != tree_digest
        || diff_digest.is_empty()
        || waiver.diff_digest != diff_digest
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver target binding does not match (project, ref, base, candidate, tree, diff)",
            false,
        ));
    }

    if !pol.digest.is_empty() && waiver.old_policy_digest != pol.digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            format!(
                "waiver old_policy_digest {:?} does not match active policy digest {:?}",
                waiver.old_policy_digest, pol.digest
            ),
            false,
        ));
    }

    if pol.require_personal_sig && waiver.personal_proof_ref.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "policy requires personal_proof_ref on waiver",
            false,
        ));
    }

    let unique_quorum: HashSet<&str> = waiver
        .quorum_signers
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if (unique_quorum.len() as u64) < pol.required_review_quorum.0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            format!(
                "waiver quorum {} below required {}",
                unique_quorum.len(),
                pol.required_review_quorum.0
            ),
            false,
        ));
    }

    Ok(())
}

/// Enforces cryptographic signer binding, multi-signature quorum count, and policy/spec
/// digest consistency on top of `validate_waiver` (P0-12, P0-R4).
#[allow(clippy::too_many_arguments)]
pub fn validate_waiver_crypto_context(
    waiver: &Waiver,
    pol: &Policy,
    base_commit: &str,
    cand_commit: &str,
    tree_digest: &str,
    diff_digest: &str,
    parent_spec_digest: &str,
    actual_spec_digest: &str,
    proposed_policy_digest: &str,
    verified_signers: &[SignerIdentity],
    now: DateTime<Utc>,
) -> Result<(), OathError> {
    validate_waiver(
        waiver,
        pol,
        base_commit,
        cand_commit,
        tree_digest,
        diff_digest,
        now,
    )?;

    if !proposed_policy_digest.is_empty() && waiver.new_policy_digest != proposed_policy_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver new_policy_digest does not match proposed policy digest",
            false,
        ));
    }
    if !parent_spec_digest.is_empty() && waiver.old_spec_digest != parent_spec_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver old_spec_digest does not match protected parent spec digest",
            false,
        ));
    }
    if !actual_spec_digest.is_empty() && waiver.new_spec_digest != actual_spec_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "waiver new_spec_digest does not match actual candidate spec digest",
            false,
        ));
    }
    // P0-R4: Cryptographic signer verification is MANDATORY (never fail open on empty signers).
    if verified_signers.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            "missing cryptographically verified waiver signers",
            false,
        ));
    }

    let mut distinct_principals: HashMap<&str, &SignerIdentity> = HashMap::new();
    let mut distinct_keys: HashSet<&str> = HashSet::new();
    let mut primary_matched = false;
    for s in verified_signers {
        if s.revoked || !ALLOWED_WAIVER_ROLES.contains(&s.role.trim().to_ascii_lowercase().as_str())
        {
            continue;
        }
        let key_key = if !s.key_id.is_empty() {
            s.key_id.as_str()
        } else {
            s.public_key.as_str()
        };
        if !key_key.is_empty() && !distinct_keys.insert(key_key) {
            continue;
        }
        distinct_principals.insert(s.principal.as_str(), s);
        if s.principal == waiver.signer_id && s.role.eq_ignore_ascii_case(&waiver.signer_role) {
            primary_matched = true;
        }
    }
    if !primary_matched {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            format!(
                "waiver signer_id {:?} (role {:?}) not matched by verified cryptographic signer",
                waiver.signer_id, waiver.signer_role
            ),
            false,
        ));
    }

    let min_q = (pol.required_review_quorum.0 as usize).max(1);
    if distinct_principals.len() < min_q {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            format!(
                "cryptographically verified waiver signer quorum {} below required {}",
                distinct_principals.len(),
                min_q
            ),
            false,
        ));
    }

    if let Some(declared_vec) = &waiver.quorum_signers
        && !declared_vec.is_empty()
    {
        let declared: HashSet<&str> = declared_vec
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let matched_quorum = distinct_principals
            .keys()
            .filter(|p| declared.contains(**p))
            .count();
        if matched_quorum < min_q {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_WAIVER_INVALID,
                format!(
                    "cryptographically verified signers matching waiver quorum_signers ({matched_quorum}) below required {min_q}"
                ),
                false,
            ));
        }
    }
    Ok(())
}

/// Wraps `rec` in an `in-toto` v1 statement and signs a DSSE envelope under
/// `SSHSIG_NAMESPACE_ADMISSION` (P0-11, matches `cmd/oath/helpers.go`).
#[cfg(feature = "signing")]
pub fn sign_admission_receipt_envelope(
    rec: &AdmissionReceipt,
    key_id: &str,
    priv_key: &SigningKey,
) -> Result<DSSEEnvelope, OathError> {
    let raw = serde_json::to_vec(rec).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("marshal admission receipt: {e}"),
            false,
        )
    })?;
    let canon = canonicalize_json(&raw)?;
    let digest = sha256_hex(&canon);
    let canon_str = String::from_utf8(canon).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "canonical admission receipt is not valid UTF-8",
            false,
        )
    })?;
    let predicate = RawValue::from_string(canon_str).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("wrap admission receipt RawValue: {e}"),
            false,
        )
    })?;
    let mut digest_map = BTreeMap::new();
    digest_map.insert("sha256".to_string(), digest);
    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: format!("{}:{}", rec.project_id, rec.target_ref),
            digest: digest_map,
        }],
        predicate_type: PREDICATE_TYPE_ADMISSION.to_string(),
        predicate,
    };
    sign_statement(&stmt, SSHSIG_NAMESPACE_ADMISSION, key_id, priv_key)
}

/// Verifies a DSSE-signed `AdmissionReceipt` envelope against trusted `allowed_signers`
/// using `SSHSIG_NAMESPACE_ADMISSION` and `ALLOWED_ADMISSION_ROLES` (P0-11).
pub fn verify_admission_receipt_envelope(
    env: &DSSEEnvelope,
    allowed_signers: &[SignerIdentity],
) -> Result<(AdmissionReceipt, SignerIdentity), OathError> {
    if allowed_signers.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_BASELINE_UNAVAILABLE,
            "no trusted allowed_signers available on protected base B",
            false,
        ));
    }
    let (stmt, signer) = verify_envelope(
        env,
        SSHSIG_NAMESPACE_ADMISSION,
        allowed_signers,
        ALLOWED_ADMISSION_ROLES,
    )?;
    if stmt.predicate_type != PREDICATE_TYPE_ADMISSION {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "admission envelope has unexpected predicateType {:?} (want {:?})",
                stmt.predicate_type, PREDICATE_TYPE_ADMISSION
            ),
            false,
        ));
    }
    let pred_bytes = stmt.predicate.get().as_bytes();
    let pred_digest = sha256_hex(pred_bytes);
    if !stmt
        .subject
        .iter()
        .any(|s| s.digest.get("sha256").map(String::as_str) == Some(pred_digest.as_str()))
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "admission envelope subject sha256 does not bind receipt predicate digest",
            false,
        ));
    }
    let rec = validate_admission_receipt(pred_bytes)?;
    Ok((rec, signer))
}

fn attempted_hard_floor_waiver(
    permitted_change: &str,
    affected_controls: &[String],
) -> Option<&'static str> {
    for raw in std::iter::once(permitted_change).chain(affected_controls.iter().map(String::as_str))
    {
        let norm = raw.trim().to_ascii_lowercase();
        for floor in PROHIBITED_HARD_FLOORS {
            if norm.contains(floor) {
                return Some(floor);
            }
        }
    }
    None
}
