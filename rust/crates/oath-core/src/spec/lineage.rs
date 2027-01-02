//! Strict-mode raw SHA-256 and signed spec-commit lineage verification (R12),
//! matching `internal/spec/lineage.go`.

use crate::enrollment::{is_lower_hex_64, EnvelopeVerifier};
use crate::jcs::{sha256_hex, validate_strict_json_no_case_collisions};
use crate::types::{
    DSSEEnvelope, GateStatus, OathError, SignerIdentity, PREDICATE_TYPE_SPEC_CHANGE,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_SPEC_ADVANCED, REASON_SPEC_MISMATCH,
    SSHSIG_NAMESPACE_SPEC,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const DEFAULT_SPEC_SIGNER_ROLES: &[&str] = &["maintainer", "owner", "security"];

/// One immutable signed step in a strict spec-commit lineage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecLineageLink {
    #[serde(default)]
    pub commit_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_commit_oid: String,
    #[serde(default)]
    pub raw_sha256: String,
    #[serde(default)]
    pub signature_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<DSSEEnvelope>,
}

/// Strictly decoded DSSE statement predicate binding a signed spec-change envelope
/// to exact `commit_oid`, `parent_commit_oid`, and `raw_sha256` (R12).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpecChangePredicate {
    #[serde(default)]
    #[allow(dead_code)]
    schema_version: String,
    #[serde(default)]
    commit_oid: String,
    #[serde(default)]
    parent_commit_oid: String,
    #[serde(default)]
    raw_sha256: String,
}

/// Strict-mode raw SHA-256 and signed spec-commit lineage configuration (R12).
/// Cryptographic DSSE envelope verification is unconditionally mandatory; `require_crypto_env`
/// is retained strictly for schema compatibility and can never disable signature checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrictConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub expected_spec_commit: String,
    #[serde(default)]
    pub expected_raw_sha256: String,
    #[serde(default)]
    pub lineage: Vec<SpecLineageLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_envelope: Option<DSSEEnvelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_signers: Vec<SignerIdentity>,
    #[serde(default)]
    pub require_crypto_env: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_signer_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_time: Option<DateTime<Utc>>,
}

/// Verifies exact raw SHA-256 AND exact signed spec-commit lineage (R12).
/// - If `live_spec_commit` advanced past `expected_spec_commit` mid-gate -> `Stale` / `spec_advanced`.
/// - If raw bytes were tampered or lineage is broken/unsigned -> `PolicyViolation`.
pub fn verify_strict_lineage(
    strict_cfg: Option<&StrictConfig>,
    verifier: &dyn EnvelopeVerifier,
    live_spec_commit: &str,
    live_raw_bytes: &[u8],
) -> Result<(), OathError> {
    let cfg = strict_cfg.filter(|c| c.enabled).ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "strict lineage config must be non-nil and enabled",
            false,
        )
    })?;

    let expected_commit = cfg.expected_spec_commit.trim();
    let live_commit = live_spec_commit.trim();
    let expected_hash = cfg.expected_raw_sha256.trim();

    if expected_commit.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "strict config missing expected_spec_commit",
            false,
        ));
    }
    if !is_lower_hex_64(expected_hash) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "strict config expected_raw_sha256 must be 64-char lowercase hex",
            false,
        ));
    }
    if live_commit.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "live spec commit must not be empty",
            false,
        ));
    }
    if live_raw_bytes.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "live spec raw bytes must not be empty",
            false,
        ));
    }
    if cfg.allowed_signers.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "strict lineage verification requires non-empty allowed_signers",
            false,
        ));
    }

    // Protected spec commit advanced mid-gate -> stale / spec_advanced (R12).
    if live_commit != expected_commit {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_SPEC_ADVANCED,
            format!(
                "protected spec commit advanced from {expected_commit:?} to {live_commit:?} mid-gate"
            ),
            false,
        ));
    }

    // Exact raw SHA-256 verification.
    let actual_hash = sha256_hex(live_raw_bytes);
    if actual_hash != expected_hash {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            format!(
                "strict raw spec SHA-256 mismatch: got {actual_hash}, want {expected_hash}"
            ),
            false,
        ));
    }

    // Verify continuous, non-empty, cryptographically signed lineage terminating at expected_commit.
    if cfg.lineage.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "strict config missing spec-commit lineage chain",
            false,
        ));
    }
    let mut seen_commits = HashSet::with_capacity(cfg.lineage.len());
    for (i, link) in cfg.lineage.iter().enumerate() {
        let c = link.commit_oid.trim();
        let parent = link.parent_commit_oid.trim();
        if c.is_empty() || c != link.commit_oid {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("lineage[{i}] missing or malformed commit_oid"),
                false,
            ));
        }
        if parent != link.parent_commit_oid {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("lineage[{i}] malformed parent_commit_oid"),
                false,
            ));
        }
        if !seen_commits.insert(c) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("lineage contains duplicate/forked commit {c:?}"),
                false,
            ));
        }
        if !is_lower_hex_64(&link.raw_sha256) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("lineage[{i}] invalid raw_sha256"),
                false,
            ));
        }
        if i > 0 {
            let prev = cfg.lineage[i - 1].commit_oid.as_str();
            if parent != prev {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "broken spec lineage at index {i}: parent {parent:?} != previous commit {prev:?}"
                    ),
                    false,
                ));
            }
        }
        // Unconditionally require a valid cryptographic DSSE envelope (signature_present alone is rejected).
        let env = link.envelope.as_ref().ok_or_else(|| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "lineage[{i}] commit {c:?} missing mandatory cryptographic DSSE envelope"
                ),
                false,
            )
        })?;
        verify_spec_envelope(env, verifier, &link.raw_sha256, c, parent, cfg)?;
    }

    let tip = &cfg.lineage[cfg.lineage.len() - 1];
    if tip.commit_oid != expected_commit {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_SPEC_ADVANCED,
            format!(
                "strict lineage tip {:?} does not match expected commit {expected_commit:?}",
                tip.commit_oid
            ),
            false,
        ));
    }
    if tip.raw_sha256 != actual_hash {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            format!(
                "strict lineage tip raw_sha256 {} does not match live raw SHA-256 {actual_hash}",
                tip.raw_sha256
            ),
            false,
        ));
    }

    // Unconditionally require top-level signed DSSE envelope bound to tip commit and raw SHA-256.
    let top_env = cfg.signed_envelope.as_ref().ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "strict config requires mandatory top-level signed DSSE envelope",
            false,
        )
    })?;
    verify_spec_envelope(
        top_env,
        verifier,
        &actual_hash,
        &tip.commit_oid,
        &tip.parent_commit_oid,
        cfg,
    )
}

fn verify_spec_envelope(
    env: &DSSEEnvelope,
    verifier: &dyn EnvelopeVerifier,
    expected_raw_sha256: &str,
    expected_commit_oid: &str,
    expected_parent_commit_oid: &str,
    cfg: &StrictConfig,
) -> Result<(), OathError> {
    if cfg.allowed_signers.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "cannot verify spec DSSE envelope without allowed_signers",
            false,
        ));
    }
    let role_refs: Vec<&str> = if cfg.required_signer_roles.is_empty() {
        DEFAULT_SPEC_SIGNER_ROLES.to_vec()
    } else {
        cfg.required_signer_roles
            .iter()
            .map(String::as_str)
            .collect()
    };
    let now = cfg.evaluation_time.unwrap_or_else(Utc::now);
    let (stmt, _) = verifier.verify_envelope_quorum(
        env,
        SSHSIG_NAMESPACE_SPEC,
        &cfg.allowed_signers,
        &role_refs,
        1,
        now,
    )?;
    if stmt.predicate_type != PREDICATE_TYPE_SPEC_CHANGE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "spec envelope predicateType {:?} != {PREDICATE_TYPE_SPEC_CHANGE:?}",
                stmt.predicate_type
            ),
            false,
        ));
    }
    let matched = stmt.subject.iter().any(|subj| {
        subj.digest.get("sha256").map(String::as_str) == Some(expected_raw_sha256)
    });
    if !matched {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            "signed spec DSSE envelope subject digest does not match live raw SHA-256",
            false,
        ));
    }
    let pred_bytes = stmt.predicate.get().as_bytes();
    validate_strict_json_no_case_collisions(pred_bytes)?;
    let pred: SpecChangePredicate = serde_json::from_slice(pred_bytes).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("signed spec DSSE predicate failed strict JSON decode: {e}"),
            false,
        )
    })?;
    if pred.commit_oid != expected_commit_oid {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            format!(
                "signed spec envelope predicate commit_oid {:?} != expected {expected_commit_oid:?}",
                pred.commit_oid
            ),
            false,
        ));
    }
    if pred.parent_commit_oid != expected_parent_commit_oid {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            format!(
                "signed spec envelope predicate parent_commit_oid {:?} != expected {expected_parent_commit_oid:?}",
                pred.parent_commit_oid
            ),
            false,
        ));
    }
    if pred.raw_sha256 != expected_raw_sha256 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
            format!(
                "signed spec envelope predicate raw_sha256 {:?} != expected {expected_raw_sha256:?}",
                pred.raw_sha256
            ),
            false,
        ));
    }
    Ok(())
}
