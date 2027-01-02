//! Opt-in Phase 4 cross-job signed build provenance verifier with explicit
//! machine-verified producer mappings, complete archive manifest coverage,
//! dedicated provenance predicate/namespace, and Tier 3 cold-start enforcement (R31).

use chrono::{DateTime, Utc};
use git_core::collisions::{
    canonical_collision_key, is_escaping_rel_path, is_escaping_symlink_target,
    validate_symlink_tree,
};
use oath_core::jcs::sha256_hex;
use oath_core::types::{
    Counter, DSSEEnvelope, GateStatus, InTotoStatement, InTotoSubject, IsolationProperties,
    IsolationTier, OathError, Policy, SignerIdentity, IN_TOTO_STATEMENT_TYPE_V1,
    PREDICATE_TYPE_PROVENANCE, REASON_CACHE_ISOLATION_VIOLATION,
    REASON_CROSS_JOB_IMPORT_UNSUPPORTED, REASON_ESCAPING_SYMLINK_OR_COLLISION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OBSERVABLE_INPUTS_MISMATCH,
    REASON_ORACLE_NOT_QUALIFIED, REASON_POLICY_VIOLATION, REASON_UNVERIFIED_ISOLATION,
    REASON_WAIVER_EXPIRED, SSHSIG_NAMESPACE_PROVENANCE,
};
use oath_evidence::dsse::{decode_strict_json, verify_envelope_quorum};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::{BTreeMap, HashMap};

/// Identifies the canonical oath build provenance schema.
pub const SCHEMA_VERSION_PROVENANCE: &str = "oath.provenance/v1";

/// Reports whether `role` is permitted to sign build provenance envelopes.
pub fn is_allowed_producer_role(role: &str) -> bool {
    matches!(
        role,
        "verifier" | "publisher" | "maintainer" | "owner" | "security"
    )
}

/// Reports whether `role` is a human role permitted to sign Tier 3 immutable base image layers.
pub fn is_allowed_human_signer_role(role: &str) -> bool {
    matches!(role, "publisher" | "maintainer" | "owner" | "security")
}

fn is_allowed_archive_mode(mode: &str) -> bool {
    matches!(mode, "100644" | "0644" | "100755" | "0755" | "120000")
}

/// Captures one member entry of an imported build archive for complete manifest
/// coverage verification (eliminating extraction differentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveMember {
    pub path: String,
    pub mode: String,
    pub size: Counter,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub symlink_target: String,
}

/// Defines an explicit, machine-verified field mapping for a qualified build producer.
/// Standard labels such as `"SLSA v1.0"` are NEVER trusted without a verified entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerMapping {
    pub producer_id: String,
    pub schema_format: String,
    pub allowed_namespace: String,
    pub authorized_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorized_key_ids: Vec<String>,
    pub build_inputs_field: String,
    pub invocation_field: String,
    pub environment_field: String,
    pub isolation_tier_field: String,
    pub trust_domain_field: String,
    pub archive_manifest_field: String,
    pub machine_verified: bool,
}

/// Canonical verified build provenance record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceRecord {
    pub schema_version: String,
    pub producer_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub standard_claim: String,
    pub project_id: String,
    pub profile: String,
    pub purpose: String,
    pub artifact_name: String,
    pub artifact_sha256: String,
    pub artifact_size: Counter,
    pub build_inputs_digest: String,
    pub invocation_digest: String,
    pub environment_digest: String,
    pub actual_isolation_tier: IsolationTier,
    pub actual_isolation_props: IsolationProperties,
    pub trust_domain: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub immutable_base_layer: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub human_signed: bool,
    pub archive_manifest: Vec<ArchiveMember>,
    pub issued_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Policy and runtime requirements for verifying a cross-job build artifact import (R31).
#[derive(Debug, Clone, Default)]
pub struct ImportVerifyRequest {
    pub policy: Option<Policy>,
    pub project_id: String,
    pub profile: String,
    pub purpose: String,
    pub required_tier: IsolationTier,
    pub required_trust_domain: String,
    pub expected_build_inputs_digest: String,
    pub expected_invocation_digest: String,
    pub expected_environment_digest: String,
    pub from_agent_writable_cache: bool,
    /// Informational only: never substitutes for signed provenance.
    pub authenticated_transport: bool,
    pub producer_mappings: Vec<ProducerMapping>,
    pub allowed_signers: Vec<SignerIdentity>,
    pub now: Option<DateTime<Utc>>,
}

/// Wraps `rec` in an unsigned `in-toto` Statement using the dedicated
/// `PREDICATE_TYPE_PROVENANCE` so callers can sign it under `SSHSIG_NAMESPACE_PROVENANCE`.
pub fn build_provenance_statement(rec: &ProvenanceRecord) -> Result<InTotoStatement, OathError> {
    if rec.schema_version != SCHEMA_VERSION_PROVENANCE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid provenance schema_version {:?}, want {SCHEMA_VERSION_PROVENANCE:?}",
                rec.schema_version
            ),
            false,
        ));
    }
    if !is_lower_hex_64(&rec.artifact_sha256) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance artifact_sha256 must be a 64-hex sha256 digest",
            false,
        ));
    }
    let pred = serde_json::value::to_raw_value(rec).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("marshal provenance record: {e}"),
            false,
        )
    })?;
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_string(), rec.artifact_sha256.clone());
    Ok(InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: rec.artifact_name.clone(),
            digest,
        }],
        predicate_type: PREDICATE_TYPE_PROVENANCE.to_string(),
        predicate: pred,
    })
}

/// Enforces R31 for opt-in cross-job build provenance imports.
pub fn verify_cross_job_import(
    env: Option<&DSSEEnvelope>,
    artifact_bytes: &[u8],
    archive_entries: &[ArchiveMember],
    req: &ImportVerifyRequest,
) -> Result<ProvenanceRecord, OathError> {
    let Some(policy) = &req.policy else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CROSS_JOB_IMPORT_UNSUPPORTED,
            "cross-job build provenance import is disabled by policy",
            false,
        ));
    };
    if !policy.allow_cross_job_import {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CROSS_JOB_IMPORT_UNSUPPORTED,
            "cross-job build provenance import is disabled by policy",
            false,
        ));
    }
    if req.from_agent_writable_cache {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "cross-job imports from agent-writable caches are strictly forbidden regardless of signature",
            false,
        ));
    }
    let Some(env) = env else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "missing DSSE build provenance envelope (authenticated transport never substitutes for signed provenance)",
            false,
        ));
    };
    if req.allowed_signers.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "allowed signers must not be empty for cross-job provenance verification",
            false,
        ));
    }
    if req.producer_mappings.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ORACLE_NOT_QUALIFIED,
            "explicit machine-verified producer mapping is required (standard labels alone are never trusted)",
            false,
        ));
    }
    let now = req.now.unwrap_or_else(Utc::now);

    let (stmt, signer, used_ns) =
        verify_provenance_envelope(env, &req.allowed_signers, now)?;

    let pred_bytes = stmt.predicate.get().as_bytes();
    let raw_fields: BTreeMap<String, Box<RawValue>> = decode_strict_json(pred_bytes)?;
    let rec: ProvenanceRecord = decode_strict_json(pred_bytes)?;
    if rec.schema_version != SCHEMA_VERSION_PROVENANCE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid provenance schema_version {:?}, want {SCHEMA_VERSION_PROVENANCE:?}",
                rec.schema_version
            ),
            false,
        ));
    }

    let _mapping = find_qualified_producer_mapping(
        &req.producer_mappings,
        &rec.producer_id,
        &rec.schema_version,
        used_ns,
        &signer,
        &raw_fields,
    )?;

    // Verify exact artifact SHA-256 digest and size against both signed record and in-toto subject.
    let actual_sha = sha256_hex(artifact_bytes);
    if !is_lower_hex_64(&rec.artifact_sha256) || rec.artifact_sha256 != actual_sha {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "artifact sha256 mismatch: signed {:?} vs actual {actual_sha:?}",
                rec.artifact_sha256
            ),
            false,
        ));
    }
    if rec.artifact_size.0 != artifact_bytes.len() as u64 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "artifact size mismatch: signed {} vs actual {}",
                rec.artifact_size.0,
                artifact_bytes.len()
            ),
            false,
        ));
    }
    let subject_matched = stmt.subject.iter().any(|subj| {
        subj.digest
            .get("sha256")
            .is_some_and(|d| d == &actual_sha)
            && (rec.artifact_name.is_empty() || subj.name == rec.artifact_name)
    });
    if !subject_matched {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "in-toto statement subject does not match artifact name and sha256 digest",
            false,
        ));
    }

    // Verify mandatory 64-hex build inputs, invocation, environment digests, and metadata bindings.
    if !is_lower_hex_64(&rec.build_inputs_digest)
        || !is_lower_hex_64(&rec.invocation_digest)
        || !is_lower_hex_64(&rec.environment_digest)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance record build_inputs_digest, invocation_digest, and environment_digest must be valid 64-hex sha256 digests",
            false,
        ));
    }
    if rec.trust_domain.trim().is_empty()
        || rec.project_id.trim().is_empty()
        || rec.profile.trim().is_empty()
        || rec.purpose.trim().is_empty()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance record missing mandatory trust domain, project, profile, or purpose fields",
            false,
        ));
    }
    if !req.expected_build_inputs_digest.is_empty()
        && rec.build_inputs_digest != req.expected_build_inputs_digest
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "provenance build_inputs_digest does not match expected pin",
            false,
        ));
    }
    if !req.expected_invocation_digest.is_empty()
        && rec.invocation_digest != req.expected_invocation_digest
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "provenance invocation_digest does not match expected pin",
            false,
        ));
    }
    if !req.expected_environment_digest.is_empty()
        && rec.environment_digest != req.expected_environment_digest
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "provenance environment_digest does not match expected pin",
            false,
        ));
    }
    if !req.project_id.is_empty() && rec.project_id != req.project_id {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "provenance project_id mismatch: got {:?}, want {:?}",
                rec.project_id, req.project_id
            ),
            false,
        ));
    }
    if !policy.project_id.is_empty() && rec.project_id != policy.project_id {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "provenance project_id {:?} does not match policy project_id {:?}",
                rec.project_id, policy.project_id
            ),
            false,
        ));
    }
    if !req.profile.is_empty() && rec.profile != req.profile {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "provenance profile mismatch: got {:?}, want {:?}",
                rec.profile, req.profile
            ),
            false,
        ));
    }
    if !req.purpose.is_empty() && rec.purpose != req.purpose {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "provenance purpose mismatch: got {:?}, want {:?}",
                rec.purpose, req.purpose
            ),
            false,
        ));
    }
    if !req.required_trust_domain.is_empty() && rec.trust_domain != req.required_trust_domain {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_CACHE_ISOLATION_VIOLATION,
            format!(
                "provenance trust_domain mismatch: got {:?}, want {:?}",
                rec.trust_domain, req.required_trust_domain
            ),
            false,
        ));
    }

    // Verify validity window (fail closed on zero/future issued_at, missing expires_at, or expiry).
    if rec.issued_at.timestamp() == 0 && rec.issued_at.timestamp_subsec_nanos() == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance record issued_at must be set",
            false,
        ));
    }
    if now < rec.issued_at {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance record issued_at is in the future",
            false,
        ));
    }
    let Some(expires_at) = rec.expires_at else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance record must declare explicit expires_at",
            false,
        ));
    };
    if expires_at <= rec.issued_at {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance record expires_at must be after issued_at",
            false,
        ));
    }
    if now >= expires_at {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_EXPIRED,
            "provenance record has expired",
            false,
        ));
    }

    // Enforce effective tier = max(req.required_tier, policy.hard_floors.min_isolation_tier).
    let eff_tier = (req.required_tier as i32).max(policy.hard_floors.min_isolation_tier);
    let require_tier2 = eff_tier >= IsolationTier::Tier2 as i32
        || policy.hard_floors.require_verified_tier2;

    if (rec.actual_isolation_tier as i32) < eff_tier {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_UNVERIFIED_ISOLATION,
            format!(
                "provenance isolation tier {} below required {eff_tier}",
                rec.actual_isolation_tier as i32
            ),
            false,
        ));
    }
    if require_tier2 && !rec.actual_isolation_props.verified_tier2() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_UNVERIFIED_ISOLATION,
            "provenance record lacks verified Tier 2 isolation properties",
            false,
        ));
    }
    // Preserve Tier 3 cold starts: reject mutable cross-job build imports unless
    // explicitly human-signed immutable base image layer.
    if eff_tier == IsolationTier::Tier3 as i32 {
        if !rec.actual_isolation_props.verified_tier3() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_UNVERIFIED_ISOLATION,
                "provenance record lacks verified Tier 3 isolation properties",
                false,
            ));
        }
        if !rec.immutable_base_layer
            || !rec.human_signed
            || !is_allowed_human_signer_role(&signer.role)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                "Tier 3 preserves cold starts: mutable cross-job build imports are rejected unless human-signed immutable base image layer",
                false,
            ));
        }
    }

    // Require non-empty archive_manifest when artifact bytes are present.
    if !artifact_bytes.is_empty()
        && (rec.archive_manifest.is_empty() || archive_entries.is_empty())
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "non-empty artifact requires non-empty attested and actual archive_manifest",
            false,
        ));
    }

    verify_archive_manifest_coverage(&rec.archive_manifest, archive_entries)?;
    Ok(rec)
}

fn verify_provenance_envelope(
    env: &DSSEEnvelope,
    allowed: &[SignerIdentity],
    now: DateTime<Utc>,
) -> Result<(InTotoStatement, SignerIdentity, &'static str), OathError> {
    let roles = ["verifier", "publisher", "maintainer", "owner", "security"];
    let (stmt, signers) = verify_envelope_quorum(
        env,
        SSHSIG_NAMESPACE_PROVENANCE,
        allowed,
        &roles,
        1,
        now,
    )?;
    if stmt.predicate_type != PREDICATE_TYPE_PROVENANCE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "provenance requires predicateType {PREDICATE_TYPE_PROVENANCE:?}, got {:?}",
                stmt.predicate_type
            ),
            false,
        ));
    }
    let signer = signers.into_iter().next().ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "verified provenance envelope returned no signers",
            false,
        )
    })?;
    Ok((stmt, signer, SSHSIG_NAMESPACE_PROVENANCE))
}

fn find_qualified_producer_mapping<'a>(
    mappings: &'a [ProducerMapping],
    producer_id: &str,
    schema_version: &str,
    used_ns: &str,
    signer: &SignerIdentity,
    raw_fields: &BTreeMap<String, Box<RawValue>>,
) -> Result<&'a ProducerMapping, OathError> {
    if producer_id.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "provenance record missing producer_id",
            false,
        ));
    }
    let Some(matched) = mappings.iter().find(|m| m.producer_id == producer_id) else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "unqualified provenance producer {producer_id:?} (standard name claims alone are never trusted)"
            ),
            false,
        ));
    };
    if !matched.machine_verified {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ORACLE_NOT_QUALIFIED,
            format!("producer mapping {producer_id:?} is not machine-verified"),
            false,
        ));
    }
    if matched.schema_format != schema_version {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "producer mapping {producer_id:?} schema_format {:?} does not match provenance schema_version {schema_version:?}",
                matched.schema_format
            ),
            false,
        ));
    }
    if matched.allowed_namespace != SSHSIG_NAMESPACE_PROVENANCE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "producer mapping {producer_id:?} must use namespace {SSHSIG_NAMESPACE_PROVENANCE:?}, got {:?}",
                matched.allowed_namespace
            ),
            false,
        ));
    }
    if matched.allowed_namespace != used_ns {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "producer {producer_id:?} requires namespace {:?}, got {used_ns:?}",
                matched.allowed_namespace
            ),
            false,
        ));
    }
    if matched.authorized_roles.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ORACLE_NOT_QUALIFIED,
            format!("producer mapping {producer_id:?} must declare non-empty authorized_roles allowlist"),
            false,
        ));
    }
    for r in &matched.authorized_roles {
        if !is_allowed_producer_role(r) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ORACLE_NOT_QUALIFIED,
                format!("producer mapping {producer_id:?} contains unauthorized role {r:?}"),
                false,
            ));
        }
    }
    if !matched.authorized_roles.iter().any(|r| r == &signer.role) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "signer role {:?} not authorized for producer {producer_id:?}",
                signer.role
            ),
            false,
        ));
    }
    if !matched.authorized_key_ids.is_empty()
        && !matched
            .authorized_key_ids
            .iter()
            .any(|kid| kid == &signer.key_id)
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "signer key_id {:?} not pinned in producer mapping {producer_id:?}",
                signer.key_id
            ),
            false,
        ));
    }

    let required_mapped = [
        &matched.build_inputs_field,
        &matched.invocation_field,
        &matched.environment_field,
        &matched.isolation_tier_field,
        &matched.trust_domain_field,
        &matched.archive_manifest_field,
    ];
    for field_name in required_mapped {
        if field_name.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ORACLE_NOT_QUALIFIED,
                format!("producer mapping {producer_id:?} has empty required field mapping"),
                false,
            ));
        }
        match raw_fields.get(field_name) {
            Some(raw_val) if !is_empty_json_value(raw_val.get()) => {}
            _ => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "provenance predicate missing or empty mapped required field {field_name:?} for producer {producer_id:?}"
                    ),
                    false,
                ));
            }
        }
    }
    Ok(matched)
}

fn is_empty_json_value(raw: &str) -> bool {
    matches!(raw.trim(), "" | "null" | "\"\"" | "[]" | "{}")
}

fn verify_archive_manifest_coverage(
    attested: &[ArchiveMember],
    actual: &[ArchiveMember],
) -> Result<(), OathError> {
    let (att_map, att_symlinks) = index_and_validate_archive(attested, "attested")?;
    let (act_map, act_symlinks) = index_and_validate_archive(actual, "actual")?;

    if let Err(err) = validate_symlink_tree(&att_symlinks) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!(
                "attested archive symlink {:?} -> {:?} invalid: {}",
                err.bad_path, err.bad_target, err.detail
            ),
            false,
        ));
    }
    if let Err(err) = validate_symlink_tree(&act_symlinks) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!(
                "actual archive symlink {:?} -> {:?} invalid: {}",
                err.bad_path, err.bad_target, err.detail
            ),
            false,
        ));
    }

    if att_map.len() != act_map.len() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "archive manifest entry count mismatch: attested {} vs actual {}",
                att_map.len(),
                act_map.len()
            ),
            false,
        ));
    }
    for (p, want) in &att_map {
        let Some(got) = act_map.get(p) else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("attested archive member {p:?} missing from actual archive"),
                false,
            ));
        };
        if got.mode != want.mode
            || got.size != want.size
            || got.sha256 != want.sha256
            || got.symlink_target != want.symlink_target
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "archive member {p:?} metadata/digest mismatch between attested manifest and actual archive"
                ),
                false,
            ));
        }
    }
    Ok(())
}

type ArchiveIndex<'a> = (BTreeMap<&'a str, &'a ArchiveMember>, BTreeMap<String, String>);

fn index_and_validate_archive<'a>(
    entries: &'a [ArchiveMember],
    label: &str,
) -> Result<ArchiveIndex<'a>, OathError> {
    let mut by_path: BTreeMap<&'a str, &'a ArchiveMember> = BTreeMap::new();
    let mut canon_files: HashMap<String, &'a str> = HashMap::with_capacity(entries.len());
    let mut canon_dirs: HashMap<String, String> = HashMap::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut canon_symlinks: HashMap<String, &'a str> = HashMap::new();

    for e in entries {
        if is_escaping_rel_path(&e.path) || has_control_chars(&e.path) || e.path.ends_with('/') {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("invalid or escaping {label} archive path {:?}", e.path),
                false,
            ));
        }
        if by_path.contains_key(e.path.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("duplicate {label} archive path {:?}", e.path),
                false,
            ));
        }
        let canon_path = canonical_collision_key(&e.path);
        if let Some(prev) = canon_files.get(&canon_path) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("colliding {label} archive paths {prev:?} and {:?}", e.path),
                false,
            ));
        }
        if let Some(prev_dir) = canon_dirs.get(&canon_path) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!(
                    "file-vs-directory collision in {label} archive between {:?} and directory {prev_dir:?}",
                    e.path
                ),
                false,
            ));
        }
        canon_files.insert(canon_path.clone(), e.path.as_str());

        let parts: Vec<&str> = e.path.split('/').collect();
        for i in 1..parts.len() {
            let dir_orig = parts[..i].join("/");
            let dir_canon = canonical_collision_key(&dir_orig);
            if let Some(prev_file) = canon_files.get(&dir_canon) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!(
                        "file-vs-directory collision in {label} archive between file {prev_file:?} and parent dir of {:?}",
                        e.path
                    ),
                    false,
                ));
            }
            if let Some(prev_dir) = canon_dirs.get(&dir_canon)
                && prev_dir != &dir_orig
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!(
                        "parent-directory collision in {label} archive between {prev_dir:?} and {dir_orig:?}"
                    ),
                    false,
                ));
            }
            canon_dirs.insert(dir_canon, dir_orig);
        }

        if !is_lower_hex_64(&e.sha256) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("{label} archive member {:?} missing valid 64-hex sha256", e.path),
                false,
            ));
        }
        if !is_allowed_archive_mode(&e.mode) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "{label} archive member {:?} uses disallowed mode {:?}",
                    e.path, e.mode
                ),
                false,
            ));
        }
        if e.mode == "120000" {
            if e.symlink_target.is_empty() || has_control_chars(&e.symlink_target) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!(
                        "{label} archive symlink {:?} missing or invalid target",
                        e.path
                    ),
                    false,
                ));
            }
            if is_escaping_symlink_target(&e.path, &e.symlink_target) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!(
                        "{label} archive symlink {:?} escapes root via target {:?}",
                        e.path, e.symlink_target
                    ),
                    false,
                ));
            }
            symlinks.insert(e.path.clone(), e.symlink_target.clone());
            canon_symlinks.insert(canon_path, e.path.as_str());
        } else if !e.symlink_target.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!(
                    "{label} archive non-symlink member {:?} must not specify symlink_target",
                    e.path
                ),
                false,
            ));
        }
        by_path.insert(e.path.as_str(), e);
    }

    // Reject any member whose ancestor directory path is a symlink.
    for e in entries {
        let parts: Vec<&str> = e.path.split('/').collect();
        for i in 1..parts.len() {
            let dir_canon = canonical_collision_key(&parts[..i].join("/"));
            if let Some(sym_path) = canon_symlinks.get(&dir_canon) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!(
                        "{label} archive member {:?} traverses symlink ancestor directory {sym_path:?}",
                        e.path
                    ),
                    false,
                ));
            }
        }
    }

    Ok((by_path, symlinks))
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|ch| (ch as u32) < 0x20 || (ch as u32) == 0x7f)
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use oath_core::types::{
        AssuranceDimensions, PREDICATE_TYPE_VERIFIER_OUTCOME, SSHSIG_NAMESPACE_VERIFIER,
    };
    use oath_evidence::dsse::sign_statement;
    use oath_evidence::keys::{generate_ed25519_keypair, parse_openssh_public_key};

    fn tier2_props(held_out: bool) -> IsolationProperties {
        IsolationProperties {
            ephemeral_sandbox: true,
            read_only_inputs: true,
            private_writable_outputs: true,
            clean_home_tmp: true,
            network_denied: true,
            resource_limits_enforced: true,
            external_supervisor: true,
            held_out_controller: held_out,
        }
    }

    fn make_policy(project_id: &str, allow_import: bool) -> Policy {
        Policy {
            schema_version: String::new(),
            project_id: project_id.to_string(),
            target_ref: String::new(),
            mode: String::new(),
            strict_mode: false,
            trust_epoch: Counter(0),
            salt: String::new(),
            spec_root_prefixes: None,
            evidence_prefixes: None,
            allow_submodules: false,
            allow_lfs: false,
            allow_multi_assignment: false,
            allow_cross_job_import: allow_import,
            allow_selective_reuse: false,
            default_profile: String::new(),
            required_profiles: None,
            required_verifiers: None,
            hard_floors: AssuranceDimensions::default(),
            default_new_case_floor: AssuranceDimensions::default(),
            allowed_env_vars: None,
            pre_declared_platform_map: None,
            control_patterns: None,
            required_review_quorum: Counter(0),
            require_personal_sig: false,
            max_infra_retries: Counter(0),
            global_worker_budget: Counter(0),
            allow_solo_maintainer: false,
            digest: String::new(),
        }
    }

    macro_rules! make_producer_signer {
        ($principal:expr, $role:expr, $ns:expr) => {{
            let (_, priv_key, pub_line) = generate_ed25519_keypair();
            let (_, key_id) = parse_openssh_public_key(&pub_line).unwrap();
            let signer = SignerIdentity {
                principal: $principal.to_string(),
                role: $role.to_string(),
                public_key: pub_line,
                key_id,
                revoked: false,
                namespaces: vec![$ns.to_string()],
                valid_after: None,
                valid_before: None,
            };
            (priv_key, signer)
        }};
    }

    fn make_mapping(
        producer_id: &str,
        key_id: &str,
        ns: &str,
        roles: &[&str],
        verified: bool,
    ) -> ProducerMapping {
        ProducerMapping {
            producer_id: producer_id.to_string(),
            schema_format: SCHEMA_VERSION_PROVENANCE.to_string(),
            allowed_namespace: ns.to_string(),
            authorized_roles: roles.iter().map(|r| (*r).to_string()).collect(),
            authorized_key_ids: vec![key_id.to_string()],
            build_inputs_field: "build_inputs_digest".into(),
            invocation_field: "invocation_digest".into(),
            environment_field: "environment_digest".into(),
            isolation_tier_field: "actual_isolation_tier".into(),
            trust_domain_field: "trust_domain".into(),
            archive_manifest_field: "archive_manifest".into(),
            machine_verified: verified,
        }
    }

    macro_rules! sign_prov {
        ($rec:expr, $priv:expr, $signer:expr) => {{
            let stmt = build_provenance_statement($rec).unwrap();
            sign_statement(&stmt, SSHSIG_NAMESPACE_PROVENANCE, &$signer.key_id, $priv).unwrap()
        }};
    }

    macro_rules! sign_raw {
        ($rec:expr, $priv:expr, $signer:expr, $ns:expr, $pred_type:expr) => {{
            let mut digest = BTreeMap::new();
            digest.insert("sha256".to_string(), $rec.artifact_sha256.clone());
            let stmt = InTotoStatement {
                statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
                subject: vec![InTotoSubject {
                    name: $rec.artifact_name.clone(),
                    digest,
                }],
                predicate_type: $pred_type.to_string(),
                predicate: serde_json::value::to_raw_value($rec).unwrap(),
            };
            sign_statement(&stmt, $ns, &$signer.key_id, $priv).unwrap()
        }};
    }

    #[test]
    fn positive_and_policy_gate() {
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let exp = now + Duration::hours(1);
        let artifact = b"compiled-binary-payload-v1";
        let archive = vec![
            ArchiveMember {
                path: "bin/oath".into(),
                mode: "0755".into(),
                size: Counter(artifact.len() as u64),
                sha256: sha256_hex(artifact),
                symlink_target: String::new(),
            },
            ArchiveMember {
                path: "bin/oath-link".into(),
                mode: "120000".into(),
                size: Counter(4),
                sha256: sha256_hex(b"oath"),
                symlink_target: "oath".into(),
            },
        ];
        let (priv_key, signer) =
            make_producer_signer!("builder-prod", "verifier", SSHSIG_NAMESPACE_PROVENANCE);
        let rec = ProvenanceRecord {
            schema_version: SCHEMA_VERSION_PROVENANCE.to_string(),
            producer_id: "ci-builder-1".into(),
            standard_claim: "SLSA v1.0".into(),
            project_id: "proj-oath".into(),
            profile: "go-default".into(),
            purpose: "ci-gate".into(),
            artifact_name: "oath.tar".into(),
            artifact_sha256: sha256_hex(artifact),
            artifact_size: Counter(artifact.len() as u64),
            build_inputs_digest: sha256_hex(b"inputs"),
            invocation_digest: sha256_hex(b"invoc"),
            environment_digest: sha256_hex(b"env"),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: tier2_props(false),
            trust_domain: "protected-ci".into(),
            immutable_base_layer: false,
            human_signed: false,
            archive_manifest: archive.clone(),
            issued_at: now - Duration::minutes(1),
            expires_at: Some(exp),
        };
        let env = sign_prov!(&rec, &priv_key, &signer);
        let mut req = ImportVerifyRequest {
            policy: Some(make_policy("proj-oath", false)),
            project_id: "proj-oath".into(),
            profile: "go-default".into(),
            purpose: "ci-gate".into(),
            required_tier: IsolationTier::Tier2,
            required_trust_domain: "protected-ci".into(),
            expected_build_inputs_digest: rec.build_inputs_digest.clone(),
            expected_invocation_digest: rec.invocation_digest.clone(),
            expected_environment_digest: rec.environment_digest.clone(),
            from_agent_writable_cache: false,
            authenticated_transport: true,
            producer_mappings: vec![make_mapping(
                "ci-builder-1",
                &signer.key_id,
                SSHSIG_NAMESPACE_PROVENANCE,
                &["verifier"],
                true,
            )],
            allowed_signers: vec![signer.clone()],
            now: Some(now),
        };

        // 1. Policy disabled -> REASON_CROSS_JOB_IMPORT_UNSUPPORTED
        let err = verify_cross_job_import(Some(&env), artifact, &archive, &req).unwrap_err();
        assert!(matches!(
            err,
            OathError::Gate {
                reason_code: REASON_CROSS_JOB_IMPORT_UNSUPPORTED,
                ..
            }
        ));

        // 2. Policy enabled -> verified positive path
        req.policy.as_mut().unwrap().allow_cross_job_import = true;
        let got = verify_cross_job_import(Some(&env), artifact, &archive, &req).unwrap();
        assert_eq!(got.artifact_sha256, rec.artifact_sha256);
        assert_eq!(got.producer_id, "ci-builder-1");

        // 3. Agent-writable cache rejected regardless of signature
        let mut req_agent = req.clone();
        req_agent.from_agent_writable_cache = true;
        assert!(verify_cross_job_import(Some(&env), artifact, &archive, &req_agent).is_err());

        // 4. Missing DSSE envelope rejected even over authenticated transport
        assert!(verify_cross_job_import(None, artifact, &archive, &req).is_err());

        // 5. Non-provenance predicateType rejected
        let (v_priv, v_signer) =
            make_producer_signer!("builder-v", "verifier", SSHSIG_NAMESPACE_VERIFIER);
        let wrong_env = sign_raw!(
            &rec,
            &v_priv,
            &v_signer,
            SSHSIG_NAMESPACE_VERIFIER,
            PREDICATE_TYPE_VERIFIER_OUTCOME
        );
        let mut wrong_req = req.clone();
        wrong_req.allowed_signers = vec![v_signer.clone()];
        wrong_req.producer_mappings = vec![make_mapping(
            "ci-builder-1",
            &v_signer.key_id,
            SSHSIG_NAMESPACE_VERIFIER,
            &["verifier"],
            true,
        )];
        assert!(verify_cross_job_import(Some(&wrong_env), artifact, &archive, &wrong_req).is_err());

        // 6. Expected build_inputs_digest mismatch rejected
        let mut bad_pin = req.clone();
        bad_pin.expected_build_inputs_digest = sha256_hex(b"different-inputs");
        assert!(verify_cross_job_import(Some(&env), artifact, &archive, &bad_pin).is_err());

        // 7. Policy hard floors enforced even when req.required_tier == Tier0
        let mut floor_req = req.clone();
        floor_req.required_tier = IsolationTier::Tier0;
        let mut floor_pol = make_policy("proj-oath", true);
        floor_pol.hard_floors = AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier3 as i32,
            require_verified_tier2: true,
            ..AssuranceDimensions::default()
        };
        floor_req.policy = Some(floor_pol);
        assert!(verify_cross_job_import(Some(&env), artifact, &archive, &floor_req).is_err());

        // 8. ProducerMapping schema_format mismatch rejected
        let mut bad_schema = req.clone();
        bad_schema.producer_mappings[0].schema_format = "other.format/v9".into();
        assert!(verify_cross_job_import(Some(&env), artifact, &archive, &bad_schema).is_err());

        // 9. Non-64-hex build_inputs_digest rejected
        let mut bad_digest_rec = rec;
        bad_digest_rec.build_inputs_digest = "not-a-sha256".into();
        let mut bad_digest_req = req;
        bad_digest_req.expected_build_inputs_digest.clear();
        assert!(verify_cross_job_import(
            Some(&sign_prov!(&bad_digest_rec, &priv_key, &signer)),
            artifact,
            &archive,
            &bad_digest_req
        )
        .is_err());
    }

    #[test]
    fn producer_mapping_and_tier3_cold_start() {
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let exp = now + Duration::hours(1);
        let artifact = b"layer-or-binary";
        let archive = vec![ArchiveMember {
            path: "bin/app".into(),
            mode: "0755".into(),
            size: Counter(artifact.len() as u64),
            sha256: sha256_hex(artifact),
            symlink_target: String::new(),
        }];
        let (priv_key, signer) =
            make_producer_signer!("human-pub", "publisher", SSHSIG_NAMESPACE_PROVENANCE);
        let mut rec = ProvenanceRecord {
            schema_version: SCHEMA_VERSION_PROVENANCE.to_string(),
            producer_id: "unmapped-slsa".into(),
            standard_claim: "SLSA v1.0".into(),
            project_id: "proj-oath".into(),
            profile: "go-default".into(),
            purpose: "ci-gate".into(),
            artifact_name: "layer.tar".into(),
            artifact_sha256: sha256_hex(artifact),
            artifact_size: Counter(artifact.len() as u64),
            build_inputs_digest: sha256_hex(b"inputs"),
            invocation_digest: sha256_hex(b"invoc"),
            environment_digest: sha256_hex(b"env"),
            actual_isolation_tier: IsolationTier::Tier3,
            actual_isolation_props: tier2_props(true),
            trust_domain: "held-out".into(),
            immutable_base_layer: false,
            human_signed: false,
            archive_manifest: archive.clone(),
            issued_at: now - Duration::minutes(1),
            expires_at: Some(exp),
        };
        let req = ImportVerifyRequest {
            policy: Some(make_policy("proj-oath", true)),
            project_id: "proj-oath".into(),
            profile: "go-default".into(),
            purpose: "ci-gate".into(),
            required_tier: IsolationTier::Tier3,
            required_trust_domain: "held-out".into(),
            producer_mappings: vec![make_mapping(
                "qualified-builder",
                &signer.key_id,
                SSHSIG_NAMESPACE_PROVENANCE,
                &["publisher"],
                true,
            )],
            allowed_signers: vec![signer.clone()],
            now: Some(now),
            ..ImportVerifyRequest::default()
        };

        // Standard label "SLSA v1.0" alone MUST NOT qualify an unmapped producer.
        assert!(verify_cross_job_import(
            Some(&sign_prov!(&rec, &priv_key, &signer)),
            artifact,
            &archive,
            &req
        )
        .is_err());

        // Mutable build import in Tier 3 rejected even with qualified mapping.
        rec.producer_id = "qualified-builder".into();
        assert!(verify_cross_job_import(
            Some(&sign_prov!(&rec, &priv_key, &signer)),
            artifact,
            &archive,
            &req
        )
        .is_err());

        // Human-signed immutable base image layer succeeds in Tier 3!
        rec.immutable_base_layer = true;
        rec.human_signed = true;
        assert!(verify_cross_job_import(
            Some(&sign_prov!(&rec, &priv_key, &signer)),
            artifact,
            &archive,
            &req
        )
        .is_ok());

        // Verifier (non-human) role CANNOT sign immutable Tier 3 base image layer.
        let (v_priv, v_signer) =
            make_producer_signer!("ci-bot", "verifier", SSHSIG_NAMESPACE_PROVENANCE);
        let mut v_req = req;
        v_req.producer_mappings = vec![make_mapping(
            "qualified-builder",
            &v_signer.key_id,
            SSHSIG_NAMESPACE_PROVENANCE,
            &["verifier"],
            true,
        )];
        v_req.allowed_signers = vec![v_signer.clone()];
        assert!(verify_cross_job_import(
            Some(&sign_prov!(&rec, &v_priv, &v_signer)),
            artifact,
            &archive,
            &v_req
        )
        .is_err());
    }

    #[test]
    fn archive_manifest_attacks() {
        let now = DateTime::parse_from_rfc3339("2027-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let exp = now + Duration::hours(1);
        let artifact = b"archive-bytes";
        let (priv_key, signer) =
            make_producer_signer!("builder", "verifier", SSHSIG_NAMESPACE_PROVENANCE);
        let base_req = ImportVerifyRequest {
            policy: Some(make_policy("proj-oath", true)),
            project_id: "proj-oath".into(),
            profile: "go-default".into(),
            purpose: "ci-gate".into(),
            required_tier: IsolationTier::Tier2,
            required_trust_domain: "protected-ci".into(),
            producer_mappings: vec![make_mapping(
                "builder-1",
                &signer.key_id,
                SSHSIG_NAMESPACE_PROVENANCE,
                &["verifier"],
                true,
            )],
            allowed_signers: vec![signer.clone()],
            now: Some(now),
            ..ImportVerifyRequest::default()
        };

        let good_hash = sha256_hex(b"file-a");
        let m = |path: &str, mode: &str, size: u64, sha: &str, target: &str| ArchiveMember {
            path: path.to_string(),
            mode: mode.to_string(),
            size: Counter(size),
            sha256: sha.to_string(),
            symlink_target: target.to_string(),
        };

        let cases: Vec<(&str, Vec<ArchiveMember>, Vec<ArchiveMember>)> = vec![
            ("empty_manifest_with_nonempty_artifact", vec![], vec![]),
            (
                "duplicate_path",
                vec![
                    m("a", "0644", 6, &good_hash, ""),
                    m("a", "0644", 6, &good_hash, ""),
                ],
                vec![
                    m("a", "0644", 6, &good_hash, ""),
                    m("a", "0644", 6, &good_hash, ""),
                ],
            ),
            (
                "case_collision",
                vec![
                    m("Bin/App", "0755", 6, &good_hash, ""),
                    m("bin/app", "0755", 6, &good_hash, ""),
                ],
                vec![
                    m("Bin/App", "0755", 6, &good_hash, ""),
                    m("bin/app", "0755", 6, &good_hash, ""),
                ],
            ),
            (
                "parent_dir_case_collision",
                vec![
                    m("Bin/a", "0644", 6, &good_hash, ""),
                    m("bin/b", "0644", 6, &good_hash, ""),
                ],
                vec![
                    m("Bin/a", "0644", 6, &good_hash, ""),
                    m("bin/b", "0644", 6, &good_hash, ""),
                ],
            ),
            (
                "nfc_nfd_collision",
                vec![
                    m("caf\u{00e9}", "0644", 6, &good_hash, ""),
                    m("cafe\u{0301}", "0644", 6, &good_hash, ""),
                ],
                vec![
                    m("caf\u{00e9}", "0644", 6, &good_hash, ""),
                    m("cafe\u{0301}", "0644", 6, &good_hash, ""),
                ],
            ),
            (
                "unicode_case_fold_eszett",
                vec![
                    m("straße", "0644", 6, &good_hash, ""),
                    m("STRASSE", "0644", 6, &good_hash, ""),
                ],
                vec![
                    m("straße", "0644", 6, &good_hash, ""),
                    m("STRASSE", "0644", 6, &good_hash, ""),
                ],
            ),
            (
                "windows_trailing_dot_collision",
                vec![
                    m("bin/app", "0755", 6, &good_hash, ""),
                    m("bin/app.", "0755", 6, &good_hash, ""),
                ],
                vec![
                    m("bin/app", "0755", 6, &good_hash, ""),
                    m("bin/app.", "0755", 6, &good_hash, ""),
                ],
            ),
            (
                "windows_drive_letter",
                vec![m("C:evil", "0644", 6, &good_hash, "")],
                vec![m("C:evil", "0644", 6, &good_hash, "")],
            ),
            (
                "control_char_path",
                vec![m("bin/a\x07b", "0644", 6, &good_hash, "")],
                vec![m("bin/a\x07b", "0644", 6, &good_hash, "")],
            ),
            (
                "file_vs_dir_collision",
                vec![
                    m("dir", "0644", 6, &good_hash, ""),
                    m("dir/child", "0644", 6, &good_hash, ""),
                ],
                vec![
                    m("dir", "0644", 6, &good_hash, ""),
                    m("dir/child", "0644", 6, &good_hash, ""),
                ],
            ),
            (
                "chained_dir_prefix_symlink_escape",
                vec![
                    m("a/d1", "120000", 2, &good_hash, ".."),
                    m("a/d2", "120000", 5, &good_hash, "d1/.."),
                ],
                vec![
                    m("a/d1", "120000", 2, &good_hash, ".."),
                    m("a/d2", "120000", 5, &good_hash, "d1/.."),
                ],
            ),
            (
                "file_under_symlink_ancestor",
                vec![
                    m("a/d1", "120000", 1, &good_hash, "."),
                    m("a/d1/payload", "0644", 6, &good_hash, ""),
                ],
                vec![
                    m("a/d1", "120000", 1, &good_hash, "."),
                    m("a/d1/payload", "0644", 6, &good_hash, ""),
                ],
            ),
            (
                "disallowed_setuid_mode",
                vec![m("bin/su", "4755", 6, &good_hash, "")],
                vec![m("bin/su", "4755", 6, &good_hash, "")],
            ),
            (
                "dotdot_traversal",
                vec![m("../evil", "0644", 6, &good_hash, "")],
                vec![m("../evil", "0644", 6, &good_hash, "")],
            ),
            (
                "escaping_symlink",
                vec![m("bin/link", "120000", 11, &good_hash, "../../etc/x")],
                vec![m("bin/link", "120000", 11, &good_hash, "../../etc/x")],
            ),
            (
                "digest_mismatch",
                vec![m("bin/app", "0755", 6, &good_hash, "")],
                vec![m("bin/app", "0755", 6, &sha256_hex(b"tampered"), "")],
            ),
            (
                "extra_unattested_member",
                vec![m("bin/app", "0755", 6, &good_hash, "")],
                vec![
                    m("bin/app", "0755", 6, &good_hash, ""),
                    m("bin/sneaky", "0755", 6, &good_hash, ""),
                ],
            ),
        ];

        for (name, attested, actual) in cases {
            let rec = ProvenanceRecord {
                schema_version: SCHEMA_VERSION_PROVENANCE.to_string(),
                producer_id: "builder-1".into(),
                project_id: "proj-oath".into(),
                profile: "go-default".into(),
                purpose: "ci-gate".into(),
                artifact_name: "pkg.tar".into(),
                artifact_sha256: sha256_hex(artifact),
                artifact_size: Counter(artifact.len() as u64),
                build_inputs_digest: sha256_hex(b"in"),
                invocation_digest: sha256_hex(b"inv"),
                environment_digest: sha256_hex(b"env"),
                actual_isolation_tier: IsolationTier::Tier2,
                actual_isolation_props: tier2_props(false),
                trust_domain: "protected-ci".into(),
                standard_claim: String::new(),
                immutable_base_layer: false,
                human_signed: false,
                archive_manifest: attested,
                issued_at: now - Duration::minutes(1),
                expires_at: Some(exp),
            };
            let env = sign_prov!(&rec, &priv_key, &signer);
            assert!(
                verify_cross_job_import(Some(&env), artifact, &actual, &base_req).is_err(),
                "case {name}: expected archive manifest verification failure"
            );
        }

        // Invalid UTF-8 path is rejected strictly during JSON decoding as well.
        let invalid_utf8_json = b"{\"path\":\"bin/\xffbad\",\"mode\":\"0644\",\"size\":\"6\",\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}";
        assert!(decode_strict_json::<ArchiveMember>(invalid_utf8_json).is_err());
    }
}
