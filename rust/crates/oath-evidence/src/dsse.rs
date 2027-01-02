//! DSSE v1 PAE, `in-toto` Statement v1 signing & verification, global key revocation,
//! per-signer namespace/validity enforcement, and quorum verification matching
//! `internal/receipt/dsse.go`.

#[cfg(feature = "signing")]
use crate::keys::key_id_for_verifying_key;
use crate::keys::parse_openssh_public_key;
#[cfg(feature = "signing")]
use crate::sshsig::sign_sshsig;
use crate::sshsig::verify_sshsig;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::{DateTime, Utc};
#[cfg(feature = "signing")]
use ed25519_dalek::SigningKey;
use ed25519_dalek::VerifyingKey;
#[cfg(feature = "signing")]
use oath_core::jcs::canonicalize_json;
use oath_core::jcs::validate_strict_json_no_case_collisions;
#[cfg(feature = "signing")]
use oath_core::DSSESignature;
use oath_core::{
    DSSEEnvelope, GateStatus, InTotoStatement, OathError, SignerIdentity,
    DSSE_PAYLOAD_TYPE_IN_TOTO, IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_ADMISSION,
    PREDICATE_TYPE_GATE_EVALUATION, PREDICATE_TYPE_PROVENANCE, PREDICATE_TYPE_SPEC_CHANGE,
    PREDICATE_TYPE_VERIFIER_OUTCOME, PREDICATE_TYPE_WAIVER, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_WAIVER_INVALID, SSHSIG_NAMESPACE_ADMISSION, SSHSIG_NAMESPACE_PROVENANCE,
    SSHSIG_NAMESPACE_SPEC, SSHSIG_NAMESPACE_VERIFIER, SSHSIG_NAMESPACE_WAIVER,
};
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet};

/// Strict set of accepted in-toto v1 predicate types (R46).
pub const ALLOWED_PREDICATE_TYPES: &[&str] = &[
    PREDICATE_TYPE_VERIFIER_OUTCOME,
    PREDICATE_TYPE_GATE_EVALUATION,
    PREDICATE_TYPE_ADMISSION,
    PREDICATE_TYPE_WAIVER,
    PREDICATE_TYPE_SPEC_CHANGE,
    PREDICATE_TYPE_PROVENANCE,
];

/// Returns the required SSHSIG namespace bound to `predicate_type` (P1-18).
pub fn expected_namespace_for_predicate_type(predicate_type: &str) -> Option<&'static str> {
    match predicate_type {
        PREDICATE_TYPE_VERIFIER_OUTCOME => Some(SSHSIG_NAMESPACE_VERIFIER),
        PREDICATE_TYPE_GATE_EVALUATION => Some(SSHSIG_NAMESPACE_ADMISSION),
        PREDICATE_TYPE_ADMISSION => Some(SSHSIG_NAMESPACE_ADMISSION),
        PREDICATE_TYPE_WAIVER => Some(SSHSIG_NAMESPACE_WAIVER),
        PREDICATE_TYPE_SPEC_CHANGE => Some(SSHSIG_NAMESPACE_SPEC),
        PREDICATE_TYPE_PROVENANCE => Some(SSHSIG_NAMESPACE_PROVENANCE),
        _ => None,
    }
}

/// Strictly validates UTF-8, RFC 8259 syntax, duplicate/case-colliding keys at every depth,
/// and trailing tokens before deserializing into `T`.
pub fn decode_strict_json<T: DeserializeOwned>(raw: &[u8]) -> Result<T, OathError> {
    validate_strict_json_no_case_collisions(raw)?;
    serde_json::from_slice(raw).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("strict JSON decode failed: {e}"),
            false,
        )
    })
}

/// Computes the DSSE v1 Pre-Authentication Encoding:
/// `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len());
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Canonicalizes `stmt` per RFC 8785 (rejecting duplicate keys), validates the
/// in-toto v1 header/subject/predicateType/namespace binding, and signs the DSSE PAE
/// using OpenSSH SSHSIG with `namespace`.
#[cfg(feature = "signing")]
pub fn sign_statement(
    stmt: &InTotoStatement,
    namespace: &str,
    key_id: &str,
    priv_key: &SigningKey,
) -> Result<DSSEEnvelope, OathError> {
    if namespace.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "DSSE namespace must not be empty",
            false,
        ));
    }
    validate_in_toto_statement(stmt, namespace)?;
    let raw = serde_json::to_vec(stmt).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("marshal in-toto statement failed: {e}"),
            false,
        )
    })?;
    let canon = canonicalize_json(&raw)?;
    let derived_key_id = if key_id.is_empty() {
        key_id_for_verifying_key(&priv_key.verifying_key())
    } else {
        key_id.to_string()
    };

    let pae = dsse_pae(DSSE_PAYLOAD_TYPE_IN_TOTO, &canon);
    let sig_pem = sign_sshsig(priv_key, namespace, &pae)?;

    Ok(DSSEEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: BASE64_STD.encode(&canon),
        signatures: vec![DSSESignature {
            keyid: derived_key_id,
            sig: BASE64_STD.encode(&sig_pem),
        }],
    })
}

/// Appends an additional Ed25519 SSHSIG signature over an existing DSSE envelope's
/// payload (used for multi-signer cryptographic quorums).
#[cfg(feature = "signing")]
pub fn add_statement_signature(
    env: &mut DSSEEnvelope,
    namespace: &str,
    key_id: &str,
    priv_key: &SigningKey,
) -> Result<(), OathError> {
    let payload = BASE64_STD.decode(&env.payload).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid base64 in DSSE payload: {e}"),
            false,
        )
    })?;
    let derived_key_id = if key_id.is_empty() {
        key_id_for_verifying_key(&priv_key.verifying_key())
    } else {
        key_id.to_string()
    };
    let pae = dsse_pae(&env.payload_type, &payload);
    let sig_pem = sign_sshsig(priv_key, namespace, &pae)?;
    env.signatures.push(DSSESignature {
        keyid: derived_key_id,
        sig: BASE64_STD.encode(&sig_pem),
    });
    Ok(())
}

/// Validates a DSSE envelope wrapping an in-toto Statement v1 and requires at least 1
/// valid non-revoked signer satisfying `required_roles` (which must be non-empty).
pub fn verify_envelope(
    env: &DSSEEnvelope,
    namespace: &str,
    allowed: &[SignerIdentity],
    required_roles: &[&str],
) -> Result<(InTotoStatement, SignerIdentity), OathError> {
    let (stmt, mut signers) =
        verify_envelope_quorum(env, namespace, allowed, required_roles, 1, Utc::now())?;
    let matched = signers.remove(0);
    Ok((stmt, matched))
}

/// Validates a DSSE envelope wrapping an in-toto Statement v1:
/// - enforces `payloadType == "application/vnd.in-toto+json"` (R46)
/// - rejects duplicate / case-colliding JSON keys before decoding (P0-02, R46)
/// - enforces `_type`, non-empty subject with 64-hex `sha256`, allowed `predicateType`,
///   non-empty JSON object `predicate`, and `predicateType -> namespace` binding (P1-18)
/// - enforces global key revocation across ALL entries in `allowed` (P0-07)
/// - enforces per-signer namespace restrictions and `valid-after`/`valid-before` windows (P0-07)
/// - enforces non-empty `required_roles` (P1-18) and collects `>= min_quorum` distinct
///   authorized principals and keys (P0-12, P2-R1).
pub fn verify_envelope_quorum(
    env: &DSSEEnvelope,
    namespace: &str,
    allowed: &[SignerIdentity],
    required_roles: &[&str],
    min_quorum: usize,
    now: DateTime<Utc>,
) -> Result<(InTotoStatement, Vec<SignerIdentity>), OathError> {
    if namespace.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "DSSE namespace must not be empty",
            false,
        ));
    }
    if required_roles.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "required_roles must not be empty",
            false,
        ));
    }
    let min_quorum = min_quorum.max(1);
    if env.payload_type != DSSE_PAYLOAD_TYPE_IN_TOTO {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid DSSE payloadType {:?}, want {:?}",
                env.payload_type, DSSE_PAYLOAD_TYPE_IN_TOTO
            ),
            false,
        ));
    }
    if env.signatures.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "DSSE envelope contains no signatures",
            false,
        ));
    }

    let payload = BASE64_STD.decode(&env.payload).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid base64 in DSSE payload: {e}"),
            false,
        )
    })?;

    // Explicitly reject duplicate / case-colliding JSON keys BEFORE decoding (R46).
    let stmt: InTotoStatement = decode_strict_json(&payload)?;
    validate_in_toto_statement(&stmt, namespace)?;

    struct ParsedSigner<'a> {
        id: &'a SignerIdentity,
        pub_key: VerifyingKey,
        derived_key_id: String,
    }

    // Global key revocation pass (P0-07): a key revoked anywhere in allowed/revocations
    // can NEVER verify even if an earlier active line also lists that key.
    let mut revoked_keys: HashSet<String> = HashSet::new();
    let mut parsed_revoked: Vec<ParsedSigner<'_>> = Vec::new();
    let mut parsed_allowed: Vec<ParsedSigner<'_>> = Vec::with_capacity(allowed.len());
    for signer in allowed {
        let Ok((pub_key, derived_key_id)) = parse_openssh_public_key(&signer.public_key) else {
            continue;
        };
        if signer.revoked {
            revoked_keys.insert(derived_key_id.clone());
            parsed_revoked.push(ParsedSigner {
                id: signer,
                pub_key,
                derived_key_id,
            });
            continue;
        }
        parsed_allowed.push(ParsedSigner {
            id: signer,
            pub_key,
            derived_key_id,
        });
    }

    let pae = dsse_pae(&env.payload_type, &payload);

    let mut saw_revoked_match = false;
    let mut saw_role_mismatch = false;
    let mut saw_namespace_mismatch = false;
    let mut saw_expired_signer = false;

    let mut verified_by_principal: HashMap<String, ()> = HashMap::new();
    let mut verified_by_key_id: HashSet<String> = HashSet::new();
    let mut verified_signers: Vec<SignerIdentity> = Vec::new();

    for sig in &env.signatures {
        let Ok(sig_pem) = BASE64_STD.decode(&sig.sig) else {
            continue;
        };

        // Check globally revoked entries first.
        let mut revoked_hit = false;
        for rs in &parsed_revoked {
            if !sig.keyid.is_empty() && sig.keyid != rs.id.key_id && sig.keyid != rs.derived_key_id
            {
                continue;
            }
            if verify_sshsig(&sig_pem, &rs.pub_key, namespace, &pae).is_ok() {
                saw_revoked_match = true;
                revoked_hit = true;
                break;
            }
        }
        if revoked_hit {
            continue;
        }

        for ps in &parsed_allowed {
            if revoked_keys.contains(&ps.derived_key_id) {
                if verify_sshsig(&sig_pem, &ps.pub_key, namespace, &pae).is_ok() {
                    saw_revoked_match = true;
                }
                continue;
            }
            if !sig.keyid.is_empty() && sig.keyid != ps.id.key_id && sig.keyid != ps.derived_key_id
            {
                continue;
            }
            if verify_sshsig(&sig_pem, &ps.pub_key, namespace, &pae).is_err() {
                continue;
            }
            // Enforce per-signer allowed namespaces (P0-07).
            if !ps.id.namespaces.is_empty()
                && !ps.id.namespaces.iter().any(|ns| ns == namespace)
            {
                saw_namespace_mismatch = true;
                continue;
            }
            // Enforce per-signer valid-after / valid-before windows (P0-07).
            if let Some(va) = ps.id.valid_after
                && now < va
            {
                saw_expired_signer = true;
                continue;
            }
            if let Some(vb) = ps.id.valid_before
                && now >= vb
            {
                saw_expired_signer = true;
                continue;
            }
            // Enforce role allowlist.
            if !required_roles.contains(&ps.id.role.as_str()) {
                saw_role_mismatch = true;
                continue;
            }
            let mut matched = ps.id.clone();
            if matched.key_id.is_empty() {
                matched.key_id = ps.derived_key_id.clone();
            }
            // P2-R1: Deduplicate quorum signers by BOTH principal and derived_key_id.
            if !verified_by_principal.contains_key(&matched.principal)
                && !verified_by_key_id.contains(&ps.derived_key_id)
            {
                verified_by_principal.insert(matched.principal.clone(), ());
                verified_by_key_id.insert(ps.derived_key_id.clone());
                verified_signers.push(matched);
            }
            break;
        }
    }

    if verified_signers.len() >= min_quorum {
        return Ok((stmt, verified_signers));
    }

    if saw_revoked_match {
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "DSSE signature matches a revoked signer",
            false,
        ))
    } else if saw_namespace_mismatch {
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("DSSE signer is not authorized for namespace {namespace:?}"),
            false,
        ))
    } else if saw_expired_signer {
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "DSSE signer key is outside its allowed validity window",
            false,
        ))
    } else if saw_role_mismatch {
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("DSSE signer role does not satisfy required roles {required_roles:?}"),
            false,
        ))
    } else if !verified_signers.is_empty() && verified_signers.len() < min_quorum {
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_WAIVER_INVALID,
            format!(
                "DSSE cryptographic signer quorum {} below required {}",
                verified_signers.len(),
                min_quorum
            ),
            false,
        ))
    } else {
        Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "no valid DSSE signature matched an authorized signer",
            false,
        ))
    }
}

pub(crate) fn validate_in_toto_statement(
    stmt: &InTotoStatement,
    namespace: &str,
) -> Result<(), OathError> {
    if stmt.statement_type != IN_TOTO_STATEMENT_TYPE_V1 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid in-toto _type {:?}, want {:?}",
                stmt.statement_type, IN_TOTO_STATEMENT_TYPE_V1
            ),
            false,
        ));
    }
    if !ALLOWED_PREDICATE_TYPES.contains(&stmt.predicate_type.as_str()) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unsupported or legacy predicateType {:?}", stmt.predicate_type),
            false,
        ));
    }
    if let Some(expected_ns) = expected_namespace_for_predicate_type(&stmt.predicate_type)
        && namespace != expected_ns
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "predicateType {:?} requires SSHSIG namespace {:?}, got {:?}",
                stmt.predicate_type, expected_ns, namespace
            ),
            false,
        ));
    }
    if stmt.subject.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "in-toto statement subject must not be empty",
            false,
        ));
    }
    for (i, subj) in stmt.subject.iter().enumerate() {
        if subj.name.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("in-toto subject[{i}] name must not be empty"),
                false,
            ));
        }
        let sha = subj.digest.get("sha256").map(String::as_str).unwrap_or("");
        if !is_lower_hex64(sha) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("in-toto subject[{i}] missing valid 64-hex sha256 digest"),
                false,
            ));
        }
    }
    let trimmed_pred = stmt.predicate.get().trim();
    if trimmed_pred.len() < 2 || !trimmed_pred.starts_with('{') || !trimmed_pred.ends_with('}') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "in-toto statement predicate must be a non-empty JSON object",
            false,
        ));
    }
    validate_strict_json_no_case_collisions(trimmed_pred.as_bytes())?;
    Ok(())
}

pub(crate) fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
