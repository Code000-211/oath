//! Oath evidence crate: strict RFC 8785 JCS, OpenSSH SSHSIG, DSSE v1, in-toto v1,
//! receipt/waiver validation, peer sanitization, and quarantined audit storage.

pub mod audit;
pub mod audit_store;
pub mod dsse;
pub mod keys;
pub mod sshsig;
pub mod validate;

pub use oath_core::jcs;
pub use oath_core::sanitize;

pub use audit::{
    audit_id_from_digest, build_audit_record, sanitize_gate_evaluation, SCHEMA_VERSION_AUDIT,
};
pub use audit_store::{
    read_audit_record, read_private_json_file, validate_audit_dir_path, write_audit_entry,
    write_private_json_file, DEFAULT_AUDIT_RETENTION, DEFAULT_MAX_AUDIT_BYTES,
};
#[cfg(feature = "signing")]
pub use dsse::{add_statement_signature, sign_statement};
pub use dsse::{
    decode_strict_json, dsse_pae, expected_namespace_for_predicate_type, verify_envelope,
    verify_envelope_quorum, ALLOWED_PREDICATE_TYPES,
};
#[cfg(feature = "signing")]
pub use keys::{generate_ed25519_keypair, load_ed25519_private_key};
pub use keys::{
    encode_ssh_public_key_blob, format_allowed_signers_lines, format_openssh_public_key,
    key_id_for_verifying_key, parse_openssh_public_key, parse_ssh_public_key_blob,
    ssh_public_key_id, SSH_KEY_TYPE_ED25519,
};
pub use oath_core::sanitize::{is_policy_violation_reason_code, sanitize_peer_finding};
#[cfg(feature = "signing")]
pub use sshsig::sign_sshsig;
pub use sshsig::{parse_allowed_signers, verify_sshsig};
#[cfg(feature = "signing")]
pub use validate::sign_admission_receipt_envelope;
pub use validate::{
    validate_admission_receipt, validate_gate_evaluation, validate_verifier_outcome,
    validate_waiver, validate_waiver_crypto_context, validate_waiver_structure,
    verify_admission_receipt_envelope, ALLOWED_ADMISSION_ROLES, ALLOWED_WAIVER_ROLES,
};

#[cfg(test)]
mod verify_only_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use base64::Engine;

    #[test]
    fn verify_only_default_feature_works() {
        // Deterministic valid 32-byte Ed25519 public key (RFC 8032 test vector 1 public key).
        let raw_pub: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let mut wire = Vec::new();
        wire.extend_from_slice(&(11u32).to_be_bytes());
        wire.extend_from_slice(b"ssh-ed25519");
        wire.extend_from_slice(&(32u32).to_be_bytes());
        wire.extend_from_slice(&raw_pub);
        let pub_line = format!("ssh-ed25519 {}", BASE64_STD.encode(&wire));

        let (vk, key_id) = parse_openssh_public_key(&pub_line).unwrap();
        assert_eq!(vk.as_bytes(), &raw_pub);
        assert_eq!(key_id_for_verifying_key(&vk), key_id);
        assert_eq!(format_openssh_public_key(&vk), pub_line);

        let allowed =
            parse_allowed_signers(format!("alice@example.com,role=verifier {pub_line}\n").as_bytes())
                .unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].principal, "alice@example.com");
        assert_eq!(allowed[0].role, "verifier");
        let reparsed = parse_allowed_signers(&format_allowed_signers_lines(&allowed)).unwrap();
        assert_eq!(reparsed, allowed);

        let pae = dsse_pae("application/vnd.in-toto+json", b"{}");
        assert!(pae.starts_with(b"DSSEv1 "));

        let val: serde_json::Value = decode_strict_json(br#"{"a":1,"b":2}"#).unwrap();
        assert_eq!(val["a"], 1);
        assert!(decode_strict_json::<serde_json::Value>(br#"{"a":1,"a":2}"#).is_err());

        let (rec, stored) = build_audit_record(b"secret", Some(3), "unknown", "30d");
        assert!(rec.truncated);
        assert_eq!(stored, b"sec");
    }
}
