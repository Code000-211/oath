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
pub use dsse::{
    add_statement_signature, decode_strict_json, dsse_pae, expected_namespace_for_predicate_type,
    sign_statement, verify_envelope, verify_envelope_quorum, ALLOWED_PREDICATE_TYPES,
};
pub use keys::{
    encode_ssh_public_key_blob, format_allowed_signers_lines, format_openssh_public_key,
    generate_ed25519_keypair, key_id_for_verifying_key, load_ed25519_private_key,
    parse_openssh_public_key, parse_ssh_public_key_blob, ssh_public_key_id, SSH_KEY_TYPE_ED25519,
};
pub use oath_core::sanitize::{is_policy_violation_reason_code, sanitize_peer_finding};
pub use sshsig::{parse_allowed_signers, sign_sshsig, verify_sshsig};
pub use validate::{
    sign_admission_receipt_envelope, validate_admission_receipt, validate_gate_evaluation,
    validate_verifier_outcome, validate_waiver, validate_waiver_crypto_context,
    validate_waiver_structure, verify_admission_receipt_envelope, ALLOWED_ADMISSION_ROLES,
    ALLOWED_WAIVER_ROLES,
};
