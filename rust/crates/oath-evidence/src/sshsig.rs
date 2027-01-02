//! OpenSSH `PROTOCOL.sshsig` (version 1, `ssh-ed25519`, SHA-512) signing,
//! verification, and strict `allowed_signers` parsing matching `internal/receipt/sshsig.go`.

#[cfg(feature = "signing")]
use crate::keys::{encode_pem_block, encode_ssh_public_key_blob, write_ssh_uint32};
use crate::keys::{
    constant_time_eq, decode_single_pem_block, parse_openssh_public_key, parse_ssh_public_key_blob,
    write_ssh_string, SshReader, SSH_KEY_TYPE_ED25519,
};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
#[cfg(feature = "signing")]
use ed25519_dalek::{Signer, SigningKey};
use ed25519_dalek::{Signature, VerifyingKey, SIGNATURE_LENGTH};
use oath_core::{GateStatus, OathError, SignerIdentity, REASON_INVALID_SIGNATURE_OR_SCHEMA};
use sha2::{Digest, Sha256, Sha512};

const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;
const SSHSIG_PEM_TYPE: &str = "SSH SIGNATURE";

/// Signs `msg` with `priv_key` under `namespace` using OpenSSH `PROTOCOL.sshsig`
/// wire format (version 1, `ssh-ed25519`, `sha512`) and returns PEM-armored bytes.
#[cfg(feature = "signing")]
pub fn sign_sshsig(
    priv_key: &SigningKey,
    namespace: &str,
    msg: &[u8],
) -> Result<Vec<u8>, OathError> {
    if namespace.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "SSHSIG namespace must not be empty",
            false,
        ));
    }
    let pub_key = priv_key.verifying_key();
    let pub_blob = encode_ssh_public_key_blob(&pub_key);
    let hash_sum = Sha512::digest(msg);
    let to_sign = build_sshsig_payload(namespace, "", "sha512", &hash_sum);
    let raw_sig = priv_key.sign(&to_sign);

    let mut sig_blob = Vec::with_capacity(4 + SSH_KEY_TYPE_ED25519.len() + 4 + SIGNATURE_LENGTH);
    write_ssh_string(&mut sig_blob, SSH_KEY_TYPE_ED25519.as_bytes());
    write_ssh_string(&mut sig_blob, &raw_sig.to_bytes());

    let mut outer = Vec::with_capacity(256);
    outer.extend_from_slice(SSHSIG_MAGIC);
    write_ssh_uint32(&mut outer, SSHSIG_VERSION);
    write_ssh_string(&mut outer, &pub_blob);
    write_ssh_string(&mut outer, namespace.as_bytes());
    write_ssh_string(&mut outer, &[]); // reserved (empty)
    write_ssh_string(&mut outer, b"sha512");
    write_ssh_string(&mut outer, &sig_blob);

    Ok(encode_pem_block(SSHSIG_PEM_TYPE, &outer))
}

/// Verifies a PEM-armored OpenSSH `PROTOCOL.sshsig` Ed25519 signature against
/// `pub_key`, `namespace`, and `msg`.
pub fn verify_sshsig(
    sig_pem: &[u8],
    pub_key: &VerifyingKey,
    namespace: &str,
    msg: &[u8],
) -> Result<(), OathError> {
    if namespace.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "SSHSIG namespace must not be empty",
            false,
        ));
    }
    let (pem_type, block_bytes) = decode_single_pem_block(sig_pem)?;
    if pem_type != SSHSIG_PEM_TYPE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unexpected PEM block type {pem_type:?}"),
            false,
        ));
    }

    let mut r = SshReader::new(&block_bytes);
    let magic = r.read_raw(SSHSIG_MAGIC.len()).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid SSHSIG magic preamble: {e}"),
            false,
        )
    })?;
    if magic != SSHSIG_MAGIC {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid SSHSIG magic preamble",
            false,
        ));
    }
    let ver = r.read_uint32().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid SSHSIG version: {e}"),
            false,
        )
    })?;
    if ver != SSHSIG_VERSION {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unsupported SSHSIG version {ver}"),
            false,
        ));
    }
    let pub_blob = r.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("truncated SSHSIG public key blob: {e}"),
            false,
        )
    })?;
    let sig_pub = parse_ssh_public_key_blob(pub_blob)?;
    if !constant_time_eq(sig_pub.as_bytes(), pub_key.as_bytes()) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "SSHSIG embedded public key does not match expected signer",
            false,
        ));
    }
    let sig_ns = r.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("truncated SSHSIG namespace: {e}"),
            false,
        )
    })?;
    if sig_ns != namespace.as_bytes() {
        let got = String::from_utf8_lossy(sig_ns);
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("SSHSIG namespace mismatch: got {got:?}, want {namespace:?}"),
            false,
        ));
    }
    let reserved = r.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("truncated SSHSIG reserved field: {e}"),
            false,
        )
    })?;
    if !reserved.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "unexpected non-empty SSHSIG reserved field",
            false,
        ));
    }
    let hash_alg_bytes = r.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("truncated SSHSIG hash algorithm: {e}"),
            false,
        )
    })?;
    let hash_alg = std::str::from_utf8(hash_alg_bytes).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid UTF-8 in SSHSIG hash algorithm",
            false,
        )
    })?;
    let digest: Vec<u8> = match hash_alg {
        "sha512" => Sha512::digest(msg).to_vec(),
        "sha256" => Sha256::digest(msg).to_vec(),
        other => {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("unsupported SSHSIG hash algorithm {other:?}"),
                false,
            ));
        }
    };
    let sig_blob = r.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("truncated SSHSIG signature blob: {e}"),
            false,
        )
    })?;
    if r.remaining() != 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "trailing bytes in SSHSIG blob",
            false,
        ));
    }

    let mut sr = SshReader::new(sig_blob);
    let sig_type = sr.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("truncated SSHSIG signature algorithm: {e}"),
            false,
        )
    })?;
    if sig_type != SSH_KEY_TYPE_ED25519.as_bytes() {
        let st = String::from_utf8_lossy(sig_type);
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unsupported SSHSIG signature algorithm {st:?}"),
            false,
        ));
    }
    let raw_sig_bytes = sr.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid ed25519 signature size in SSHSIG: {e}"),
            false,
        )
    })?;
    let sig_arr: [u8; SIGNATURE_LENGTH] = raw_sig_bytes.try_into().map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid ed25519 signature size in SSHSIG",
            false,
        )
    })?;
    if sr.remaining() != 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "trailing bytes in SSHSIG signature blob",
            false,
        ));
    }
    let signature = Signature::from_bytes(&sig_arr);
    let to_verify = build_sshsig_payload(namespace, "", hash_alg, &digest);
    pub_key.verify_strict(&to_verify, &signature).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "SSHSIG ed25519 signature verification failed",
            false,
        )
    })
}

/// Parses an OpenSSH `allowed_signers` file into typed `SignerIdentity` entries.
///
/// Recognizes `role=`, `revoked`/`revoked=true`, `namespaces=` (rejecting empty and `*`),
/// `valid-after=`, and `valid-before=`. Rejects unsupported options and non-`ssh-ed25519` keys.
pub fn parse_allowed_signers(raw: &[u8]) -> Result<Vec<SignerIdentity>, OathError> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "allowed_signers must be valid UTF-8",
            false,
        )
    })?;
    let mut signers = Vec::new();
    for (idx, line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = split_allowed_signers_line(trimmed).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("allowed_signers line {line_no}: {e}"),
                false,
            )
        })?;
        if tokens.len() < 3 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("allowed_signers line {line_no}: expected at least principal, keytype, pubkey"),
                false,
            ));
        }

        let principals_field = &tokens[0];
        let (options_field, key_idx) = if is_ssh_key_type(&tokens[1]) {
            (None, 1)
        } else {
            if tokens.len() < 4 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "allowed_signers line {line_no}: expected keytype and pubkey after options"
                    ),
                    false,
                ));
            }
            (Some(tokens[1].as_str()), 2)
        };

        let pub_line = format!("{} {}", tokens[key_idx], tokens[key_idx + 1]);
        let (pub_key, key_id) = parse_openssh_public_key(&pub_line).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("allowed_signers line {line_no}: invalid public key: {e}"),
                false,
            )
        })?;
        let canonical_pub_line = crate::keys::format_openssh_public_key(&pub_key);

        let mut principal_parts = Vec::new();
        let mut role = String::new();
        let mut revoked = false;
        let mut namespaces = Vec::new();
        let mut valid_after: Option<DateTime<Utc>> = None;
        let mut valid_before: Option<DateTime<Utc>> = None;

        for item in split_comma_respecting_quotes(principals_field) {
            let part = item.trim();
            if part.is_empty() {
                continue;
            }
            if let Some(val) = part.strip_prefix("role=") {
                role = val.trim_matches('"').to_string();
            } else if part.eq_ignore_ascii_case("revoked")
                || part.eq_ignore_ascii_case("revoked=true")
            {
                revoked = true;
            } else {
                principal_parts.push(part.to_string());
            }
        }

        if let Some(opts) = options_field {
            for item in split_comma_respecting_quotes(opts) {
                let part = item.trim();
                if part.is_empty() {
                    continue;
                }
                if let Some(val) = part.strip_prefix("role=") {
                    role = val.trim_matches('"').to_string();
                } else if part.eq_ignore_ascii_case("revoked")
                    || part.eq_ignore_ascii_case("revoked=true")
                {
                    revoked = true;
                } else if let Some(val) = part.strip_prefix("namespaces=") {
                    let inner = val.trim_matches('"');
                    for ns in inner.split(',') {
                        let ns = ns.trim();
                        if ns.is_empty() || ns == "*" {
                            return Err(OathError::gate(
                                GateStatus::PolicyViolation,
                                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                format!(
                                    "allowed_signers line {line_no}: invalid namespace entry {ns:?}"
                                ),
                                false,
                            ));
                        }
                        namespaces.push(ns.to_string());
                    }
                    if namespaces.is_empty() {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!("allowed_signers line {line_no}: empty namespaces option"),
                            false,
                        ));
                    }
                } else if let Some(val) = part.strip_prefix("valid-after=") {
                    let inner = val.trim_matches('"');
                    let ts = parse_allowed_signers_time(inner).map_err(|e| {
                        OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!(
                                "allowed_signers line {line_no}: invalid valid-after {inner:?}: {e}"
                            ),
                            false,
                        )
                    })?;
                    valid_after = Some(ts);
                } else if let Some(val) = part.strip_prefix("valid-before=") {
                    let inner = val.trim_matches('"');
                    let ts = parse_allowed_signers_time(inner).map_err(|e| {
                        OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!(
                                "allowed_signers line {line_no}: invalid valid-before {inner:?}: {e}"
                            ),
                            false,
                        )
                    })?;
                    valid_before = Some(ts);
                } else {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("allowed_signers line {line_no}: unsupported option {part:?}"),
                        false,
                    ));
                }
            }
        }

        if principal_parts.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("allowed_signers line {line_no}: missing principal"),
                false,
            ));
        }

        signers.push(SignerIdentity {
            principal: principal_parts.join(","),
            role,
            public_key: canonical_pub_line,
            key_id,
            revoked,
            namespaces,
            valid_after,
            valid_before,
        });
    }
    Ok(signers)
}

fn parse_allowed_signers_time(raw: &str) -> Result<DateTime<Utc>, String> {
    let raw = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Ok(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y%m%d%H%M%SZ",
        "%Y%m%d%H%MZ",
        "%Y%m%d%H%M%S",
        "%Y%m%d%H%M",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Ok(ndt.and_utc());
        }
    }
    for fmt in ["%Y%m%dZ", "%Y%m%d"] {
        if let Ok(nd) = NaiveDate::parse_from_str(raw, fmt)
            && let Some(ndt) = nd.and_hms_opt(0, 0, 0)
        {
            return Ok(ndt.and_utc());
        }
    }
    Err(format!("unrecognized timestamp {raw:?}"))
}

fn is_ssh_key_type(tok: &str) -> bool {
    tok == SSH_KEY_TYPE_ED25519
        || tok.starts_with("ssh-")
        || tok.starts_with("ecdsa-")
        || tok.starts_with("sk-")
}

fn split_allowed_signers_line(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut in_token = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            in_token = true;
            continue;
        }
        if !in_quotes && matches!(ch, ' ' | '\t' | '\r') {
            if in_token {
                tokens.push(std::mem::take(&mut cur));
                in_token = false;
            }
            continue;
        }
        cur.push(ch);
        in_token = true;
    }
    if in_quotes {
        return Err("unterminated quote".to_string());
    }
    if in_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn split_comma_respecting_quotes(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    for (i, ch) in s.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == ',' && !in_quotes {
            out.push(&s[start..i]);
            start = i + 1;
        }
    }
    out.push(&s[start..]);
    out
}

fn build_sshsig_payload(namespace: &str, reserved: &str, hash_alg: &str, digest: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(
        SSHSIG_MAGIC.len() + 16 + namespace.len() + reserved.len() + hash_alg.len() + digest.len(),
    );
    b.extend_from_slice(SSHSIG_MAGIC);
    write_ssh_string(&mut b, namespace.as_bytes());
    write_ssh_string(&mut b, reserved.as_bytes());
    write_ssh_string(&mut b, hash_alg.as_bytes());
    write_ssh_string(&mut b, digest);
    b
}
