//! OpenSSH `ssh-ed25519` public key encoding/parsing, key IDs, strict private key
//! loading (P2-01), and canonical `allowed_signers` formatting.

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
#[cfg(feature = "signing")]
use ed25519_dalek::pkcs8::DecodePrivateKey;
#[cfg(feature = "signing")]
use ed25519_dalek::{SigningKey, SECRET_KEY_LENGTH};
use ed25519_dalek::{VerifyingKey, PUBLIC_KEY_LENGTH};
use oath_core::{
    GateStatus, OathError, SignerIdentity, REASON_INVALID_SIGNATURE_OR_SCHEMA,
};
#[cfg(feature = "signing")]
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
#[cfg(feature = "signing")]
use std::fs::{self, OpenOptions};
#[cfg(feature = "signing")]
use std::io::Read;
#[cfg(feature = "signing")]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(feature = "signing")]
use std::path::Path;

pub const SSH_KEY_TYPE_ED25519: &str = "ssh-ed25519";
#[cfg(feature = "signing")]
const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 64 * 1024;
#[cfg(feature = "signing")]
const ED25519_KEYPAIR_LEN: usize = SECRET_KEY_LENGTH + PUBLIC_KEY_LENGTH;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const O_NOFOLLOW: i32 = 0x20000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub(crate) const O_NOFOLLOW: i32 = 0x0100;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
pub(crate) const O_NOFOLLOW: i32 = 0;

/// Generates a fresh Ed25519 keypair and its canonical OpenSSH `ssh-ed25519` public key line.
#[cfg(feature = "signing")]
pub fn generate_ed25519_keypair() -> (VerifyingKey, SigningKey, String) {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let line = format_openssh_public_key(&verifying);
    (verifying, signing, line)
}

/// Formats an Ed25519 public key into a canonical OpenSSH `ssh-ed25519 <base64>` line.
pub fn format_openssh_public_key(pub_key: &VerifyingKey) -> String {
    let wire = encode_ssh_public_key_blob(pub_key);
    format!("{SSH_KEY_TYPE_ED25519} {}", BASE64_STD.encode(wire))
}

/// Parses an OpenSSH `ssh-ed25519` public key line and returns `(VerifyingKey, key_id)`
/// where `key_id` is the lowercase hex SHA-256 over the SSH wire public key blob.
pub fn parse_openssh_public_key(line: &str) -> Result<(VerifyingKey, String), OathError> {
    let mut fields = line.split_whitespace();
    let key_type = fields.next().ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "malformed OpenSSH public key line",
            false,
        )
    })?;
    let b64 = fields.next().ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "malformed OpenSSH public key line",
            false,
        )
    })?;
    if key_type != SSH_KEY_TYPE_ED25519 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unsupported OpenSSH key type {key_type:?} (only {SSH_KEY_TYPE_ED25519} allowed)"),
            false,
        ));
    }
    let blob = BASE64_STD.decode(b64).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid base64 in OpenSSH public key: {e}"),
            false,
        )
    })?;
    let pub_key = parse_ssh_public_key_blob(&blob)?;
    Ok((pub_key, ssh_public_key_id(&blob)))
}

/// Returns the lowercase hex SHA-256 key ID over the canonical SSH wire public key blob.
pub fn key_id_for_verifying_key(pub_key: &VerifyingKey) -> String {
    ssh_public_key_id(&encode_ssh_public_key_blob(pub_key))
}

/// Computes lowercase hex SHA-256 over a raw SSH wire public key blob.
pub fn ssh_public_key_id(pub_blob: &[u8]) -> String {
    hex::encode(Sha256::digest(pub_blob))
}

/// Encodes an Ed25519 public key into the SSH wire blob format.
pub fn encode_ssh_public_key_blob(pub_key: &VerifyingKey) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + SSH_KEY_TYPE_ED25519.len() + 4 + PUBLIC_KEY_LENGTH);
    write_ssh_string(&mut b, SSH_KEY_TYPE_ED25519.as_bytes());
    write_ssh_string(&mut b, pub_key.as_bytes());
    b
}

/// Parses an SSH wire `ssh-ed25519` public key blob, rejecting trailing bytes.
pub fn parse_ssh_public_key_blob(blob: &[u8]) -> Result<VerifyingKey, OathError> {
    let mut r = SshReader::new(blob);
    let ktype = r.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid SSH public key type: {e}"),
            false,
        )
    })?;
    if ktype != SSH_KEY_TYPE_ED25519.as_bytes() {
        let ktype_lossy = String::from_utf8_lossy(ktype);
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unsupported SSH public key type {ktype_lossy:?}"),
            false,
        ));
    }
    let key_bytes = r.read_string().map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid ed25519 public key length: {e}"),
            false,
        )
    })?;
    let raw: [u8; PUBLIC_KEY_LENGTH] = key_bytes.try_into().map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid ed25519 public key length",
            false,
        )
    })?;
    if r.remaining() != 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "trailing bytes in SSH public key blob",
            false,
        ));
    }
    VerifyingKey::from_bytes(&raw).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid ed25519 public key bytes: {e}"),
            false,
        )
    })
}

/// Loads an Ed25519 private key strictly from a regular, non-symlink file with
/// owner-only permissions (`mode & 0o077 == 0`, P2-01).
///
/// Supports PKCS#8 PEM, 32-byte seed hex (64 chars), and 64-byte Go-style keypair hex (128 chars).
#[cfg(feature = "signing")]
pub fn load_ed25519_private_key(path: impl AsRef<Path>) -> Result<SigningKey, OathError> {
    let path = path.as_ref();
    let raw_str = path.to_str().unwrap_or("");
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "private key file path is empty",
            false,
        ));
    }
    let path = Path::new(trimmed);
    let meta = fs::symlink_metadata(path).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("private key must be an existing file path (raw argv keys are rejected): {e}"),
            false,
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("private key file {path:?} must not be a symlink"),
            false,
        ));
    }
    if !meta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("private key path {path:?} must be a regular file"),
            false,
        ));
    }
    let perm = meta.permissions().mode() & 0o777;
    if perm & 0o077 != 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "private key file {path:?} permissions {perm:04o} are too permissive (must have no group/other bits, e.g. 0600 or 0400)"
            ),
            false,
        ));
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("open private key {path:?}: {e}"),
                false,
            )
        })?;
    let mut raw = Vec::new();
    file.by_ref()
        .take(MAX_PRIVATE_KEY_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("read private key {path:?}: {e}"),
                false,
            )
        })?;
    if raw.len() as u64 > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("private key file {path:?} exceeds {MAX_PRIVATE_KEY_FILE_BYTES} bytes"),
            false,
        ));
    }

    let text = std::str::from_utf8(&raw)
        .map_err(|_| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "private key file must be valid UTF-8",
                false,
            )
        })?
        .trim();

    if text.starts_with("-----BEGIN ") {
        let (pem_type, _der) = decode_single_pem_block(text.as_bytes())?;
        if pem_type != "PRIVATE KEY" {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("expected PKCS#8 PRIVATE KEY PEM block, got {pem_type:?}"),
                false,
            ));
        }
        return SigningKey::from_pkcs8_pem(text).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("parse PKCS#8 ed25519 private key: {e}"),
                false,
            )
        });
    }

    let decoded = hex::decode(text).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("private key must be PKCS#8 PEM or hex-encoded ed25519 key: {e}"),
            false,
        )
    })?;
    match decoded.len() {
        SECRET_KEY_LENGTH => {
            let seed: [u8; SECRET_KEY_LENGTH] = decoded.try_into().unwrap();
            Ok(SigningKey::from_bytes(&seed))
        }
        ED25519_KEYPAIR_LEN => {
            let seed: [u8; SECRET_KEY_LENGTH] = decoded[..SECRET_KEY_LENGTH].try_into().unwrap();
            let pub_bytes: [u8; PUBLIC_KEY_LENGTH] =
                decoded[SECRET_KEY_LENGTH..].try_into().unwrap();
            let signing = SigningKey::from_bytes(&seed);
            if !constant_time_eq(signing.verifying_key().as_bytes(), &pub_bytes) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "64-byte ed25519 hex key public half does not match seed",
                    false,
                ));
            }
            Ok(signing)
        }
        other => Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("unexpected hex ed25519 key length {other} (want 32 or 64 bytes)"),
            false,
        )),
    }
}

/// Formats `SignerIdentity` entries back to canonical OpenSSH `allowed_signers` lines:
/// `<principal> [<opt1,opt2,...>] <pubkey>\n`, preserving `role`, `revoked`, `namespaces`,
/// `valid-after`, and `valid-before` options cleanly (matches `cmd/oath/helpers.go`).
pub fn format_allowed_signers_lines(signers: &[SignerIdentity]) -> Vec<u8> {
    let mut out = String::new();
    for s in signers {
        let principal = s.principal.trim();
        let pub_key = s.public_key.trim();
        if principal.is_empty() || pub_key.is_empty() {
            continue;
        }
        let mut opts = Vec::new();
        let role = s.role.trim();
        if !role.is_empty() {
            opts.push(format!("role={role}"));
        }
        if s.revoked {
            opts.push("revoked".to_string());
        }
        if !s.namespaces.is_empty() {
            opts.push(format!("namespaces=\"{}\"", s.namespaces.join(",")));
        }
        if let Some(va) = &s.valid_after {
            opts.push(format!(
                "valid-after=\"{}\"",
                va.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ));
        }
        if let Some(vb) = &s.valid_before {
            opts.push(format!(
                "valid-before=\"{}\"",
                vb.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ));
        }
        out.push_str(principal);
        if !opts.is_empty() {
            out.push(' ');
            out.push_str(&opts.join(","));
        }
        out.push(' ');
        out.push_str(pub_key);
        out.push('\n');
    }
    out.into_bytes()
}

pub(crate) fn write_ssh_uint32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn write_ssh_string(b: &mut Vec<u8>, data: &[u8]) {
    write_ssh_uint32(b, data.len() as u32);
    b.extend_from_slice(data);
}

pub(crate) struct SshReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SshReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub(crate) fn read_raw(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.remaining() < n {
            return Err(format!("unexpected EOF reading {n} bytes"));
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    pub(crate) fn read_uint32(&mut self) -> Result<u32, String> {
        let b = self.read_raw(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn read_string(&mut self) -> Result<&'a [u8], String> {
        let n = self.read_uint32()? as usize;
        if n > self.remaining() {
            return Err(format!(
                "string length {n} exceeds remaining {} bytes",
                self.remaining()
            ));
        }
        self.read_raw(n)
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Strictly decodes a single PEM block with no headers and no trailing non-whitespace data.
pub(crate) fn decode_single_pem_block(input: &[u8]) -> Result<(String, Vec<u8>), OathError> {
    let text = std::str::from_utf8(input).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid UTF-8 in PEM block",
            false,
        )
    })?;
    let trimmed = text.trim();
    let rest = trimmed.strip_prefix("-----BEGIN ").ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid PEM encoding: missing BEGIN boundary",
            false,
        )
    })?;
    let (label, after_begin) = rest.split_once("-----").ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid PEM encoding: malformed BEGIN boundary",
            false,
        )
    })?;
    if label.is_empty() || label.contains(['\r', '\n']) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid PEM block label",
            false,
        ));
    }
    let after_begin = after_begin
        .strip_prefix("\r\n")
        .or_else(|| after_begin.strip_prefix('\n'))
        .ok_or_else(|| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "invalid PEM encoding: missing newline after BEGIN boundary",
                false,
            )
        })?;

    let end_marker = format!("-----END {label}-----");
    let (body, trailing) = after_begin.split_once(&end_marker).ok_or_else(|| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "invalid PEM encoding: missing matching END boundary",
            false,
        )
    })?;
    if !trailing.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "trailing data after PEM block",
            false,
        ));
    }

    let mut b64_compact = String::with_capacity(body.len());
    for line in body.lines() {
        let l = line.trim_end_matches('\r');
        if l.is_empty() {
            continue;
        }
        if l.contains(':') {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "unexpected PEM headers in block",
                false,
            ));
        }
        b64_compact.push_str(l.trim());
    }
    let bytes = BASE64_STD.decode(&b64_compact).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid base64 in PEM block: {e}"),
            false,
        )
    })?;
    Ok((label.to_string(), bytes))
}

/// Encodes a DER/binary blob as PEM with 64-char base64 lines (byte-identical to Go `encoding/pem`).
#[cfg(feature = "signing")]
pub(crate) fn encode_pem_block(label: &str, data: &[u8]) -> Vec<u8> {
    let b64 = BASE64_STD.encode(data);
    let mut out = String::with_capacity(b64.len() + 64 + label.len() * 2);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out.into_bytes()
}
