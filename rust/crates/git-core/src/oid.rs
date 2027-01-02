use crate::error::GitError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Supported Git object hash formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashKind {
    Sha1,
    Sha256,
}

impl HashKind {
    #[cfg(feature = "gitoxide")]
    pub fn from_gix(kind: gix::hash::Kind) -> Self {
        match kind {
            gix::hash::Kind::Sha1 => HashKind::Sha1,
            gix::hash::Kind::Sha256 => HashKind::Sha256,
            _ => HashKind::Sha1,
        }
    }

    pub fn byte_len(self) -> usize {
        match self {
            HashKind::Sha1 => 20,
            HashKind::Sha256 => 32,
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            HashKind::Sha1 => 40,
            HashKind::Sha256 => 64,
        }
    }

    pub fn zero_hex(self) -> &'static str {
        match self {
            HashKind::Sha1 => "0000000000000000000000000000000000000000",
            HashKind::Sha256 => "0000000000000000000000000000000000000000000000000000000000000000",
        }
    }
}

/// Validated Git object identifier (SHA-1 or SHA-256).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid {
    kind: HashKind,
    /// Raw digest bytes; for SHA-1 only the first 20 bytes are used and the tail is zeroed.
    bytes: [u8; 32],
}

impl Oid {
    #[cfg(feature = "gitoxide")]
    pub fn from_gix(id: gix::ObjectId) -> Self {
        let kind = HashKind::from_gix(id.kind());
        let slice = id.as_bytes();
        let mut bytes = [0u8; 32];
        bytes[..slice.len()].copy_from_slice(slice);
        Self { kind, bytes }
    }

    #[cfg(feature = "gitoxide")]
    pub fn as_gix(&self) -> gix::ObjectId {
        gix::ObjectId::from_bytes_or_panic(&self.bytes[..self.kind.byte_len()])
    }

    pub fn hash_kind(&self) -> HashKind {
        self.kind
    }

    pub fn from_hex(s: &str) -> Result<Self, GitError> {
        let kind = match s.len() {
            40 => HashKind::Sha1,
            64 => HashKind::Sha256,
            _ => {
                return Err(GitError::InvalidOid(format!(
                    "expected 40- or 64-character hex OID, got {s:?}"
                )));
            }
        };
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GitError::InvalidOid(format!(
                "expected 40- or 64-character hex OID, got {s:?}"
            )));
        }
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(s, &mut bytes[..kind.byte_len()])
            .map_err(|e| GitError::InvalidOid(format!("{s:?}: {e}")))?;
        Ok(Self { kind, bytes })
    }

    pub fn from_hex_for_kind(s: &str, expected: HashKind) -> Result<Self, GitError> {
        let oid = Self::from_hex(s)?;
        if oid.hash_kind() != expected {
            return Err(GitError::InvalidOid(format!(
                "OID {s:?} has hash format {:?}, repository uses {:?}",
                oid.hash_kind(),
                expected
            )));
        }
        Ok(oid)
    }

    pub fn to_hex_string(&self) -> String {
        hex::encode(&self.bytes[..self.kind.byte_len()])
    }

    pub fn is_zero(&self) -> bool {
        self.bytes[..self.kind.byte_len()]
            .iter()
            .all(|&b| b == 0)
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({})", self.to_hex_string())
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex_string())
    }
}

/// Returns true iff `s` is a syntactically valid 40-char (SHA-1) or 64-char (SHA-256) hex OID.
pub fn is_valid_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
