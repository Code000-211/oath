use crate::error::GitError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Supported Git object hash formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashKind {
    Sha1,
    Sha256,
}

impl HashKind {
    pub fn from_gix(kind: gix::hash::Kind) -> Self {
        match kind {
            gix::hash::Kind::Sha1 => HashKind::Sha1,
            gix::hash::Kind::Sha256 => HashKind::Sha256,
            _ => HashKind::Sha1,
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
pub struct Oid(gix::ObjectId);

impl Oid {
    pub fn from_gix(id: gix::ObjectId) -> Self {
        Self(id)
    }

    pub fn as_gix(&self) -> gix::ObjectId {
        self.0
    }

    pub fn hash_kind(&self) -> HashKind {
        HashKind::from_gix(self.0.kind())
    }

    pub fn from_hex(s: &str) -> Result<Self, GitError> {
        if !is_valid_hex_oid(s) {
            return Err(GitError::InvalidOid(format!(
                "expected 40- or 64-character hex OID, got {s:?}"
            )));
        }
        let lower = s.to_ascii_lowercase();
        let parsed = gix::ObjectId::from_hex(lower.as_bytes())
            .map_err(|e| GitError::InvalidOid(format!("{s:?}: {e}")))?;
        Ok(Self(parsed))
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
        self.0.to_hex().to_string()
    }

    pub fn is_zero(&self) -> bool {
        self.0.is_null()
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
