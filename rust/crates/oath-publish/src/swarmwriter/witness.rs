//! Physically isolated witness quarantine store for Mode C swarmwriter (R63, SPEC §8).
//!
//! Parity with `internal/swarmwriter/witness.go`.

use super::{lock_file_exclusive, reject_direct_symlink, write_file_atomic, O_NOFOLLOW};
use chrono::{DateTime, Utc};
use oath_core::jcs::canonicalize_json;
use oath_core::{safe_reason_code, sanitize_peer_finding, DiagnosticFinding, IsolationTier};
use oath_evidence::dsse::decode_strict_json;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Schema version identifying the isolated witness quarantine store.
pub const SCHEMA_VERSION_WITNESS_STORE: &str = "oath.witness-store/v1";

/// Maximum witness store file size (16 MiB).
pub const MAX_WITNESS_STORE_BYTES: usize = 16 * 1024 * 1024;

/// Sanitized peer/auditor witness written completely outside the publication lock path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessRecord {
    pub witness_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub case_id: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error_enum: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spec_ref: String,
    #[serde(default)]
    pub origin_tier: IsolationTier,
    #[serde(default)]
    pub tainted: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<DiagnosticFinding>,
    #[serde(default = "Utc::now")]
    pub recorded_at: DateTime<Utc>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedWitnessStore {
    schema_version: String,
    witnesses: Vec<WitnessRecord>,
}

impl Default for PersistedWitnessStore {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION_WITNESS_STORE.to_string(),
            witnesses: Vec::new(),
        }
    }
}

/// Persists witness records under its own independent mutex and OS lock file,
/// completely decoupled from `Coordinator`'s publication mutex.
pub struct WitnessStore {
    path: PathBuf,
    lock_path: PathBuf,
    mu: Mutex<()>,
}

impl WitnessStore {
    /// Constructs an isolated `WitnessStore` backed by `path`.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, String> {
        let p = path.as_ref();
        if p.to_string_lossy().trim().is_empty() {
            return Err("swarmwriter: witness store path must not be empty".to_string());
        }
        Ok(Self {
            path: p.to_path_buf(),
            lock_path: PathBuf::from(format!("{}.lock", p.display())),
            mu: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Sanitizes and appends a witness record using ONLY the witness lock.
    pub fn append(&self, mut rec: WitnessRecord) -> Result<(), String> {
        if rec.witness_id.trim().is_empty() {
            return Err("swarmwriter: witness_id must not be empty".to_string());
        }
        if rec.hidden {
            rec.case_id.clear();
            rec.spec_ref.clear();
            if !rec.error_enum.is_empty() {
                rec.error_enum = safe_reason_code(&rec.error_enum).to_string();
            }
        }
        if let Some(f) = rec.finding.take() {
            rec.finding = Some(sanitize_peer_finding(&f, rec.hidden));
        }

        let _guard = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.lock_path)?;

        let mut st = self.load_unlocked()?;
        st.witnesses.push(rec);
        let raw = serde_json::to_vec(&st)
            .map_err(|e| format!("swarmwriter: marshal witness store: {e}"))?;
        let canon = canonicalize_json(&raw)
            .map_err(|e| format!("swarmwriter: canonicalize witness store: {e}"))?;
        write_file_atomic(&self.path, &canon, 0o600)
    }

    /// Returns all recorded witnesses using ONLY the witness lock.
    pub fn list(&self) -> Result<Vec<WitnessRecord>, String> {
        let _guard = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.lock_path)?;
        let st = self.load_unlocked()?;
        Ok(st.witnesses)
    }

    fn load_unlocked(&self) -> Result<PersistedWitnessStore, String> {
        reject_direct_symlink(&self.path, "witness store path")?;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&self.path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PersistedWitnessStore::default()),
            Err(e) => return Err(format!("swarmwriter: read witness store: {e}")),
        };
        let mut data = Vec::new();
        file.take((MAX_WITNESS_STORE_BYTES as u64) + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("swarmwriter: read witness store: {e}"))?;
        if data.len() > MAX_WITNESS_STORE_BYTES {
            return Err(format!(
                "swarmwriter: witness store exceeds {MAX_WITNESS_STORE_BYTES} byte cap"
            ));
        }
        if data.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(PersistedWitnessStore::default());
        }
        let st: PersistedWitnessStore = decode_strict_json(&data)
            .map_err(|e| format!("swarmwriter: decode witness store: {e}"))?;
        if st.schema_version != SCHEMA_VERSION_WITNESS_STORE {
            return Err(format!(
                "swarmwriter: unsupported witness store schema {:?}",
                st.schema_version
            ));
        }
        Ok(st)
    }
}
