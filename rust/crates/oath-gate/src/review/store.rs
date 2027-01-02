//! Protected assignment store with atomic temp-file + fsync + rename persistence
//! and cross-process file locking (R04, R37-R42).

use chrono::{DateTime, Datelike, Timelike, Utc};
use oath_core::jcs::canonical_json_and_sha256;
use oath_core::types::{
    AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState, GateStatus, OathError,
    REASON_ASSIGNMENT_ADVANCED, REASON_ASSIGNMENT_INVALID, REASON_AUTHORITATIVE_CONFLICT,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA,
};
use oath_evidence::dsse::decode_strict_json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use tempfile::NamedTempFile;

const STORE_SCHEMA_VERSION: &str = "oath.review-store/v1";

/// Strict human role allowlist for protected assignment approvals and lifecycle
/// transitions (P0-13).
pub const ALLOWED_HUMAN_ROLES: &[&str] = &["maintainer", "publisher", "owner", "reviewer", "security"];

/// Returns true iff `role` (trimmed, lowercased) is in `ALLOWED_HUMAN_ROLES`.
pub fn is_allowed_human_role(role: &str) -> bool {
    let norm = role.trim().to_ascii_lowercase();
    ALLOWED_HUMAN_ROLES.contains(&norm.as_str())
}

/// Returns Go's zero `time.Time{}` (`0001-01-01T00:00:00Z`) in UTC.
pub(crate) fn go_zero_time() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(-62_135_596_800, 0).expect("valid go zero timestamp")
}

/// Returns true iff `ts` equals Go's zero `time.Time{}`.
pub(crate) fn is_zero_time(ts: DateTime<Utc>) -> bool {
    ts.year() == 1
        && ts.month() == 1
        && ts.day() == 1
        && ts.hour() == 0
        && ts.minute() == 0
        && ts.second() == 0
        && ts.nanosecond() == 0
}

/// Returns `Utc::now()` when `now` is Go's zero time so expiry checks are never skipped (P1-12).
pub(crate) fn effective_now(now: DateTime<Utc>) -> DateTime<Utc> {
    if is_zero_time(now) {
        Utc::now()
    } else {
        now
    }
}

/// Returns an unambiguous canonical string key for an `AssignmentKey`.
pub fn key_string(k: &AssignmentKey) -> String {
    serde_json::to_string(&[&k.provider, &k.project_id, &k.target_ref, &k.change_id])
        .expect("serialize string array")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedEvent {
    event_id: String,
    digest: String,
    record: AssignmentRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedStore {
    #[serde(default)]
    schema_version: String,
    #[serde(default)]
    history: BTreeMap<String, Vec<AssignmentRecord>>,
    #[serde(default)]
    events: Vec<PersistedEvent>,
}

#[derive(Debug, Clone)]
struct EventEntry {
    digest: String,
    record: AssignmentRecord,
}

struct StoreState {
    history: BTreeMap<String, Vec<AssignmentRecord>>,
    events: HashMap<String, EventEntry>,
}

/// Thread-safe assignment store with optional durable JSON file persistence using
/// atomic temp-file + fsync + rename performed off the read lock (R39, R41, R42).
pub struct Store {
    path: Option<PathBuf>,
    write_mu: Mutex<()>,
    state: RwLock<StoreState>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("path", &self.path).finish()
    }
}

impl Store {
    /// Opens or initializes an assignment store. When `path` is `None`, the store
    /// operates purely in memory.
    pub fn open(path: Option<impl AsRef<Path>>) -> Result<Self, OathError> {
        let Some(p) = path else {
            return Ok(Self::in_memory());
        };
        let path_buf = p.as_ref().to_path_buf();
        if path_buf.as_os_str().is_empty() {
            return Ok(Self::in_memory());
        }
        let mut history = BTreeMap::new();
        let mut events = HashMap::new();

        match fs::read(&path_buf) {
            Ok(data) => {
                if !data.iter().all(|b| b.is_ascii_whitespace()) {
                    let ps: PersistedStore = decode_strict_json(&data)?;
                    if !ps.schema_version.is_empty() && ps.schema_version != STORE_SCHEMA_VERSION {
                        return Err(OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!(
                                "unsupported review store schema version {:?}",
                                ps.schema_version
                            ),
                            false,
                        ));
                    }
                    history = ps.history;
                    for ev in ps.events {
                        events.insert(
                            ev.event_id,
                            EventEntry {
                                digest: ev.digest,
                                record: ev.record,
                            },
                        );
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("read review store {:?}: {e}", path_buf),
                    true,
                ));
            }
        }

        Ok(Self {
            path: Some(path_buf),
            write_mu: Mutex::new(()),
            state: RwLock::new(StoreState { history, events }),
        })
    }

    /// Creates a purely in-memory assignment store.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            write_mu: Mutex::new(()),
            state: RwLock::new(StoreState {
                history: BTreeMap::new(),
                events: HashMap::new(),
            }),
        }
    }

    /// Durably persists a new assignment revision following R39 and R41:
    /// - Supports both two-step (pending -> approved referencing predecessor) and
    ///   atomic (approved directly as initial revision) flows.
    /// - Replaying the same `event_id` with identical content returns the recorded
    ///   outcome idempotently.
    /// - Reusing an `event_id` with conflicting content is rejected.
    /// - Conditional revision check prevents delayed older events from overwriting
    ///   newer revisions.
    /// - Lifecycle transitions (`withdrawn`, `superseded`, `returned_to_parent`) require
    ///   authorization proof and never resurrect earlier approvals.
    pub fn record_event(&self, rec: AssignmentRecord) -> Result<AssignmentRecord, OathError> {
        validate_base_record(&rec)?;
        let rec_digest = canonical_record_digest(&rec).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("canonicalize assignment record: {e}"),
                false,
            )
        })?;
        let key_str = key_string(&rec.key);

        let _write_guard = self.write_mu.lock().unwrap_or_else(|e| e.into_inner());

        // Acquire cross-process flock and reload-merge-persist when backed by a file (P1-11).
        let _file_lock = if let Some(ref path) = self.path {
            let lock_path = lock_path_for(path);
            let guard = FileLockGuard::acquire(&lock_path).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("acquire review store lock: {e}"),
                    true,
                )
            })?;
            self.reload_locked(path).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("reload review store: {e}"),
                    true,
                )
            })?;
            Some(guard)
        } else {
            None
        };

        // Snapshot current state under read lock; release before any disk I/O.
        let latest = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = st.events.get(&rec.event_id) {
                if existing.digest == rec_digest {
                    return Ok(existing.record.clone());
                }
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!("conflicting reuse of event_id {:?}", rec.event_id),
                    false,
                ));
            }
            st.history.get(&key_str).and_then(|h| h.last().cloned())
        };

        // Conditional revision & predecessor verification.
        if let Some(latest) = latest {
            if rec.revision.0 <= latest.revision.0 {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_ASSIGNMENT_ADVANCED,
                    format!(
                        "revision {} cannot overwrite newer revision {}",
                        rec.revision.0, latest.revision.0
                    ),
                    false,
                ));
            }
            let Some(pred) = rec.predecessor_revision else {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_ASSIGNMENT_ADVANCED,
                    format!(
                        "revision {} must reference predecessor revision {}",
                        rec.revision.0, latest.revision.0
                    ),
                    false,
                ));
            };
            if pred.0 != latest.revision.0 {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_ASSIGNMENT_ADVANCED,
                    format!(
                        "predecessor revision {} does not match current revision {}",
                        pred.0, latest.revision.0
                    ),
                    false,
                ));
            }
        } else if let Some(pred) = rec.predecessor_revision {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_ASSIGNMENT_ADVANCED,
                format!(
                    "initial revision {} must not reference unknown predecessor {}",
                    rec.revision.0, pred.0
                ),
                false,
            ));
        }

        validate_state_requirements(&rec)?;

        // Build copy of state for atomic off-lock persistence.
        let (mut next_history, mut next_events) = {
            let st = self.state.read().unwrap_or_else(|e| e.into_inner());
            (st.history.clone(), st.events.clone())
        };
        next_history
            .entry(key_str)
            .or_default()
            .push(rec.clone());
        next_events.insert(
            rec.event_id.clone(),
            EventEntry {
                digest: rec_digest,
                record: rec.clone(),
            },
        );

        if let Some(ref path) = self.path {
            persist_store(path, &next_history, &next_events).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("persist assignment store: {e}"),
                    true,
                )
            })?;
        }

        {
            let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
            st.history = next_history;
            st.events = next_events;
        }

        Ok(rec)
    }

    /// Returns the current highest-revision record for `key`, if registered.
    pub fn latest(&self, key: &AssignmentKey) -> Option<AssignmentRecord> {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.history.get(&key_string(key))?.last().cloned()
    }

    /// Returns a cloned slice of all recorded revisions for `key` in order.
    pub fn history(&self, key: &AssignmentKey) -> Vec<AssignmentRecord> {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.history.get(&key_string(key)).cloned().unwrap_or_default()
    }

    /// Returns the recorded assignment for `event_id`, if present.
    pub fn lookup_by_event_id(&self, event_id: &str) -> Option<AssignmentRecord> {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.events.get(event_id).map(|e| e.record.clone())
    }

    /// Captures an authoritative snapshot of the latest revisions for the specified
    /// keys (or all registered keys when `keys` is empty).
    pub fn snapshot(&self, snapshot_id: impl Into<String>, keys: &[AssignmentKey]) -> AssignmentSnapshot {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut assignments = Vec::new();
        if keys.is_empty() {
            for hist in st.history.values() {
                if let Some(last) = hist.last() {
                    assignments.push(last.clone());
                }
            }
        } else {
            for key in keys {
                if let Some(last) = st.history.get(&key_string(key)).and_then(|h| h.last()) {
                    assignments.push(last.clone());
                }
            }
        }
        let absent = assignments.is_empty();
        AssignmentSnapshot {
            snapshot_id: snapshot_id.into(),
            authoritative_lookup: true,
            authoritative_absent: absent,
            assignments: if absent { None } else { Some(assignments) },
        }
    }

    fn reload_locked(&self, path: &Path) -> Result<(), String> {
        let data = match fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        if data.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }
        let ps: PersistedStore = decode_strict_json(&data).map_err(|e| e.to_string())?;
        if !ps.schema_version.is_empty() && ps.schema_version != STORE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported review store schema version {:?}",
                ps.schema_version
            ));
        }
        let mut events = HashMap::with_capacity(ps.events.len());
        for ev in ps.events {
            events.insert(
                ev.event_id,
                EventEntry {
                    digest: ev.digest,
                    record: ev.record,
                },
            );
        }
        let mut st = self.state.write().unwrap_or_else(|e| e.into_inner());
        st.history = ps.history;
        st.events = events;
        Ok(())
    }
}

fn validate_base_record(rec: &AssignmentRecord) -> Result<(), OathError> {
    if rec.key.provider.is_empty()
        || rec.key.project_id.is_empty()
        || rec.key.target_ref.is_empty()
        || rec.key.change_id.is_empty()
    {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ASSIGNMENT_INVALID,
            "assignment key fields must be non-empty",
            false,
        ));
    }
    if rec.event_id.is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ASSIGNMENT_INVALID,
            "event_id must be non-empty",
            false,
        ));
    }
    if rec.actor.is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ASSIGNMENT_INVALID,
            "actor must be non-empty",
            false,
        ));
    }
    if rec.parent_spec_digest.is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ASSIGNMENT_INVALID,
            "parent_spec_digest must be non-empty",
            false,
        ));
    }
    if rec.revision.0 == 0 {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ASSIGNMENT_INVALID,
            "revision must be >= 1",
            false,
        ));
    }
    match rec.state {
        AssignmentState::Pending
        | AssignmentState::Approved
        | AssignmentState::Withdrawn
        | AssignmentState::Superseded
        | AssignmentState::ReturnedToParent => Ok(()),
        other => Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ASSIGNMENT_INVALID,
            format!("unsupported assignment state {other:?}"),
            false,
        )),
    }
}

fn validate_state_requirements(rec: &AssignmentRecord) -> Result<(), OathError> {
    match rec.state {
        AssignmentState::Pending => {
            if rec.proposal_digest.is_empty() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_ASSIGNMENT_INVALID,
                    "pending assignment requires proposal_digest",
                    false,
                ));
            }
            Ok(())
        }
        AssignmentState::Approved => {
            if !is_allowed_human_role(&rec.actor_role) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSIGNMENT_INVALID,
                    format!(
                        "actor_role {:?} is not in authorized human role allowlist",
                        rec.actor_role
                    ),
                    false,
                ));
            }
            if rec.proposal_digest.is_empty() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_ASSIGNMENT_INVALID,
                    "approved assignment requires proposal_digest",
                    false,
                ));
            }
            if rec.canonical_delta_digest.is_empty() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_ASSIGNMENT_INVALID,
                    "approved assignment requires canonical_delta_digest",
                    false,
                ));
            }
            if rec.rendered_revision_hash.is_empty() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_ASSIGNMENT_INVALID,
                    "approved assignment requires rendered_revision_hash",
                    false,
                ));
            }
            if rec.effective_spec_digest.is_empty() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_ASSIGNMENT_INVALID,
                    "approved assignment requires effective_spec_digest",
                    false,
                ));
            }
            if rec.authorization_proof.is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSIGNMENT_INVALID,
                    "approved assignment requires authorization_proof",
                    false,
                ));
            }
            Ok(())
        }
        AssignmentState::Withdrawn
        | AssignmentState::Superseded
        | AssignmentState::ReturnedToParent => {
            if !is_allowed_human_role(&rec.actor_role) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSIGNMENT_INVALID,
                    format!(
                        "actor_role {:?} is not in authorized human role allowlist",
                        rec.actor_role
                    ),
                    false,
                ));
            }
            if rec.authorization_proof.is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSIGNMENT_INVALID,
                    format!("{:?} transition requires authorization_proof", rec.state),
                    false,
                ));
            }
            Ok(())
        }
        other => Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ASSIGNMENT_INVALID,
            format!("invalid state {other:?}"),
            false,
        )),
    }
}

fn canonical_record_digest(rec: &AssignmentRecord) -> Result<String, OathError> {
    // Exclude transient delivery timestamp recorded_at so retried deliveries with
    // updated timestamps remain cleanly idempotent (P1-15), and hash using RFC 8785 JCS.
    let mut norm = rec.clone();
    norm.recorded_at = go_zero_time();
    norm.expires_at = norm.expires_at.map(|t| t.to_utc());
    let (_, digest) = canonical_json_and_sha256(&norm)?;
    Ok(digest)
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".lock");
    PathBuf::from(s)
}

struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    fn acquire(lock_path: &Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(lock_path)?;
        file.lock()?;
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn persist_store(
    path: &Path,
    history: &BTreeMap<String, Vec<AssignmentRecord>>,
    events: &HashMap<String, EventEntry>,
) -> Result<(), String> {
    let mut ev_ids: Vec<&String> = events.keys().collect();
    ev_ids.sort();
    let persisted_events: Vec<PersistedEvent> = ev_ids
        .into_iter()
        .map(|id| {
            let ev = &events[id];
            PersistedEvent {
                event_id: id.clone(),
                digest: ev.digest.clone(),
                record: ev.record.clone(),
            }
        })
        .collect();
    let ps = PersistedStore {
        schema_version: STORE_SCHEMA_VERSION.to_string(),
        history: history.clone(),
        events: persisted_events,
    };
    let data = serde_json::to_vec_pretty(&ps).map_err(|e| e.to_string())?;
    write_file_atomic(path, &data, 0o600).map_err(|e| e.to_string())
}

fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), std::io::Error> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(dir)?;
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    tmp.persist(path).map_err(|e| e.error)?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}
