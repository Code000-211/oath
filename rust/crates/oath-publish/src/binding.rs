//! Write-once eligible admission receipt binding, R43 append-only blocked
//! `GateEvaluation` journal with O(1) backward tail validation, 64 MiB projected
//! size guard, and 2-phase one-use waiver reservation (R42, R43, R47-R52).
//!
//! Parity with `internal/publish/binding.go` (including commits `f48a83a`, `118301c`, `6b539f4`).

use chrono::{DateTime, Utc};
use oath_core::jcs::canonical_json_and_sha256;
use oath_core::{
    AdmissionReceipt, GateEvaluation, GateStatus, OathError, ReceiptBindingKey,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_POLICY_VIOLATION, REASON_RECEIPT_ALREADY_BOUND,
    REASON_WAIVER_ALREADY_CONSUMED, REASON_WAIVER_INVALID,
};
use oath_evidence::{decode_strict_json, sanitize_gate_evaluation, validate_admission_receipt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, RwLock};
use tempfile::NamedTempFile;

#[cfg(unix)]
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};

pub const BINDING_STORE_SCHEMA_VERSION: &str = "oath.binding-store/v1";
pub const MAX_BINDING_STORE_FILE_BYTES: u64 = 64 << 20; // 64 MiB
pub const INITIAL_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES: u64 = 4 << 10; // 4 KiB
pub const MAX_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES: u64 = 64 << 10; // 64 KiB

#[cfg(target_os = "linux")]
const LINUX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(unix, not(target_os = "linux")))]
const LINUX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "linux")]
const LINUX_ELOOP: i32 = 40;
#[cfg(all(unix, not(target_os = "linux")))]
const LINUX_ELOOP: i32 = 62;

/// Test-only atomic counters to verify O(1) read behavior without altering
/// production persistence semantics.
#[cfg(test)]
mod read_hooks {
    use std::cell::Cell;

    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
        static MAIN_READS: Cell<u64> = const { Cell::new(0) };
        static JOURNAL_READS: Cell<u64> = const { Cell::new(0) };
        static TAIL_READ_BYTES: Cell<u64> = const { Cell::new(0) };
    }

    pub fn reset_and_enable() {
        MAIN_READS.with(|c| c.set(0));
        JOURNAL_READS.with(|c| c.set(0));
        TAIL_READ_BYTES.with(|c| c.set(0));
        ENABLED.with(|c| c.set(true));
    }

    pub fn disable() {
        ENABLED.with(|c| c.set(false));
    }

    pub fn record_main_read() {
        if ENABLED.with(Cell::get) {
            MAIN_READS.with(|c| c.set(c.get() + 1));
        }
    }

    pub fn record_journal_read() {
        if ENABLED.with(Cell::get) {
            JOURNAL_READS.with(|c| c.set(c.get() + 1));
        }
    }

    pub fn record_tail_read_bytes(n: u64) {
        if ENABLED.with(Cell::get) {
            TAIL_READ_BYTES.with(|c| c.set(c.get() + n));
        }
    }

    pub fn snapshot() -> (u64, u64, u64) {
        (
            MAIN_READS.with(Cell::get),
            JOURNAL_READS.with(Cell::get),
            TAIL_READ_BYTES.with(Cell::get),
        )
    }
}

#[cfg(not(test))]
mod read_hooks {
    #[inline]
    pub fn record_main_read() {}
    #[inline]
    pub fn record_journal_read() {}
    #[inline]
    pub fn record_tail_read_bytes(_n: u64) {}
}

/// Returns an unambiguous canonical string key for a [`ReceiptBindingKey`].
pub fn binding_key_string(key: &ReceiptBindingKey) -> String {
    serde_json::to_string(&[
        &key.project_id,
        &key.target_ref,
        &key.base_commit,
        &key.candidate_commit,
    ])
    .expect("serializing Vec<&str> to JSON cannot fail")
}

/// Returns the path to the O(1) append-only NDJSON sidecar journal storing
/// durable R43 [`GateEvaluation`] history for `store_path`.
pub fn evaluation_journal_path(store_path: &Path) -> PathBuf {
    let mut os = store_path.as_os_str().to_os_string();
    os.push(".evals.jsonl");
    PathBuf::from(os)
}

fn lock_file_path(store_path: &Path) -> PathBuf {
    let mut os = store_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Holds the write-once eligible receipt binding for `(project, ref, B, C)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRecord {
    pub key: ReceiptBindingKey,
    pub receipt_digest: String,
    pub receipt: AdmissionReceipt,
    pub bound_at: DateTime<Utc>,
}

/// Records an exclusive in-flight reservation of a one-use waiver tied to a
/// specific bound `(project, ref, B, C, receipt_digest)` transition before final
/// consumption upon confirmed publication (R47, R50).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverReservation {
    pub binding_key: String,
    pub receipt_digest: String,
    pub reserved_at: DateTime<Utc>,
}

/// Records which bound transition durably consumed a one-use waiver.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedWaiverRecord {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub binding_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub receipt_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedBindingStore {
    #[serde(default)]
    schema_version: String,
    #[serde(default)]
    bindings: BTreeMap<String, BindingRecord>,
    #[serde(default)]
    evaluations: BTreeMap<String, Vec<GateEvaluation>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reserved_waivers: BTreeMap<String, WaiverReservation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    consumed_waivers: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    consumed_waiver_meta: BTreeMap<String, ConsumedWaiverRecord>,
}

#[derive(Debug, Default)]
struct StoreState {
    bindings: BTreeMap<String, BindingRecord>,
    legacy_evaluations: BTreeMap<String, Vec<GateEvaluation>>,
    evaluations: BTreeMap<String, Vec<GateEvaluation>>,
    reserved_waivers: BTreeMap<String, WaiverReservation>,
    consumed_waivers: BTreeMap<String, bool>,
    consumed_waiver_meta: BTreeMap<String, ConsumedWaiverRecord>,
}

/// Thread-safe, cross-process-locked, optionally durable JSON store for
/// write-once eligible publication bindings, append-only intermediate gate
/// evaluations (`.evals.jsonl`), and 2-phase reserved/consumed one-use waivers.
/// All disk I/O runs off the read lock.
pub struct BindingStore {
    path: Option<PathBuf>,
    write_mu: Mutex<()>,
    state: RwLock<StoreState>,
}

impl BindingStore {
    /// Opens or initializes a [`BindingStore`]. Passing `None` runs purely in memory.
    pub fn new(path: Option<PathBuf>) -> Result<Self, OathError> {
        let store = Self {
            path,
            write_mu: Mutex::new(()),
            state: RwLock::new(StoreState::default()),
        };
        if store.path.is_some() {
            store.reload_main_locked()?;
        }
        Ok(store)
    }

    /// Creates an in-memory [`BindingStore`].
    pub fn in_memory() -> Self {
        Self {
            path: None,
            write_mu: Mutex::new(()),
            state: RwLock::new(StoreState::default()),
        }
    }

    /// Opens or initializes a durable [`BindingStore`] at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, OathError> {
        let p = path.as_ref();
        if p.as_os_str().is_empty() {
            return Ok(Self::in_memory());
        }
        Self::new(Some(p.to_path_buf()))
    }

    /// Returns the backing file path, if durable.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Reloads ONLY the compact main `binding-store.json` plus an O(1)
    /// symlink/size check on `.evals.jsonl`, avoiding O(N) full-journal parsing
    /// on hot paths that never inspect evaluation history.
    fn reload_main_locked(&self) -> Result<(), OathError> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let mut bindings = BTreeMap::new();
        let mut legacy_evals = BTreeMap::new();
        let mut reserved = BTreeMap::new();
        let mut consumed = BTreeMap::new();
        let mut consumed_meta = BTreeMap::new();

        match read_regular_no_follow(path, MAX_BINDING_STORE_FILE_BYTES)? {
            None => {}
            Some(data) => {
                read_hooks::record_main_read();
                if data.iter().any(|b| !b.is_ascii_whitespace()) {
                    let ps: PersistedBindingStore = decode_strict_json(&data)?;
                    if !ps.schema_version.is_empty()
                        && ps.schema_version != BINDING_STORE_SCHEMA_VERSION
                    {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!(
                                "unsupported binding store schema version {:?}",
                                ps.schema_version
                            ),
                            false,
                        ));
                    }
                    bindings = ps.bindings;
                    for (k, evs) in ps.evaluations {
                        for ev in &evs {
                            if ev.status == GateStatus::Eligible || ev.status == GateStatus::Landed
                            {
                                return Err(OathError::gate(
                                    GateStatus::PolicyViolation,
                                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                    format!(
                                        "binding store {:?} contains invalid {:?} status in evaluations",
                                        path, ev.status
                                    ),
                                    false,
                                ));
                            }
                        }
                        legacy_evals.insert(k, evs);
                    }
                    for (wid, resv) in ps.reserved_waivers {
                        if !wid.is_empty()
                            && !resv.binding_key.is_empty()
                            && !resv.receipt_digest.is_empty()
                        {
                            reserved.insert(wid, resv);
                        }
                    }
                    for (wid, used) in ps.consumed_waivers {
                        if used && !wid.is_empty() {
                            consumed.insert(wid.clone(), true);
                            reserved.remove(&wid);
                        }
                    }
                    for (wid, meta) in ps.consumed_waiver_meta {
                        if !wid.is_empty() {
                            consumed_meta.insert(wid.clone(), meta);
                            consumed.insert(wid.clone(), true);
                            reserved.remove(&wid);
                        }
                    }
                }
            }
        }

        validate_evaluation_journal_meta(path)?;

        let mut st = self.state.write().expect("binding store state lock");
        st.bindings = bindings;
        st.legacy_evaluations = legacy_evals;
        st.reserved_waivers = reserved;
        st.consumed_waivers = consumed;
        st.consumed_waiver_meta = consumed_meta;
        Ok(())
    }

    fn reload_with_journal_locked(&self) -> Result<(), OathError> {
        self.reload_main_locked()?;
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let (journal_evals, _has_journal) = read_evaluation_journal(path)?;
        let mut st = self.state.write().expect("binding store state lock");
        st.evaluations = merge_evaluation_maps(&st.legacy_evaluations, &journal_evals);
        Ok(())
    }

    fn refresh_main_for_read(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let _w = self.write_mu.lock().expect("binding store write lock");
        let Ok(_flock) = acquire_file_lock(&lock_file_path(path), false) else {
            return;
        };
        let _ = self.reload_main_locked();
    }

    fn refresh_with_journal_for_read(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let _w = self.write_mu.lock().expect("binding store write lock");
        let Ok(_flock) = acquire_file_lock(&lock_file_path(path), false) else {
            let mut st = self.state.write().expect("binding store state lock");
            st.evaluations.clear();
            return;
        };
        if self.reload_with_journal_locked().is_err() {
            let mut st = self.state.write().expect("binding store state lock");
            st.evaluations.clear();
        }
    }

    /// Strictly conditional write-once create for `(project, ref, B, C)`.
    /// Re-binding the exact same `receipt_digest` returns `created = false`.
    /// Re-binding a different `receipt_digest` fails with `REASON_RECEIPT_ALREADY_BOUND`.
    pub fn bind_eligible(
        &self,
        key: &ReceiptBindingKey,
        rec_input: &AdmissionReceipt,
        receipt_digest: &str,
    ) -> Result<(BindingRecord, bool), OathError> {
        validate_binding_key_and_receipt(key, rec_input, receipt_digest)?;
        let k_str = binding_key_string(key);

        let _w = self.write_mu.lock().expect("binding store write lock");
        let _flock = if let Some(path) = self.path.as_deref() {
            let guard = acquire_file_lock(&lock_file_path(path), true)?;
            self.reload_main_locked()?;
            Some(guard)
        } else {
            None
        };

        let (next_bindings, next_evals, next_reserved, next_consumed, next_meta, rec) = {
            let st = self.state.read().expect("binding store state lock");
            if let Some(existing) = st.bindings.get(&k_str) {
                if existing.receipt_digest == receipt_digest {
                    return Ok((existing.clone(), false));
                }
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_RECEIPT_ALREADY_BOUND,
                    format!(
                        "slot already bound to digest {:?}, rejecting {:?}",
                        existing.receipt_digest, receipt_digest
                    ),
                    false,
                ));
            }
            let mut next_bindings = st.bindings.clone();
            let rec = BindingRecord {
                key: key.clone(),
                receipt_digest: receipt_digest.to_string(),
                receipt: rec_input.clone(),
                bound_at: Utc::now(),
            };
            next_bindings.insert(k_str, rec.clone());
            (
                next_bindings,
                st.legacy_evaluations.clone(),
                st.reserved_waivers.clone(),
                st.consumed_waivers.clone(),
                st.consumed_waiver_meta.clone(),
                rec,
            )
        };

        if let Some(path) = self.path.as_deref() {
            persist_binding_store(
                path,
                &next_bindings,
                &next_evals,
                &next_reserved,
                &next_consumed,
                &next_meta,
            )?;
        }

        {
            let mut st = self.state.write().expect("binding store state lock");
            st.bindings = next_bindings;
        }
        Ok((rec, true))
    }

    /// Phase 1 of the unified 2-phase one-use waiver lifecycle (R47, R50):
    /// under cross-process flock, creates the write-once eligible binding AND
    /// exclusively reserves every waiver in `waiver_ids` for `(key, receipt_digest)`
    /// without marking them consumed until publication succeeds.
    pub fn reserve_binding_and_waivers(
        &self,
        key: &ReceiptBindingKey,
        rec_input: &AdmissionReceipt,
        receipt_digest: &str,
        waiver_ids: &[String],
    ) -> Result<(BindingRecord, bool), OathError> {
        validate_binding_key_and_receipt(key, rec_input, receipt_digest)?;
        let cleaned_waivers = normalize_waiver_ids(waiver_ids)?;
        let k_str = binding_key_string(key);

        let _w = self.write_mu.lock().expect("binding store write lock");
        let _flock = if let Some(path) = self.path.as_deref() {
            let guard = acquire_file_lock(&lock_file_path(path), true)?;
            self.reload_main_locked()?;
            Some(guard)
        } else {
            None
        };

        let now = Utc::now();
        let (
            next_bindings,
            next_evals,
            next_reserved,
            next_consumed,
            next_meta,
            out_rec,
            created,
            need_persist,
        ) = {
            let st = self.state.read().expect("binding store state lock");
            if let Some(existing) = st.bindings.get(&k_str) {
                if existing.receipt_digest != receipt_digest {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_RECEIPT_ALREADY_BOUND,
                        format!(
                            "slot already bound to digest {:?}, rejecting {:?}",
                            existing.receipt_digest, receipt_digest
                        ),
                        false,
                    ));
                }
                let mut need_persist = false;
                let mut next_reserved = st.reserved_waivers.clone();
                for wid in &cleaned_waivers {
                    if st.consumed_waivers.get(wid).copied().unwrap_or(false) {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_WAIVER_ALREADY_CONSUMED,
                            format!("one-use waiver {wid:?} has already been consumed"),
                            false,
                        ));
                    }
                    if let Some(resv) = st.reserved_waivers.get(wid) {
                        if resv.binding_key != k_str || resv.receipt_digest != receipt_digest {
                            return Err(OathError::gate(
                                GateStatus::PolicyViolation,
                                REASON_WAIVER_ALREADY_CONSUMED,
                                format!(
                                    "one-use waiver {wid:?} is exclusively reserved by another transition"
                                ),
                                false,
                            ));
                        }
                        continue;
                    }
                    next_reserved.insert(
                        wid.clone(),
                        WaiverReservation {
                            binding_key: k_str.clone(),
                            receipt_digest: receipt_digest.to_string(),
                            reserved_at: now,
                        },
                    );
                    need_persist = true;
                }
                (
                    st.bindings.clone(),
                    st.legacy_evaluations.clone(),
                    next_reserved,
                    st.consumed_waivers.clone(),
                    st.consumed_waiver_meta.clone(),
                    existing.clone(),
                    false,
                    need_persist,
                )
            } else {
                for wid in &cleaned_waivers {
                    if st.consumed_waivers.get(wid).copied().unwrap_or(false) {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_WAIVER_ALREADY_CONSUMED,
                            format!("one-use waiver {wid:?} has already been consumed"),
                            false,
                        ));
                    }
                    if let Some(resv) = st.reserved_waivers.get(wid)
                        && (resv.binding_key != k_str || resv.receipt_digest != receipt_digest)
                    {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_WAIVER_ALREADY_CONSUMED,
                            format!(
                                "one-use waiver {wid:?} is exclusively reserved by an in-flight transition"
                            ),
                            false,
                        ));
                    }
                }
                let mut next_bindings = st.bindings.clone();
                let rec = BindingRecord {
                    key: key.clone(),
                    receipt_digest: receipt_digest.to_string(),
                    receipt: rec_input.clone(),
                    bound_at: now,
                };
                next_bindings.insert(k_str.clone(), rec.clone());
                let mut next_reserved = st.reserved_waivers.clone();
                for wid in &cleaned_waivers {
                    next_reserved.insert(
                        wid.clone(),
                        WaiverReservation {
                            binding_key: k_str.clone(),
                            receipt_digest: receipt_digest.to_string(),
                            reserved_at: now,
                        },
                    );
                }
                (
                    next_bindings,
                    st.legacy_evaluations.clone(),
                    next_reserved,
                    st.consumed_waivers.clone(),
                    st.consumed_waiver_meta.clone(),
                    rec,
                    true,
                    true,
                )
            }
        };

        if need_persist {
            if let Some(path) = self.path.as_deref() {
                persist_binding_store(
                    path,
                    &next_bindings,
                    &next_evals,
                    &next_reserved,
                    &next_consumed,
                    &next_meta,
                )?;
            }
            let mut st = self.state.write().expect("binding store state lock");
            st.bindings = next_bindings;
            st.reserved_waivers = next_reserved;
        }
        Ok((out_rec, created))
    }

    /// Phase 2a of the unified 2-phase one-use waiver lifecycle (R47, R50):
    /// strictly after confirmed publication (or crash reconciliation confirming C
    /// landed), atomically moves `waiver_ids` from reserved to durably consumed.
    pub fn commit_waivers_consumed(
        &self,
        key: &ReceiptBindingKey,
        receipt_digest: &str,
        waiver_ids: &[String],
    ) -> Result<(), OathError> {
        let cleaned_waivers = normalize_waiver_ids(waiver_ids)?;
        if cleaned_waivers.is_empty() {
            return Ok(());
        }
        let k_str = binding_key_string(key);

        let _w = self.write_mu.lock().expect("binding store write lock");
        let _flock = if let Some(path) = self.path.as_deref() {
            let guard = acquire_file_lock(&lock_file_path(path), true)?;
            self.reload_main_locked()?;
            Some(guard)
        } else {
            None
        };

        let now = Utc::now();
        let (next_bindings, next_evals, next_reserved, next_consumed, next_meta, changed) = {
            let st = self.state.read().expect("binding store state lock");
            let mut next_reserved = st.reserved_waivers.clone();
            let mut next_consumed = st.consumed_waivers.clone();
            let mut next_meta = st.consumed_waiver_meta.clone();
            let mut changed = false;
            for wid in &cleaned_waivers {
                if let Some(resv) = next_reserved.get(wid) {
                    if resv.binding_key != k_str || resv.receipt_digest != receipt_digest {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_WAIVER_ALREADY_CONSUMED,
                            format!(
                                "cannot commit waiver {wid:?} reserved by a different transition"
                            ),
                            false,
                        ));
                    }
                    next_reserved.remove(wid);
                    changed = true;
                }
                if !next_consumed.get(wid).copied().unwrap_or(false) {
                    next_consumed.insert(wid.clone(), true);
                    next_meta.insert(
                        wid.clone(),
                        ConsumedWaiverRecord {
                            binding_key: k_str.clone(),
                            receipt_digest: receipt_digest.to_string(),
                            consumed_at: Some(now),
                        },
                    );
                    changed = true;
                } else if !next_meta.contains_key(wid) {
                    next_meta.insert(
                        wid.clone(),
                        ConsumedWaiverRecord {
                            binding_key: k_str.clone(),
                            receipt_digest: receipt_digest.to_string(),
                            consumed_at: Some(now),
                        },
                    );
                    changed = true;
                }
            }
            (
                st.bindings.clone(),
                st.legacy_evaluations.clone(),
                next_reserved,
                next_consumed,
                next_meta,
                changed,
            )
        };

        if !changed {
            return Ok(());
        }
        if let Some(path) = self.path.as_deref() {
            persist_binding_store(
                path,
                &next_bindings,
                &next_evals,
                &next_reserved,
                &next_consumed,
                &next_meta,
            )?;
        }
        let mut st = self.state.write().expect("binding store state lock");
        st.reserved_waivers = next_reserved;
        st.consumed_waivers = next_consumed;
        st.consumed_waiver_meta = next_meta;
        Ok(())
    }

    /// Phase 2b of the unified 2-phase waiver lifecycle: releases in-flight
    /// reservations owned by `(key, receipt_digest)` ONLY when the ref update has
    /// been proven NOT to have landed (never un-consumes an already-consumed waiver).
    pub fn release_waiver_reservations(
        &self,
        key: &ReceiptBindingKey,
        receipt_digest: &str,
        waiver_ids: &[String],
    ) -> Result<(), OathError> {
        let cleaned_waivers = normalize_waiver_ids(waiver_ids)?;
        if cleaned_waivers.is_empty() {
            return Ok(());
        }
        let k_str = binding_key_string(key);

        let _w = self.write_mu.lock().expect("binding store write lock");
        let _flock = if let Some(path) = self.path.as_deref() {
            let guard = acquire_file_lock(&lock_file_path(path), true)?;
            self.reload_main_locked()?;
            Some(guard)
        } else {
            None
        };

        let (next_bindings, next_evals, next_reserved, next_consumed, next_meta, changed) = {
            let st = self.state.read().expect("binding store state lock");
            let mut next_reserved = st.reserved_waivers.clone();
            let mut changed = false;
            for wid in &cleaned_waivers {
                if st.consumed_waivers.get(wid).copied().unwrap_or(false) {
                    continue;
                }
                if let Some(resv) = next_reserved.get(wid)
                    && resv.binding_key == k_str
                    && resv.receipt_digest == receipt_digest
                {
                    next_reserved.remove(wid);
                    changed = true;
                }
            }
            (
                st.bindings.clone(),
                st.legacy_evaluations.clone(),
                next_reserved,
                st.consumed_waivers.clone(),
                st.consumed_waiver_meta.clone(),
                changed,
            )
        };

        if !changed {
            return Ok(());
        }
        if let Some(path) = self.path.as_deref() {
            persist_binding_store(
                path,
                &next_bindings,
                &next_evals,
                &next_reserved,
                &next_consumed,
                &next_meta,
            )?;
        }
        let mut st = self.state.write().expect("binding store state lock");
        st.reserved_waivers = next_reserved;
        Ok(())
    }

    /// Executes both [`Self::reserve_binding_and_waivers`] and
    /// [`Self::commit_waivers_consumed`] sequentially for backward compatibility.
    pub fn bind_eligible_with_waivers(
        &self,
        key: &ReceiptBindingKey,
        rec_input: &AdmissionReceipt,
        receipt_digest: &str,
        waiver_ids: &[String],
    ) -> Result<(BindingRecord, bool), OathError> {
        let (rec, created) =
            self.reserve_binding_and_waivers(key, rec_input, receipt_digest, waiver_ids)?;
        self.commit_waivers_consumed(key, receipt_digest, waiver_ids)?;
        Ok((rec, created))
    }

    /// Returns the write-once eligible binding for `key`, if present.
    pub fn lookup_binding(&self, key: &ReceiptBindingKey) -> Option<BindingRecord> {
        self.refresh_main_for_read();
        let st = self.state.read().expect("binding store state lock");
        st.bindings.get(&binding_key_string(key)).cloned()
    }

    /// Appends an intermediate/blocked [`GateEvaluation`] to the durable O(1)
    /// `.evals.jsonl` sidecar journal without consuming the write-once eligible
    /// publication binding (R43, R52).
    pub fn record_evaluation(&self, eval: &GateEvaluation) -> Result<(), OathError> {
        if eval.status == GateStatus::Eligible || eval.status == GateStatus::Landed {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "eligible/landed decisions must use AdmissionReceipt and bind_eligible",
                false,
            ));
        }
        if eval.project_id.trim().is_empty()
            || eval.target_ref.trim().is_empty()
            || eval.base_commit.trim().is_empty()
            || eval.candidate_commit.trim().is_empty()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
                "evaluation transition identity (project, ref, base, candidate) must be non-empty",
                false,
            ));
        }
        let mut sanitized = sanitize_gate_evaluation(eval);
        if sanitized.eval_id.trim().is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(sanitized.project_id.as_bytes());
            hasher.update(b"|");
            hasher.update(sanitized.target_ref.as_bytes());
            hasher.update(b"|");
            hasher.update(sanitized.base_commit.as_bytes());
            hasher.update(b"|");
            hasher.update(sanitized.candidate_commit.as_bytes());
            hasher.update(b"|");
            hasher.update(sanitized.status.as_str().as_bytes());
            hasher.update(b"|");
            hasher.update(sanitized.reason_code.as_bytes());
            hasher.update(b"|");
            hasher.update(sanitized.evaluated_at.to_rfc3339().as_bytes());
            let sum = hasher.finalize();
            sanitized.eval_id = format!("eval-{}", hex::encode(&sum[..12]));
        }
        let key = ReceiptBindingKey {
            project_id: sanitized.project_id.clone(),
            target_ref: sanitized.target_ref.clone(),
            base_commit: sanitized.base_commit.clone(),
            candidate_commit: sanitized.candidate_commit.clone(),
        };
        let k_str = binding_key_string(&key);

        let _w = self.write_mu.lock().expect("binding store write lock");
        if let Some(path) = self.path.as_deref() {
            let _flock = acquire_file_lock(&lock_file_path(path), true)?;
            check_no_symlink_ancestors(path)?;
            let need_init_main = match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_ESCAPING_SYMLINK_OR_COLLISION,
                            format!("refusing symlink binding store {path:?}"),
                            false,
                        ));
                    }
                    if !meta.file_type().is_file() {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_POLICY_VIOLATION,
                            format!("binding store {path:?} must be a regular file"),
                            false,
                        ));
                    }
                    false
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                Err(e) => {
                    return Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("stat binding store {path:?}: {e}"),
                        true,
                    ));
                }
            };
            append_evaluation_journal_line(path, &sanitized)?;
            if need_init_main {
                persist_binding_store(
                    path,
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                )?;
            }
        }

        let mut st = self.state.write().expect("binding store state lock");
        st.evaluations.entry(k_str).or_default().push(sanitized);
        Ok(())
    }

    /// Durably records `waiver_id` as consumed.
    pub fn mark_waiver_consumed(&self, waiver_id: &str) -> Result<(), OathError> {
        let wid = waiver_id.trim();
        if wid.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_WAIVER_INVALID,
                "waiverID must not be empty",
                false,
            ));
        }

        let _w = self.write_mu.lock().expect("binding store write lock");
        let _flock = if let Some(path) = self.path.as_deref() {
            let guard = acquire_file_lock(&lock_file_path(path), true)?;
            self.reload_main_locked()?;
            Some(guard)
        } else {
            None
        };

        let (next_bindings, next_evals, next_reserved, next_consumed, next_meta) = {
            let st = self.state.read().expect("binding store state lock");
            if st.consumed_waivers.get(wid).copied().unwrap_or(false) {
                return Ok(());
            }
            let mut next_reserved = st.reserved_waivers.clone();
            next_reserved.remove(wid);
            let mut next_consumed = st.consumed_waivers.clone();
            next_consumed.insert(wid.to_string(), true);
            let mut next_meta = st.consumed_waiver_meta.clone();
            next_meta.insert(
                wid.to_string(),
                ConsumedWaiverRecord {
                    binding_key: String::new(),
                    receipt_digest: String::new(),
                    consumed_at: Some(Utc::now()),
                },
            );
            (
                st.bindings.clone(),
                st.legacy_evaluations.clone(),
                next_reserved,
                next_consumed,
                next_meta,
            )
        };

        if let Some(path) = self.path.as_deref() {
            persist_binding_store(
                path,
                &next_bindings,
                &next_evals,
                &next_reserved,
                &next_consumed,
                &next_meta,
            )?;
        }
        let mut st = self.state.write().expect("binding store state lock");
        st.reserved_waivers = next_reserved;
        st.consumed_waivers = next_consumed;
        st.consumed_waiver_meta = next_meta;
        Ok(())
    }

    /// Reports whether `waiver_id` has been durably consumed.
    pub fn is_waiver_consumed(&self, waiver_id: &str) -> bool {
        self.refresh_main_for_read();
        let st = self.state.read().expect("binding store state lock");
        st.consumed_waivers
            .get(waiver_id.trim())
            .copied()
            .unwrap_or(false)
    }

    /// Reports whether `waiver_id` is exclusively reserved by an in-flight transition.
    pub fn is_waiver_reserved(&self, waiver_id: &str) -> Option<WaiverReservation> {
        self.refresh_main_for_read();
        let st = self.state.read().expect("binding store state lock");
        st.reserved_waivers.get(waiver_id.trim()).cloned()
    }

    /// Returns a cloned snapshot of consumed waiver IDs already loaded in memory
    /// without triggering disk I/O or lock acquisition.
    pub fn loaded_consumed_waivers(&self) -> BTreeMap<String, bool> {
        let st = self.state.read().expect("binding store state lock");
        clone_true_map(&st.consumed_waivers)
    }

    /// Returns all durably consumed waiver IDs after refreshing compact main store state.
    pub fn consumed_waivers(&self) -> BTreeMap<String, bool> {
        self.refresh_main_for_read();
        let st = self.state.read().expect("binding store state lock");
        clone_true_map(&st.consumed_waivers)
    }

    /// Returns a cloned history of intermediate evaluations for `key`.
    pub fn evaluations_for(&self, key: &ReceiptBindingKey) -> Vec<GateEvaluation> {
        self.refresh_with_journal_for_read();
        let st = self.state.read().expect("binding store state lock");
        st.evaluations
            .get(&binding_key_string(key))
            .cloned()
            .unwrap_or_default()
    }

    /// Returns all persisted non-eligible [`GateEvaluation`] records sorted
    /// chronologically by `evaluated_at` (R43).
    pub fn all_evaluations(&self) -> Vec<GateEvaluation> {
        self.refresh_with_journal_for_read();
        let st = self.state.read().expect("binding store state lock");
        let mut out = Vec::new();
        for evs in st.evaluations.values() {
            for ev in evs {
                out.push(sanitize_gate_evaluation(ev));
            }
        }
        sort_evaluations(&mut out);
        out
    }

    /// Returns all write-once eligible receipt bindings sorted chronologically by `bound_at`.
    pub fn all_bindings(&self) -> Vec<BindingRecord> {
        self.refresh_main_for_read();
        let st = self.state.read().expect("binding store state lock");
        let mut out: Vec<BindingRecord> = st.bindings.values().cloned().collect();
        sort_bindings(&mut out);
        out
    }
}

/// Strictly read-only snapshot loader merging legacy `binding-store.json` evaluations,
/// the O(1) append-only `.evals.jsonl` sidecar journal, and write-once bindings.
/// Zero writes, zero lock-file creation, `O_NOFOLLOW` symlink rejection (R43, R52).
pub fn load_binding_store_snapshot(
    path: &Path,
) -> Result<(Vec<GateEvaluation>, Vec<BindingRecord>), OathError> {
    if path.as_os_str().to_string_lossy().trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "binding store path must be non-empty",
            false,
        ));
    }
    let mut evals = Vec::new();
    let mut bindings = Vec::new();
    let has_main = match read_regular_no_follow(path, MAX_BINDING_STORE_FILE_BYTES)? {
        None => false,
        Some(data) => {
            if data.iter().any(|b| !b.is_ascii_whitespace()) {
                let ps: PersistedBindingStore = decode_strict_json(&data)?;
                if !ps.schema_version.is_empty()
                    && ps.schema_version != BINDING_STORE_SCHEMA_VERSION
                {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!(
                            "unsupported binding store schema version {:?}",
                            ps.schema_version
                        ),
                        false,
                    ));
                }
                for list in ps.evaluations.values() {
                    for ev in list {
                        if ev.status == GateStatus::Eligible || ev.status == GateStatus::Landed {
                            return Err(OathError::gate(
                                GateStatus::PolicyViolation,
                                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                                format!(
                                    "binding store {:?} contains invalid {:?} status in evaluations",
                                    path, ev.status
                                ),
                                false,
                            ));
                        }
                        evals.push(sanitize_gate_evaluation(ev));
                    }
                }
                for b in ps.bindings.into_values() {
                    bindings.push(b);
                }
            }
            true
        }
    };

    let (journal_evals, has_journal) = read_evaluation_journal(path)?;
    if !has_main && !has_journal {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("binding store {:?} not found", path),
            false,
        ));
    }
    for list in journal_evals.values() {
        for ev in list {
            evals.push(sanitize_gate_evaluation(ev));
        }
    }

    sort_evaluations(&mut evals);
    sort_bindings(&mut bindings);
    Ok((evals, bindings))
}

/// Validates [`AdmissionReceipt`] schema/completeness AND exact canonical SHA-256
/// digest binding (P0-14).
pub(crate) fn validate_eligible_receipt(
    r: &AdmissionReceipt,
    receipt_digest: &str,
) -> Result<(), OathError> {
    if receipt_digest.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "receipt_digest must be non-empty",
            false,
        ));
    }
    if r.status != GateStatus::Eligible {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "only eligible receipts may consume write-once binding, got {:?}",
                r.status
            ),
            false,
        ));
    }
    let raw = serde_json::to_vec(r).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("marshal admission receipt: {e}"),
            false,
        )
    })?;
    let _ = validate_admission_receipt(&raw)?;
    let (_, computed_digest) = canonical_json_and_sha256(r)?;
    if computed_digest != receipt_digest {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("receipt_digest mismatch: computed {computed_digest:?}, got {receipt_digest:?}"),
            false,
        ));
    }
    Ok(())
}

fn validate_binding_key_and_receipt(
    key: &ReceiptBindingKey,
    rec_input: &AdmissionReceipt,
    receipt_digest: &str,
) -> Result<(), OathError> {
    if key.project_id.is_empty()
        || key.target_ref.is_empty()
        || key.base_commit.is_empty()
        || key.candidate_commit.is_empty()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "binding key fields must be non-empty",
            false,
        ));
    }
    validate_eligible_receipt(rec_input, receipt_digest)?;
    if rec_input.project_id != key.project_id
        || rec_input.target_ref != key.target_ref
        || rec_input.base_commit != key.base_commit
        || rec_input.candidate_commit != key.candidate_commit
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_OBSERVABLE_INPUTS_MISMATCH,
            "receipt transition identity does not match binding key",
            false,
        ));
    }
    Ok(())
}

fn normalize_waiver_ids(waiver_ids: &[String]) -> Result<Vec<String>, OathError> {
    let mut cleaned = Vec::with_capacity(waiver_ids.len());
    let mut seen = BTreeSet::new();
    for raw_id in waiver_ids {
        let wid = raw_id.trim();
        if wid.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_WAIVER_INVALID,
                "waiverID must not be empty",
                false,
            ));
        }
        if seen.insert(wid.to_string()) {
            cleaned.push(wid.to_string());
        }
    }
    Ok(cleaned)
}

fn sort_evaluations(evals: &mut [GateEvaluation]) {
    evals.sort_by(|a, b| {
        a.evaluated_at
            .cmp(&b.evaluated_at)
            .then_with(|| a.eval_id.cmp(&b.eval_id))
            .then_with(|| a.candidate_commit.cmp(&b.candidate_commit))
    });
}

fn sort_bindings(bindings: &mut [BindingRecord]) {
    bindings.sort_by(|a, b| {
        a.bound_at
            .cmp(&b.bound_at)
            .then_with(|| a.receipt_digest.cmp(&b.receipt_digest))
    });
}

fn clone_true_map(m: &BTreeMap<String, bool>) -> BTreeMap<String, bool> {
    m.iter()
        .filter(|(_, v)| **v)
        .map(|(k, _)| (k.clone(), true))
        .collect()
}

fn merge_evaluation_maps(
    legacy: &BTreeMap<String, Vec<GateEvaluation>>,
    journal: &BTreeMap<String, Vec<GateEvaluation>>,
) -> BTreeMap<String, Vec<GateEvaluation>> {
    let mut merged = legacy.clone();
    for (k, evs) in journal {
        merged.entry(k.clone()).or_default().extend(evs.iter().cloned());
    }
    merged
}

/// Walks every path component from root down to the deepest existing component
/// of `path`, failing closed if any component is a symlink or non-directory ancestor.
fn check_no_symlink_ancestors(path: &Path) -> Result<(), OathError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("resolve binding store path {path:?}: {e}"),
                    false,
                )
            })?
            .join(path)
    };
    let mut cleaned = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    let comps: Vec<_> = cleaned.components().collect();
    let mut cur = PathBuf::new();
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ESCAPING_SYMLINK_OR_COLLISION,
                        format!("refusing symlink component {cur:?} in binding store path"),
                        false,
                    ));
                }
                let is_last = idx == comps.len() - 1;
                if !is_last && !meta.file_type().is_dir() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        format!("ancestor {cur:?} of binding store is not a directory"),
                        false,
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("stat path component {cur:?}: {e}"),
                    false,
                ));
            }
        }
    }
    Ok(())
}

fn read_regular_no_follow(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, OathError> {
    check_no_symlink_ancestors(path)?;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat binding store {path:?}: {e}"),
                true,
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink binding store {path:?}"),
            false,
        ));
    }
    if !meta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("binding store {path:?} must be a regular file"),
            false,
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(LINUX_O_NOFOLLOW);
    let file = opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(LINUX_ELOOP) {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlink binding store {path:?}"),
                false,
            )
        } else {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("open binding store {path:?}: {e}"),
                true,
            )
        }
    })?;
    let mut data = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut data).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("read binding store {path:?}: {e}"),
            true,
        )
    })?;
    if (data.len() as u64) > max_bytes {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("binding store {path:?} exceeds {max_bytes}-byte limit"),
            false,
        ));
    }
    Ok(Some(data))
}

fn validate_evaluation_journal_meta(store_path: &Path) -> Result<(), OathError> {
    let journal_path = evaluation_journal_path(store_path);
    check_no_symlink_ancestors(&journal_path)?;
    let meta = match fs::symlink_metadata(&journal_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat evaluation journal {journal_path:?}: {e}"),
                true,
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink evaluation journal {journal_path:?}"),
            false,
        ));
    }
    if !meta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("evaluation journal {journal_path:?} must be a regular file"),
            false,
        ));
    }
    if meta.len() > MAX_BINDING_STORE_FILE_BYTES {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "evaluation journal {journal_path:?} exceeds {MAX_BINDING_STORE_FILE_BYTES}-byte limit"
            ),
            false,
        ));
    }
    Ok(())
}

fn read_evaluation_journal(
    store_path: &Path,
) -> Result<(BTreeMap<String, Vec<GateEvaluation>>, bool), OathError> {
    let journal_path = evaluation_journal_path(store_path);
    let Some(data) = read_regular_no_follow(&journal_path, MAX_BINDING_STORE_FILE_BYTES)? else {
        return Ok((BTreeMap::new(), false));
    };
    read_hooks::record_journal_read();
    if !data.is_empty() && data[data.len() - 1] != b'\n' {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "evaluation journal {journal_path:?} has incomplete trailing record (missing trailing newline)"
            ),
            false,
        ));
    }
    let mut out: BTreeMap<String, Vec<GateEvaluation>> = BTreeMap::new();
    for (idx, raw_line) in data.split(|&b| b == b'\n').enumerate() {
        let line = trim_ascii_whitespace(raw_line);
        if line.is_empty() {
            continue;
        }
        let ev: GateEvaluation = decode_strict_json(line).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "decode evaluation journal {journal_path:?} line {}: {e}",
                    idx + 1
                ),
                false,
            )
        })?;
        if ev.status == GateStatus::Eligible || ev.status == GateStatus::Landed {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "evaluation journal {journal_path:?} line {} contains invalid {:?} status",
                    idx + 1,
                    ev.status
                ),
                false,
            ));
        }
        let sanitized = sanitize_gate_evaluation(&ev);
        let key = ReceiptBindingKey {
            project_id: sanitized.project_id.clone(),
            target_ref: sanitized.target_ref.clone(),
            base_commit: sanitized.base_commit.clone(),
            candidate_commit: sanitized.candidate_commit.clone(),
        };
        out.entry(binding_key_string(&key))
            .or_default()
            .push(sanitized);
    }
    Ok((out, true))
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> Result<(), OathError> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.read_at(&mut buf[done..], offset + done as u64).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("read evaluation journal tail at offset {}: {e}", offset + done as u64),
                true,
            )
        })?;
        if n == 0 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "unexpected EOF while reading evaluation journal tail",
                true,
            ));
        }
        done += n;
        read_hooks::record_tail_read_bytes(n as u64);
    }
    Ok(())
}

/// Validates ONLY the final record of an open journal fd under the exclusive
/// store lock BEFORE appending, using O(1) bounded backward tail reads
/// starting at 4 KiB and growing up to 64 KiB/step.
fn validate_evaluation_journal_tail(
    file: &File,
    size: u64,
    journal_path: &Path,
) -> Result<(), OathError> {
    if size == 0 {
        return Ok(());
    }
    let first_start = size.saturating_sub(INITIAL_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES);
    let mut first_buf = vec![0u8; (size - first_start) as usize];
    read_exact_at(file, &mut first_buf, first_start)?;

    if first_buf[first_buf.len() - 1] != b'\n' {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "evaluation journal {journal_path:?} has incomplete trailing record (missing trailing newline); refusing append to preserve valid prefix"
            ),
            false,
        ));
    }

    let trimmed_first = trim_trailing_crlf(&first_buf);
    if !trimmed_first.is_empty() {
        if let Some(prev_nl) = trimmed_first.iter().rposition(|&b| b == b'\n') {
            return validate_journal_tail_record(
                trim_ascii_whitespace(&trimmed_first[prev_nl + 1..]),
                journal_path,
            );
        }
        if first_start == 0 {
            return validate_journal_tail_record(
                trim_ascii_whitespace(trimmed_first),
                journal_path,
            );
        }
    } else if first_start == 0 {
        return Ok(());
    }

    let mut line_end: Option<u64> = if !trimmed_first.is_empty() {
        Some(first_start + trimmed_first.len() as u64)
    } else {
        None
    };
    let mut line_start: Option<u64> = None;
    let mut cur_end = first_start;
    let mut chunk_size = INITIAL_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES * 2;

    while cur_end > 0 && line_start.is_none() {
        let cur_start = cur_end.saturating_sub(chunk_size);
        let mut buf = vec![0u8; (cur_end - cur_start) as usize];
        read_exact_at(file, &mut buf, cur_start)?;
        if line_end.is_none() {
            let trimmed = trim_trailing_crlf(&buf);
            if !trimmed.is_empty() {
                line_end = Some(cur_start + trimmed.len() as u64);
                if let Some(prev_nl) = trimmed.iter().rposition(|&b| b == b'\n') {
                    line_start = Some(cur_start + prev_nl as u64 + 1);
                    break;
                }
            }
        } else if let Some(prev_nl) = buf.iter().rposition(|&b| b == b'\n') {
            line_start = Some(cur_start + prev_nl as u64 + 1);
            break;
        }
        cur_end = cur_start;
        if chunk_size < MAX_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES {
            chunk_size = (chunk_size * 2).min(MAX_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES);
        }
    }

    let Some(end) = line_end else {
        return Ok(());
    };
    let start = line_start.unwrap_or(0);
    let line_len = end.saturating_sub(start);
    if line_len == 0 || line_len > MAX_BINDING_STORE_FILE_BYTES {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("evaluation journal {journal_path:?} trailing record has invalid length {line_len}"),
            false,
        ));
    }

    if start >= first_start {
        let slice = &first_buf[(start - first_start) as usize..(end - first_start) as usize];
        validate_journal_tail_record(trim_ascii_whitespace(slice), journal_path)
    } else {
        let mut raw_line = vec![0u8; line_len as usize];
        read_exact_at(file, &mut raw_line, start)?;
        validate_journal_tail_record(trim_ascii_whitespace(&raw_line), journal_path)
    }
}

fn validate_journal_tail_record(last_line: &[u8], journal_path: &Path) -> Result<(), OathError> {
    let tail_ev: GateEvaluation = decode_strict_json(last_line).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "evaluation journal {journal_path:?} has incomplete or corrupt trailing record: {e}; refusing append to preserve valid prefix"
            ),
            false,
        )
    })?;
    if tail_ev.status == GateStatus::Eligible
        || tail_ev.status == GateStatus::Landed
        || tail_ev.project_id.trim().is_empty()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "evaluation journal {journal_path:?} trailing record contains invalid status {:?} or missing project_id",
                tail_ev.status
            ),
            false,
        ));
    }
    Ok(())
}

fn append_evaluation_journal_line(
    store_path: &Path,
    eval: &GateEvaluation,
) -> Result<(), OathError> {
    let journal_path = evaluation_journal_path(store_path);
    check_no_symlink_ancestors(&journal_path)?;
    if let Some(dir) = journal_path.parent()
        && !dir.as_os_str().is_empty()
    {
        fs::create_dir_all(dir).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create journal directory {dir:?}: {e}"),
                true,
            )
        })?;
        #[cfg(unix)]
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    match fs::symlink_metadata(&journal_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("refusing symlink evaluation journal {journal_path:?}"),
                    false,
                ));
            }
            if !meta.file_type().is_file() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("evaluation journal {journal_path:?} must be a regular file"),
                    false,
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("stat evaluation journal {journal_path:?}: {e}"),
                true,
            ));
        }
    }

    let mut line = serde_json::to_vec(eval).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("marshal evaluation journal record: {e}"),
            false,
        )
    })?;
    line.push(b'\n');

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(LINUX_O_NOFOLLOW);
    let mut file = opts.open(&journal_path).map_err(|e| {
        if e.raw_os_error() == Some(LINUX_ELOOP) {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlink evaluation journal {journal_path:?}"),
                false,
            )
        } else {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("open evaluation journal {journal_path:?}: {e}"),
                true,
            )
        }
    })?;

    let meta = file.metadata().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("stat open evaluation journal {journal_path:?}: {e}"),
            true,
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("evaluation journal {journal_path:?} must be a regular file"),
            false,
        ));
    }
    let orig_size = meta.len();

    // Check projected file size BEFORE writing a single byte so an append can
    // never cross 64 MiB and render prior history unreadable.
    if orig_size > MAX_BINDING_STORE_FILE_BYTES
        || (line.len() as u64) > MAX_BINDING_STORE_FILE_BYTES - orig_size
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "appending {} bytes to evaluation journal {journal_path:?} (current size {orig_size}) would exceed {MAX_BINDING_STORE_FILE_BYTES}-byte limit",
                line.len()
            ),
            false,
        ));
    }

    validate_evaluation_journal_tail(&file, orig_size, &journal_path)?;

    if let Err(e) = file.write_all(&line) {
        let _ = file.set_len(orig_size);
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("write evaluation journal {journal_path:?}: {e}"),
            true,
        ));
    }
    if let Err(e) = file.sync_all() {
        let _ = file.set_len(orig_size);
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("fsync evaluation journal {journal_path:?}: {e}"),
            true,
        ));
    }
    Ok(())
}

fn persist_binding_store(
    path: &Path,
    bindings: &BTreeMap<String, BindingRecord>,
    evaluations: &BTreeMap<String, Vec<GateEvaluation>>,
    reserved_waivers: &BTreeMap<String, WaiverReservation>,
    consumed_waivers: &BTreeMap<String, bool>,
    consumed_waiver_meta: &BTreeMap<String, ConsumedWaiverRecord>,
) -> Result<(), OathError> {
    let ps = PersistedBindingStore {
        schema_version: BINDING_STORE_SCHEMA_VERSION.to_string(),
        bindings: bindings.clone(),
        evaluations: evaluations.clone(),
        reserved_waivers: reserved_waivers.clone(),
        consumed_waivers: consumed_waivers.clone(),
        consumed_waiver_meta: consumed_waiver_meta.clone(),
    };
    let data = serde_json::to_vec_pretty(&ps).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("marshal binding store: {e}"),
            false,
        )
    })?;
    write_file_atomic(path, &data, 0o600)
}

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_file_lock(lock_path: &Path, exclusive: bool) -> Result<FileLockGuard, OathError> {
    check_no_symlink_ancestors(lock_path)?;
    if let Some(dir) = lock_path.parent()
        && !dir.as_os_str().is_empty()
    {
        fs::create_dir_all(dir).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("create lock directory {dir:?}: {e}"),
                true,
            )
        })?;
        #[cfg(unix)]
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink lock path {lock_path:?}"),
            false,
        ));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(LINUX_O_NOFOLLOW);
    let file = opts.open(lock_path).map_err(|e| {
        if e.raw_os_error() == Some(LINUX_ELOOP) {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("refusing symlink lock path {lock_path:?}"),
                false,
            )
        } else {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("open lock path {lock_path:?}: {e}"),
                true,
            )
        }
    })?;
    let lock_res = if exclusive {
        file.lock()
    } else {
        file.lock_shared()
    };
    lock_res.map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("lock {lock_path:?}: {e}"),
            true,
        )
    })?;
    Ok(FileLockGuard { file })
}

fn write_file_atomic(path: &Path, data: &[u8], perm: u32) -> Result<(), OathError> {
    check_no_symlink_ancestors(path)?;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("create directory {dir:?}: {e}"),
            true,
        )
    })?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            format!("refusing symlink target path {path:?}"),
            false,
        ));
    }
    let mut tmp = NamedTempFile::new_in(dir).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("create temp file in {dir:?}: {e}"),
            true,
        )
    })?;
    tmp.write_all(data).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("write temp file: {e}"),
            true,
        )
    })?;
    tmp.as_file().sync_all().map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("fsync temp file: {e}"),
            true,
        )
    })?;
    #[cfg(unix)]
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(perm)).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("chmod temp file: {e}"),
            true,
        )
    })?;
    tmp.persist(path).map_err(|e| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("rename temp file to {path:?}: {}", e.error),
            true,
        )
    })?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

fn trim_trailing_crlf(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|&b| b != b'\r' && b != b'\n')
        .map_or(0, |i| i + 1);
    &bytes[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use oath_core::{
        AuthoritativeView, Counter, Inventory, SCHEMA_VERSION_ADMISSION,
        SCHEMA_VERSION_GATE_EVALUATION,
    };
    use std::str::FromStr;
    use tempfile::TempDir;

    fn sample_receipt(base: &str, cand: &str, waivers: Option<Vec<String>>) -> (AdmissionReceipt, String) {
        let tree = "3".repeat(40);
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let exp = now + chrono::Duration::hours(1);
        let digest64 = "a".repeat(64);
        let r = AdmissionReceipt {
            schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.to_string(),
            candidate_commit: cand.to_string(),
            candidate_tree: tree,
            source_manifest_digest: digest64.clone(),
            view: AuthoritativeView {
                mode: "B2".to_string(),
                base_commit: base.to_string(),
                view_digest: "b".repeat(64),
                ..Default::default()
            },
            active_policy_digest: digest64.clone(),
            proposed_policy_digest: digest64.clone(),
            expected_spec_digest: digest64.clone(),
            actual_spec_digest: digest64.clone(),
            spec_lineage_digest: String::new(),
            trust_epoch: Counter(1),
            required_signers: Some(vec!["maintainer".to_string()]),
            assignment_snapshot: oath_core::AssignmentSnapshot {
                snapshot_id: "snap-1".to_string(),
                authoritative_lookup: true,
                authoritative_absent: true,
                assignments: None,
            },
            required_profiles: Some(vec!["code".to_string()]),
            required_verifiers: Some(vec!["gotest".to_string()]),
            expected_inventory: Inventory {
                schema_version: "oath.inventory/v1".to_string(),
                profile: "code".to_string(),
                platform: "linux/amd64".to_string(),
                cases: vec![oath_core::InventoryCase {
                    id: "pkg::TestMain".to_string(),
                    suite: "pkg".to_string(),
                    leaf: "TestMain".to_string(),
                    purpose: "regression".to_string(),
                    profile: "code".to_string(),
                    ..Default::default()
                }],
            },
            observed_cases: Some(vec![oath_core::ObservedCase {
                id: "pkg::TestMain".to_string(),
                package: "pkg".to_string(),
                test: "TestMain".to_string(),
                leaf: "TestMain".to_string(),
                purpose: "regression".to_string(),
                status: oath_core::CaseOutcomeStatus::Pass,
                duration_ms: Counter(12),
                terminal_count: Counter(1),
                platform: "linux/amd64".to_string(),
                independent: true,
                event_id: "evt-1".to_string(),
                diagnostic: String::new(),
            }]),
            next_inventory: Inventory {
                schema_version: "oath.inventory/v1".to_string(),
                profile: "code".to_string(),
                platform: "linux/amd64".to_string(),
                cases: vec![oath_core::InventoryCase {
                    id: "pkg::TestMain".to_string(),
                    suite: "pkg".to_string(),
                    leaf: "TestMain".to_string(),
                    purpose: "regression".to_string(),
                    profile: "code".to_string(),
                    ..Default::default()
                }],
            },
            sealed_group_ids: Some(vec!["grp-1".to_string()]),
            sealed_run_ids: Some(vec!["run-1".to_string()]),
            design_evidence_digests: None,
            impl_evidence_digests: Some(vec!["c".repeat(64)]),
            approval_refs: None,
            waiver_refs: waivers,
            revocation_check_digest: String::new(),
            expires_at: Some(exp),
            status: GateStatus::Eligible,
            issued_at: now,
        };
        let (_, dig) = canonical_json_and_sha256(&r).expect("canonical digest");
        (r, dig)
    }

    fn sample_eval(base: &str, cand: &str, status: GateStatus, reason: &str) -> GateEvaluation {
        GateEvaluation {
            schema_version: SCHEMA_VERSION_GATE_EVALUATION.to_string(),
            eval_id: String::new(),
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.to_string(),
            candidate_commit: cand.to_string(),
            candidate_tree: "3".repeat(40),
            view: AuthoritativeView {
                mode: "B2".to_string(),
                base_commit: base.to_string(),
                view_digest: "b".repeat(64),
                ..Default::default()
            },
            status,
            reason_code: reason.to_string(),
            retryable: status == GateStatus::Inconclusive,
            active_policy_digest: "a".repeat(64),
            expected_spec_digest: "a".repeat(64),
            actual_spec_digest: "a".repeat(64),
            existing_outcome_digests: None,
            open_obligations: None,
            open_decisions: None,
            findings: Some(vec![oath_core::DiagnosticFinding {
                reason_code: reason.to_string(),
                case_id: "case-secret".to_string(),
                path: "/etc/passwd".to_string(),
                retryable: false,
                counterexample: "secret detail".to_string(),
            }]),
            audit_record_digest: "not-a-hex-digest".to_string(),
            evaluated_at: Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap(),
        }
    }

    #[test]
    fn write_once_binding_and_evaluations() {
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("binding-store.json");
        let store = BindingStore::open(&store_path).unwrap();

        let base = "1".repeat(40);
        let cand = "2".repeat(40);
        let key = ReceiptBindingKey {
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.clone(),
            candidate_commit: cand.clone(),
        };

        // Non-eligible evaluations do NOT consume the write-once slot (R43).
        let ev1 = sample_eval(&base, &cand, GateStatus::Failed, "required_case_failed");
        let ev2 = sample_eval(&base, &cand, GateStatus::Inconclusive, "infra_fault");
        store.record_evaluation(&ev1).unwrap();
        store.record_evaluation(&ev2).unwrap();
        assert_eq!(store.evaluations_for(&key).len(), 2);
        assert!(store.lookup_binding(&key).is_none());

        // Reject eligible status in record_evaluation.
        let bad_ev = sample_eval(&base, &cand, GateStatus::Eligible, "ok");
        assert!(store.record_evaluation(&bad_ev).is_err());

        // Bind eligible receipt write-once.
        let (rec, dig) = sample_receipt(&base, &cand, None);
        let (bound, created) = store.bind_eligible(&key, &rec, &dig).unwrap();
        assert!(created);
        assert_eq!(bound.receipt_digest, dig);

        // Idempotent re-bind with same digest returns created = false.
        let (bound2, created2) = store.bind_eligible(&key, &rec, &dig).unwrap();
        assert!(!created2);
        assert_eq!(bound2.receipt_digest, dig);

        // Different receipt digest fails closed with REASON_RECEIPT_ALREADY_BOUND.
        let mut rec_other = rec.clone();
        rec_other.issued_at = rec.issued_at + chrono::Duration::seconds(5);
        let (_, dig_other) = canonical_json_and_sha256(&rec_other).unwrap();
        let err = store.bind_eligible(&key, &rec_other, &dig_other).unwrap_err();
        let (st, reason, _) = err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT);
        assert_eq!(st, GateStatus::PolicyViolation);
        assert_eq!(reason, REASON_RECEIPT_ALREADY_BOUND);

        // Tampered digest fails closed.
        let bad_dig = "f".repeat(64);
        assert!(store.bind_eligible(&key, &rec, &bad_dig).is_err());
    }

    #[test]
    fn two_phase_waiver_lifecycle_and_restart() {
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("binding-store.json");
        let base = "1".repeat(40);
        let cand1 = "2".repeat(40);
        let cand2 = "4".repeat(40);
        let key1 = ReceiptBindingKey {
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.clone(),
            candidate_commit: cand1.clone(),
        };
        let key2 = ReceiptBindingKey {
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.clone(),
            candidate_commit: cand2.clone(),
        };
        let waivers = vec!["waiver-001".to_string()];
        let (rec1, dig1) = sample_receipt(&base, &cand1, Some(waivers.clone()));
        let (rec2, dig2) = sample_receipt(&base, &cand2, Some(waivers.clone()));

        {
            let store = BindingStore::open(&store_path).unwrap();
            let (_, created) = store
                .reserve_binding_and_waivers(&key1, &rec1, &dig1, &waivers)
                .unwrap();
            assert!(created);
            assert!(store.is_waiver_reserved("waiver-001").is_some());
            assert!(!store.is_waiver_consumed("waiver-001"));

            // Second transition cannot reserve the same waiver.
            let err = store
                .reserve_binding_and_waivers(&key2, &rec2, &dig2, &waivers)
                .unwrap_err();
            assert_eq!(
                err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT).1,
                REASON_WAIVER_ALREADY_CONSUMED
            );

            // Idempotent retry for same (key1, dig1) succeeds with created = false.
            let (_, created_retry) = store
                .reserve_binding_and_waivers(&key1, &rec1, &dig1, &waivers)
                .unwrap();
            assert!(!created_retry);

            // Release allows retry when ref update proven non-landed.
            store
                .release_waiver_reservations(&key1, &dig1, &waivers)
                .unwrap();
            assert!(store.is_waiver_reserved("waiver-001").is_none());

            // Re-reserve and commit consumed.
            store
                .reserve_binding_and_waivers(&key1, &rec1, &dig1, &waivers)
                .unwrap();
            store
                .commit_waivers_consumed(&key1, &dig1, &waivers)
                .unwrap();
        }

        // Reopen across simulated process restart.
        let reloaded = BindingStore::open(&store_path).unwrap();
        assert!(reloaded.is_waiver_consumed("waiver-001"));
        assert!(reloaded.is_waiver_reserved("waiver-001").is_none());
        // Cannot re-reserve already-consumed waiver even for the exact same transition (P0-3).
        let err = reloaded
            .reserve_binding_and_waivers(&key1, &rec1, &dig1, &waivers)
            .unwrap_err();
        assert_eq!(
            err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT).1,
            REASON_WAIVER_ALREADY_CONSUMED
        );
        // Release never un-consumes.
        reloaded
            .release_waiver_reservations(&key1, &dig1, &waivers)
            .unwrap();
        assert!(reloaded.is_waiver_consumed("waiver-001"));
    }

    #[test]
    fn durable_evaluation_history_sanitization_and_readonly_snapshot_r43_r52() {
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("binding-store.json");
        let store = BindingStore::open(&store_path).unwrap();
        let base = "1".repeat(40);
        let cand = "2".repeat(40);
        let ev = sample_eval(&base, &cand, GateStatus::PolicyViolation, "unapproved_secret_reason");
        store.record_evaluation(&ev).unwrap();

        let (rec, dig) = sample_receipt(&base, &cand, None);
        let key = ReceiptBindingKey {
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base,
            candidate_commit: cand,
        };
        store.bind_eligible(&key, &rec, &dig).unwrap();

        let (evals, bindings) = load_binding_store_snapshot(&store_path).unwrap();
        assert_eq!(evals.len(), 1);
        assert_eq!(bindings.len(), 1);
        // R52 sanitization: allowlisted reason, cleared invalid audit_record_digest, stripped policy violation path/detail.
        assert_eq!(evals[0].reason_code, REASON_POLICY_VIOLATION);
        assert!(evals[0].audit_record_digest.is_empty());
        let f = &evals[0].findings.as_ref().unwrap()[0];
        assert!(f.path.is_empty());
        assert!(f.counterexample.is_empty());
        assert!(f.case_id.is_empty());

        // Symlink rejection.
        let link_path = dir.path().join("sym-store.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&store_path, &link_path).unwrap();
        assert!(BindingStore::open(&link_path).is_err());
        assert!(load_binding_store_snapshot(&link_path).is_err());
    }

    #[test]
    fn o1_append_journal_and_no_redundant_journal_reads() {
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("binding-store.json");
        let store = BindingStore::open(&store_path).unwrap();
        let base = "1".repeat(40);
        let cand = "2".repeat(40);
        let key = ReceiptBindingKey {
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.clone(),
            candidate_commit: cand.clone(),
        };

        read_hooks::reset_and_enable();
        for i in 0..200u64 {
            let mut ev = sample_eval(&base, &cand, GateStatus::Failed, "required_case_failed");
            ev.eval_id = format!("eval-{i:04}");
            ev.evaluated_at =
                DateTime::from_str("2027-01-01T12:00:00Z").unwrap() + chrono::Duration::seconds(i as i64);
            store.record_evaluation(&ev).unwrap();
        }
        let (main_reads, journal_reads, tail_bytes) = read_hooks::snapshot();
        assert_eq!(main_reads, 0, "record_evaluation must not read main store");
        assert_eq!(journal_reads, 0, "record_evaluation must not scan full journal");
        assert!(
            tail_bytes < 200 * (INITIAL_EVALUATION_JOURNAL_TAIL_CHUNK_BYTES + 1),
            "tail reads must remain O(1) bounded per append, got {tail_bytes}"
        );

        // Hot-path operations must NOT read .evals.jsonl.
        read_hooks::reset_and_enable();
        let (rec, dig) = sample_receipt(&base, &cand, Some(vec!["w-1".to_string()]));
        assert!(store.lookup_binding(&key).is_none());
        let _ = store.consumed_waivers();
        assert!(!store.is_waiver_consumed("w-1"));
        assert!(store.is_waiver_reserved("w-1").is_none());
        store
            .reserve_binding_and_waivers(&key, &rec, &dig, &["w-1".to_string()])
            .unwrap();
        store
            .commit_waivers_consumed(&key, &dig, &["w-1".to_string()])
            .unwrap();
        let _ = store.all_bindings();
        let (_, hot_journal_reads, _) = read_hooks::snapshot();
        assert_eq!(hot_journal_reads, 0, "hot paths must never parse .evals.jsonl");

        // History query reads full journal once.
        read_hooks::reset_and_enable();
        assert_eq!(store.all_evaluations().len(), 200);
        let (_, hist_journal_reads, _) = read_hooks::snapshot();
        assert_eq!(hist_journal_reads, 1);
        read_hooks::disable();
    }

    #[test]
    fn interrupted_tail_and_projected_64mib_size_limit() {
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("binding-store.json");
        let journal_path = evaluation_journal_path(&store_path);
        let store = BindingStore::open(&store_path).unwrap();
        let base = "1".repeat(40);
        let cand = "2".repeat(40);

        let ev = sample_eval(&base, &cand, GateStatus::Failed, "required_case_failed");
        store.record_evaluation(&ev).unwrap();
        let valid_prefix = fs::read(&journal_path).unwrap();

        // Append truncated JSON without trailing newline -> append must fail & preserve valid prefix.
        let mut f = OpenOptions::new().append(true).open(&journal_path).unwrap();
        f.write_all(br#"{"schema_version":"oath.eval/v1","trunc"#).unwrap();
        drop(f);
        assert!(store.record_evaluation(&ev).is_err());
        assert!(load_binding_store_snapshot(&store_path).is_err());
        let after = fs::read(&journal_path).unwrap();
        assert!(after.starts_with(&valid_prefix));

        // Corrupt JSON WITH trailing newline -> tail validator must still reject and preserve prefix.
        let mut corrupted = valid_prefix.clone();
        corrupted.extend_from_slice(br#"{"status":"eligible","project_id":"p"}"#);
        corrupted.push(b'\n');
        fs::write(&journal_path, &corrupted).unwrap();
        assert!(store.record_evaluation(&ev).is_err());
        assert_eq!(fs::read(&journal_path).unwrap(), corrupted);

        // Restore valid prefix and verify projected 64 MiB limit blocks append before writing.
        fs::write(&journal_path, &valid_prefix).unwrap();
        let big_pad = "x".repeat(500);
        let mut ev_big = ev.clone();
        ev_big.eval_id = big_pad;
        let line_len = serde_json::to_vec(&ev_big).unwrap().len() as u64 + 1;
        let near_cap = MAX_BINDING_STORE_FILE_BYTES - (line_len / 2);
        let spare = File::options().write(true).open(&journal_path).unwrap();
        spare.set_len(near_cap).unwrap();
        drop(spare);
        let err = store.record_evaluation(&ev_big).unwrap_err();
        assert_eq!(
            err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT).1,
            REASON_POLICY_VIOLATION
        );
        assert_eq!(fs::metadata(&journal_path).unwrap().len(), near_cap);
    }
}
