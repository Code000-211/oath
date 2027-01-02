//! Mode C single trusted writer coordinator (R63, SPEC §8).
//!
//! Parity with `internal/swarmwriter/coordinator.go` and `swarmwriter_test.go`.

use super::witness::{WitnessRecord, WitnessStore};
use super::{lock_file_exclusive, reject_direct_symlink, write_file_atomic, O_NOFOLLOW};
use chrono::{DateTime, Utc};
use git_core::{is_valid_git_ref_name, run_hardened_git, GitSession, Oid};
use oath_core::jcs::{canonical_json_and_sha256, canonicalize_json, sha256_hex};
use oath_core::{
    AdmissionReceipt, Counter, DSSEEnvelope, GateStatus, OathError, SignerIdentity,
    PREDICATE_TYPE_ADMISSION, REASON_AUTHORITATIVE_CONFLICT, REASON_HEAD_ADVANCED,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_RECEIPT_ALREADY_BOUND,
    REASON_SPEC_MISMATCH, REASON_WAIVER_ALREADY_CONSUMED, REASON_WAIVER_INVALID,
    SSHSIG_NAMESPACE_ADMISSION,
};
use oath_evidence::dsse::{decode_strict_json, verify_envelope_quorum};
use oath_evidence::validate::validate_admission_receipt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

/// Schema version identifying persisted Mode C coordinator state.
pub const SCHEMA_VERSION_SWARM_STATE: &str = "oath.swarm-state/v1";

/// Git ref namespace protecting swarm base and slice commits from GC.
pub const SWARM_REF_PREFIX: &str = "refs/oath/swarms/";

/// Maximum persisted state file size (16 MiB).
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;

/// Authorized signer roles for Mode C admission receipts.
pub const ALLOWED_ADMISSION_ROLES: &[&str] = &["publisher", "maintainer", "owner", "security"];

/// Configures a Mode C `Coordinator` with trust anchors for DSSE-signed
/// `AdmissionReceipt` verification.
pub struct CoordinatorConfig {
    pub repo_root: PathBuf,
    pub state_path: PathBuf,
    pub witness_path: PathBuf,
    pub allowed_signers: Vec<SignerIdentity>,
    pub active_trust_epoch: Counter,
}

/// Lifecycle states of a coordinated multi-slice swarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmStatus {
    Active,
    Paused,
    Collecting,
    Finalized,
    Aborted,
}

/// One real Git ref pin protecting commits from GC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinRecord {
    pub ref_name: String,
    pub commit_oid: String,
    pub role: String, // "base" or "slice"
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub released: bool,
    pub pinned_at: DateTime<Utc>,
}

/// An accepted peer slice commit inside a swarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SliceRecord {
    pub peer: String,
    pub commit_oid: String,
    pub ref_name: String,
    pub repo_generation: Counter,
    pub swarm_epoch: Counter,
    pub submitted_at: DateTime<Utc>,
}

/// Durable state of a single coordinated swarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmRecord {
    pub swarm_id: String,
    pub owner: String,
    pub base_commit: String,
    pub base_ref: String,
    pub repo_generation: Counter,
    pub swarm_epoch: Counter,
    pub status: SwarmStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_collect_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalidated_collect_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub slices: BTreeMap<String, SliceRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pins: BTreeMap<String, PinRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub abort_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub published_collect_id: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Durably recorded published transition together with its fencing `collect_id`
/// so finalization is idempotent and crash-recoverable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedAdmissionRecord {
    pub transition_seq: Counter,
    pub swarm_id: String,
    pub target_ref: String,
    pub base_commit: String,
    pub candidate_commit: String,
    pub candidate_tree: String,
    pub repo_generation: Counter,
    pub swarm_epoch: Counter,
    pub collect_id: String,
    pub receipt_digest: String,
    pub receipt: AdmissionReceipt,
    pub state: String, // "pending_ref_update" | "published"
    pub published_at: DateTime<Utc>,
}

/// Inputs required to finalize a collecting swarm.
pub struct FinalizeRequest<'a> {
    pub swarm_id: &'a str,
    pub target_ref: &'a str,
    pub expected_gen: Counter,
    pub expected_epoch: Counter,
    pub collect_id: &'a str,
    pub receipt_envelope: Option<&'a DSSEEnvelope>,
    pub expected_receipt_digest: &'a str,
    pub pin_expires_at: Option<DateTime<Utc>>,
    pub now: Option<DateTime<Utc>>,
}

/// Summary of derived swarm state recovered from published history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub target_ref: String,
    pub live_target_commit: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovered_swarms: Vec<String>,
    pub verified_records: usize,
}

/// Reachability verification summary of pinned commits and retained records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GCProtectionReport {
    pub swarm_id: String,
    #[serde(default)]
    pub reachable_pins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_pins: Vec<String>,
    pub retained_receipts: usize,
    pub retained_audit_refs: usize,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSwarmState {
    schema_version: String,
    repo_generation: Counter,
    next_seq: Counter,
    swarms: BTreeMap<String, SwarmRecord>,
    published_by_collect_id: BTreeMap<String, PublishedAdmissionRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    bindings_by_key: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    consumed_waivers: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retained_audit_ids: Vec<String>,
}

impl Default for PersistedSwarmState {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION_SWARM_STATE.to_string(),
            repo_generation: Counter(1),
            next_seq: Counter(0),
            swarms: BTreeMap::new(),
            published_by_collect_id: BTreeMap::new(),
            bindings_by_key: BTreeMap::new(),
            consumed_waivers: BTreeMap::new(),
            retained_audit_ids: Vec::new(),
        }
    }
}

struct TrustState {
    allowed_signers: Vec<SignerIdentity>,
    active_trust_epoch: Counter,
}

/// Single trusted Mode C writer with strictly isolated witness storage.
/// Witness writes NEVER acquire `pub_mu` or `state_lock_path`.
pub struct Coordinator {
    repo_root: PathBuf,
    git_dir: PathBuf,
    state_path: PathBuf,
    state_lock_path: PathBuf,
    trust: Mutex<TrustState>,
    /// Publication mutex — serializes all lifecycle mutations.
    /// Witness writes MUST NEVER acquire `pub_mu`.
    pub(crate) pub_mu: Mutex<()>,
    /// Separate witness store guarded by its own independent mutex and flock.
    witness: WitnessStore,
}

impl Coordinator {
    /// Constructs a `Coordinator` with no preconfigured allowed signers.
    /// `finalize` fails closed until `set_trust_config` is called or `with_config` is used.
    pub fn new(
        repo_root: impl AsRef<Path>,
        state_path: impl AsRef<Path>,
        witness_path: impl AsRef<Path>,
    ) -> Result<Self, OathError> {
        Self::with_config(CoordinatorConfig {
            repo_root: repo_root.as_ref().to_path_buf(),
            state_path: state_path.as_ref().to_path_buf(),
            witness_path: witness_path.as_ref().to_path_buf(),
            allowed_signers: Vec::new(),
            active_trust_epoch: Counter(0),
        })
    }

    /// Constructs a `Coordinator` with role-scoped allowed signers and active trust epoch.
    pub fn with_config(cfg: CoordinatorConfig) -> Result<Self, OathError> {
        let err_pol = |msg: String| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )
        };
        if cfg.repo_root.to_string_lossy().trim().is_empty() {
            return Err(err_pol("swarmwriter: repoRoot must not be empty".into()));
        }
        if cfg.state_path.to_string_lossy().trim().is_empty() {
            return Err(err_pol("swarmwriter: statePath must not be empty".into()));
        }
        if cfg.witness_path.to_string_lossy().trim().is_empty() {
            return Err(err_pol("swarmwriter: witnessPath must not be empty".into()));
        }

        let abs_state = absolutize(&cfg.state_path).map_err(err_pol)?;
        let abs_witness = absolutize(&cfg.witness_path).map_err(err_pol)?;
        let abs_state_lock = PathBuf::from(format!("{}.lock", abs_state.display()));
        let abs_witness_lock = PathBuf::from(format!("{}.lock", abs_witness.display()));

        reject_direct_symlink(&abs_state, "statePath").map_err(err_pol)?;
        reject_direct_symlink(&abs_witness, "witnessPath").map_err(err_pol)?;
        reject_direct_symlink(&abs_state_lock, "stateLockPath").map_err(err_pol)?;
        reject_direct_symlink(&abs_witness_lock, "witnessLockPath").map_err(err_pol)?;

        let real_state = resolve_path_with_symlinks(&abs_state).map_err(err_pol)?;
        let real_witness = resolve_path_with_symlinks(&abs_witness).map_err(err_pol)?;
        let real_state_lock = resolve_path_with_symlinks(&abs_state_lock).map_err(err_pol)?;
        let real_witness_lock = resolve_path_with_symlinks(&abs_witness_lock).map_err(err_pol)?;

        if real_state == real_witness
            || real_state_lock == real_witness_lock
            || real_state == real_witness_lock
            || real_witness == real_state_lock
        {
            return Err(err_pol(
                "swarmwriter: witnessPath and its lock must be physically separate from statePath and its lock".into(),
            ));
        }

        let resolved_repo = fs::canonicalize(&cfg.repo_root)
            .map_err(|e| err_pol(format!("swarmwriter: canonicalize repoRoot: {e}")))?;
        let git = GitSession::open(&resolved_repo)?;
        let git_dir = git.identity().canonical_git_dir.clone();
        drop(git);
        let witness = WitnessStore::new(&abs_witness).map_err(err_pol)?;

        let coord = Self {
            repo_root: resolved_repo,
            git_dir,
            state_path: abs_state,
            state_lock_path: abs_state_lock,
            trust: Mutex::new(TrustState {
                allowed_signers: cfg.allowed_signers,
                active_trust_epoch: cfg.active_trust_epoch,
            }),
            pub_mu: Mutex::new(()),
            witness,
        };

        // Ensure initial state file exists with repo_generation >= 1.
        let _pub = coord.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&coord.state_lock_path).map_err(infra_err)?;
        let mut st = coord.load_state_unlocked().map_err(infra_err)?;
        if st.repo_generation.0 == 0 {
            st.repo_generation = Counter(1);
            coord.save_state_unlocked(&st).map_err(infra_err)?;
        }
        drop(_flock);
        drop(_pub);
        Ok(coord)
    }

    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// Updates allowed signers and active trust epoch used by `finalize`.
    pub fn set_trust_config(&self, allowed_signers: Vec<SignerIdentity>, active_trust_epoch: Counter) {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let mut ts = self.trust.lock().unwrap_or_else(|e| e.into_inner());
        ts.allowed_signers = allowed_signers;
        ts.active_trust_epoch = active_trust_epoch;
    }

    /// Returns the current monotonic repository generation.
    pub fn repo_generation(&self) -> Result<Counter, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let st = self.load_state_unlocked().map_err(infra_err)?;
        Ok(st.repo_generation)
    }

    /// Advances `repo_generation`, fencing out all prior callers.
    pub fn bump_repo_generation(&self) -> Result<Counter, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        st.repo_generation = Counter(st.repo_generation.0 + 1);
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(st.repo_generation)
    }

    /// Initializes a new swarm pinned to `base_oid` with `swarm_epoch = 1`.
    pub fn create_swarm(
        &self,
        swarm_id: &str,
        base_oid_str: &str,
        owner: &str,
    ) -> Result<SwarmRecord, OathError> {
        validate_id("swarmID", swarm_id)?;
        if owner.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "swarmwriter: owner must not be empty",
                false,
            ));
        }
        let base_oid = self.resolve_commit_oid(base_oid_str)?;
        let resolved_base = base_oid.to_hex_string();

        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        if st.swarms.contains_key(swarm_id) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!("swarm {swarm_id:?} already exists"),
                false,
            ));
        }

        let base_ref = format!("{SWARM_REF_PREFIX}{swarm_id}/base");
        let git = self.open_git()?;
        git.conditional_update_ref(&base_ref, base_oid, None)?;

        let now = Utc::now();
        let mut pins = BTreeMap::new();
        pins.insert(
            base_ref.clone(),
            PinRecord {
                ref_name: base_ref.clone(),
                commit_oid: resolved_base.clone(),
                role: "base".to_string(),
                peer: String::new(),
                released: false,
                pinned_at: now,
            },
        );
        let sw = SwarmRecord {
            swarm_id: swarm_id.to_string(),
            owner: owner.to_string(),
            base_commit: resolved_base,
            base_ref,
            repo_generation: st.repo_generation,
            swarm_epoch: Counter(1),
            status: SwarmStatus::Active,
            active_collect_id: String::new(),
            invalidated_collect_ids: Vec::new(),
            slices: BTreeMap::new(),
            pins,
            pin_expires_at: None,
            abort_reason: String::new(),
            published_collect_id: String::new(),
            created_at: now,
            updated_at: now,
        };
        st.swarms.insert(swarm_id.to_string(), sw.clone());
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(sw)
    }

    /// Pins a peer slice commit under `refs/oath/swarms/<id>/slices/<peer>`.
    /// Strictly enforces `repo_generation`, `swarm_epoch`, and active (non-frozen) state.
    pub fn submit_slice(
        &self,
        swarm_id: &str,
        peer: &str,
        slice_commit_oid_str: &str,
        expected_gen: Counter,
        expected_epoch: Counter,
    ) -> Result<SliceRecord, OathError> {
        validate_id("swarmID", swarm_id)?;
        validate_id("peer", peer)?;
        let slice_oid = self.resolve_commit_oid(slice_commit_oid_str)?;
        let resolved_slice = slice_oid.to_hex_string();

        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        let cur_gen = st.repo_generation;
        let sw = st
            .swarms
            .get_mut(swarm_id)
            .ok_or_else(|| infra_err(format!("swarmwriter: unknown swarm {swarm_id:?}")))?;
        check_gen_epoch(cur_gen, sw.swarm_epoch, expected_gen, expected_epoch)?;
        if sw.status != SwarmStatus::Active {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_HEAD_ADVANCED,
                format!(
                    "late slice rejected: swarm {swarm_id:?} is in state {:?} (must be active)",
                    sw.status
                ),
                false,
            ));
        }

        let ref_name = format!("{SWARM_REF_PREFIX}{swarm_id}/slices/{peer}");
        let git = self.open_git()?;
        let prev_oid = match sw.pins.get(&ref_name) {
            Some(prev) if !prev.released => {
                Some(Oid::from_hex_for_kind(&prev.commit_oid, git.hash_kind())?)
            }
            _ => None,
        };
        git.conditional_update_ref(&ref_name, slice_oid, prev_oid)?;

        let now = Utc::now();
        let rec = SliceRecord {
            peer: peer.to_string(),
            commit_oid: resolved_slice.clone(),
            ref_name: ref_name.clone(),
            repo_generation: cur_gen,
            swarm_epoch: sw.swarm_epoch,
            submitted_at: now,
        };
        sw.slices.insert(peer.to_string(), rec.clone());
        sw.pins.insert(
            ref_name.clone(),
            PinRecord {
                ref_name,
                commit_oid: resolved_slice,
                role: "slice".to_string(),
                peer: peer.to_string(),
                released: false,
                pinned_at: now,
            },
        );
        sw.updated_at = now;
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(rec)
    }

    /// Transitions an active swarm to paused while preserving ALL Git pins.
    pub fn pause(
        &self,
        swarm_id: &str,
        expected_gen: Counter,
        expected_epoch: Counter,
    ) -> Result<SwarmRecord, OathError> {
        self.transition_pause_resume(
            swarm_id,
            expected_gen,
            expected_epoch,
            SwarmStatus::Active,
            SwarmStatus::Paused,
        )
    }

    /// Transitions a paused swarm back to active while preserving ALL Git pins.
    pub fn resume(
        &self,
        swarm_id: &str,
        expected_gen: Counter,
        expected_epoch: Counter,
    ) -> Result<SwarmRecord, OathError> {
        self.transition_pause_resume(
            swarm_id,
            expected_gen,
            expected_epoch,
            SwarmStatus::Paused,
            SwarmStatus::Active,
        )
    }

    fn transition_pause_resume(
        &self,
        swarm_id: &str,
        expected_gen: Counter,
        expected_epoch: Counter,
        from: SwarmStatus,
        to: SwarmStatus,
    ) -> Result<SwarmRecord, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        let cur_gen = st.repo_generation;
        let sw = st
            .swarms
            .get_mut(swarm_id)
            .ok_or_else(|| infra_err(format!("swarmwriter: unknown swarm {swarm_id:?}")))?;
        check_gen_epoch(cur_gen, sw.swarm_epoch, expected_gen, expected_epoch)?;
        if sw.status != from {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "swarm {swarm_id:?} status {:?} cannot transition to {to:?} (want {from:?})",
                    sw.status
                ),
                false,
            ));
        }
        sw.status = to;
        sw.updated_at = Utc::now();
        let out = sw.clone();
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(out)
    }

    /// Freezes the swarm against new slices and mints a unique `collect_id`.
    pub fn prepare_collect(
        &self,
        swarm_id: &str,
        expected_gen: Counter,
        expected_epoch: Counter,
    ) -> Result<String, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        let cur_gen = st.repo_generation;
        let sw = st
            .swarms
            .get_mut(swarm_id)
            .ok_or_else(|| infra_err(format!("swarmwriter: unknown swarm {swarm_id:?}")))?;
        check_gen_epoch(cur_gen, sw.swarm_epoch, expected_gen, expected_epoch)?;
        if sw.status != SwarmStatus::Active {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "swarm {swarm_id:?} cannot prepare collect from state {:?}",
                    sw.status
                ),
                false,
            ));
        }
        let collect_id = mint_collect_id(swarm_id, sw.swarm_epoch).map_err(infra_err)?;
        sw.status = SwarmStatus::Collecting;
        sw.active_collect_id = collect_id.clone();
        sw.updated_at = Utc::now();
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(collect_id)
    }

    /// Serialized with `finalize` under `pub_mu` + OS flock. Bumps `swarm_epoch`
    /// and invalidates any in-flight `collect_id` and late slices.
    pub fn abort(
        &self,
        swarm_id: &str,
        expected_gen: Counter,
        expected_epoch: Counter,
        reason: &str,
        pin_expires_at: Option<DateTime<Utc>>,
    ) -> Result<SwarmRecord, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        let cur_gen = st.repo_generation;
        let sw = st
            .swarms
            .get_mut(swarm_id)
            .ok_or_else(|| infra_err(format!("swarmwriter: unknown swarm {swarm_id:?}")))?;
        check_gen_epoch(cur_gen, sw.swarm_epoch, expected_gen, expected_epoch)?;
        if sw.status == SwarmStatus::Finalized {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_AUTHORITATIVE_CONFLICT,
                format!("swarm {swarm_id:?} already finalized; cannot abort"),
                false,
            ));
        }
        if sw.status == SwarmStatus::Aborted {
            return Ok(sw.clone());
        }
        if !sw.active_collect_id.is_empty() {
            let old = std::mem::take(&mut sw.active_collect_id);
            sw.invalidated_collect_ids.push(old);
        }
        sw.swarm_epoch = Counter(sw.swarm_epoch.0 + 1);
        sw.status = SwarmStatus::Aborted;
        sw.abort_reason = reason.to_string();
        if let Some(t) = pin_expires_at {
            sw.pin_expires_at = Some(t);
        }
        sw.updated_at = Utc::now();
        let out = sw.clone();
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(out)
    }

    /// Serialized with `abort` under `pub_mu` + OS flock. Enforces protected
    /// branch `refs/heads/*`, DSSE-signed `AdmissionReceipt`, expiry & trust epoch,
    /// all 3 fencing identities, exact sole parent, write-once binding, durable
    /// one-use waiver consumption, and crash-safe reconciliation of
    /// `pending_ref_update` records before any cleanup.
    pub fn finalize(&self, req: FinalizeRequest<'_>) -> Result<PublishedAdmissionRecord, OathError> {
        if req.collect_id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "finalize requires non-empty collect_id",
                false,
            ));
        }
        if !req.target_ref.starts_with("refs/heads/") || !is_valid_git_ref_name(req.target_ref) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("target_ref {:?} must be a valid protected branch ref under refs/heads/", req.target_ref),
                false,
            ));
        }
        let Some(env) = req.receipt_envelope else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "finalize requires a DSSE-signed AdmissionReceipt envelope",
                false,
            ));
        };
        let now = req.now.unwrap_or_else(Utc::now);

        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;

        let (allowed_signers, active_trust_epoch) = {
            let ts = self.trust.lock().unwrap_or_else(|e| e.into_inner());
            (ts.allowed_signers.clone(), ts.active_trust_epoch)
        };
        if allowed_signers.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "finalize refused: no allowed signers configured for admission receipt verification",
                false,
            ));
        }

        let mut st = self.load_state_unlocked().map_err(infra_err)?;

        // Cryptographic DSSE verification under oath-admission-v1 with role allowlist.
        let (stmt, _) = verify_envelope_quorum(
            env,
            SSHSIG_NAMESPACE_ADMISSION,
            &allowed_signers,
            ALLOWED_ADMISSION_ROLES,
            1,
            now,
        )?;
        if stmt.predicate_type != PREDICATE_TYPE_ADMISSION {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "expected predicateType {:?}, got {:?}",
                    PREDICATE_TYPE_ADMISSION, stmt.predicate_type
                ),
                false,
            ));
        }
        let pred_bytes = stmt.predicate.get().as_bytes();
        let pred_hex = sha256_hex(pred_bytes);
        let subject_matched = stmt.subject.iter().any(|subj| {
            subj.digest
                .get("sha256")
                .is_some_and(|d| d.eq_ignore_ascii_case(&pred_hex))
        });
        if !subject_matched {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "admission envelope subject sha256 does not bind receipt predicate digest",
                false,
            ));
        }

        let rec = validate_admission_receipt(pred_bytes)?;
        if rec.status != GateStatus::Eligible {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("finalize requires eligible receipt, got {:?}", rec.status),
                false,
            ));
        }
        let Some(expires_at) = rec.expires_at else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "finalize requires admission receipt with explicit expires_at",
                false,
            ));
        };
        if now >= expires_at {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_AUTHORITATIVE_CONFLICT,
                "admission receipt has expired",
                false,
            ));
        }
        if active_trust_epoch.0 == 0 || rec.trust_epoch != active_trust_epoch {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "admission receipt trust_epoch {} does not match active trust_epoch {}",
                    rec.trust_epoch.0, active_trust_epoch.0
                ),
                false,
            ));
        }
        let (_, rec_digest) = canonical_json_and_sha256(&rec)?;
        if !req.expected_receipt_digest.is_empty() && req.expected_receipt_digest != rec_digest {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "receipt digest mismatch",
                false,
            ));
        }

        // Normalize and deduplicate waiver_refs.
        let mut waiver_ids = Vec::new();
        let mut seen_waiver = BTreeSet::new();
        if let Some(refs) = &rec.waiver_refs {
            for raw_wid in refs {
                let wid = raw_wid.trim();
                if wid.is_empty() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_WAIVER_INVALID,
                        "admission receipt contains empty waiver_ref",
                        false,
                    ));
                }
                if seen_waiver.insert(wid.to_string()) {
                    waiver_ids.push(wid.to_string());
                }
            }
        }
        let b_key = binding_key_string(
            &rec.project_id,
            req.target_ref,
            &rec.base_commit,
            &rec.candidate_commit,
        );

        // Idempotency and crash-recovery reconciliation for existing collect_id.
        if let Some(mut existing) = st.published_by_collect_id.get(req.collect_id).cloned() {
            if existing.swarm_id != req.swarm_id
                || existing.target_ref != req.target_ref
                || existing.receipt_digest != rec_digest
                || existing.repo_generation != req.expected_gen
                || existing.swarm_epoch != req.expected_epoch
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!(
                        "collect_id {:?} already recorded with conflicting inputs",
                        req.collect_id
                    ),
                    false,
                ));
            }
            if existing.state == "published" {
                return Ok(existing);
            }
            // Reconcile pending_ref_update against live target_ref BEFORE any ref update or cleanup.
            let git = self.open_git()?;
            let live_oid = git.resolve_rev_cli(req.target_ref).map_err(|e| {
                OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "cannot reconcile pending collect_id {:?}: rev-parse {} failed: {e}",
                        req.collect_id, req.target_ref
                    ),
                    true,
                )
            })?;
            let cand_oid =
                Oid::from_hex_for_kind(&existing.candidate_commit, git.hash_kind())?;
            let landed = live_oid == cand_oid
                || git.is_ancestor(cand_oid, live_oid).unwrap_or(false);
            if landed {
                existing.state = "published".to_string();
                st.published_by_collect_id
                    .insert(req.collect_id.to_string(), existing.clone());
                st.bindings_by_key.insert(b_key, rec_digest);
                for wid in &waiver_ids {
                    st.consumed_waivers.insert(wid.clone(), true);
                }
                if let Some(sw) = st.swarms.get_mut(req.swarm_id) {
                    sw.status = SwarmStatus::Finalized;
                    sw.published_collect_id = req.collect_id.to_string();
                    sw.active_collect_id.clear();
                    if let Some(t) = req.pin_expires_at {
                        sw.pin_expires_at = Some(t);
                    }
                    sw.updated_at = now;
                }
                self.save_state_unlocked(&st).map_err(infra_err)?;
                return Ok(existing);
            }
            if live_oid.to_hex_string() != existing.base_commit {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_HEAD_ADVANCED,
                    format!(
                        "pending finalize for collect_id {:?} cannot proceed: {} moved to {}",
                        req.collect_id, req.target_ref, live_oid
                    ),
                    false,
                ));
            }
        }

        let cur_gen = st.repo_generation;
        let is_retry_same_collect = st.published_by_collect_id.contains_key(req.collect_id);
        let (swarm_epoch, base_commit) = {
            let sw = st
                .swarms
                .get(req.swarm_id)
                .ok_or_else(|| infra_err(format!("swarmwriter: unknown swarm {:?}", req.swarm_id)))?;
            check_gen_epoch(cur_gen, sw.swarm_epoch, req.expected_gen, req.expected_epoch)?;
            if sw.invalidated_collect_ids.iter().any(|c| c == req.collect_id) {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!("collect_id {:?} was invalidated by abort", req.collect_id),
                    false,
                ));
            }
            if sw.status != SwarmStatus::Collecting || sw.active_collect_id != req.collect_id {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!(
                        "swarm {:?} not collecting with collect_id {:?} (status={:?} active={:?})",
                        req.swarm_id, req.collect_id, sw.status, sw.active_collect_id
                    ),
                    false,
                ));
            }
            (sw.swarm_epoch, sw.base_commit.clone())
        };
        if rec.target_ref != req.target_ref || rec.base_commit != base_commit {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                "receipt target_ref or base_commit does not match swarm",
                false,
            ));
        }

        let git = self.open_git()?;
        let cand_oid = Oid::from_hex_for_kind(&rec.candidate_commit, git.hash_kind())?;
        let base_oid = Oid::from_hex_for_kind(&rec.base_commit, git.hash_kind())?;
        let cand_snap = git.open_commit(cand_oid)?;
        let actual_tree = cand_snap.tree_oid.to_hex_string();
        if actual_tree != rec.candidate_tree {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "candidate tree mismatch: got {actual_tree} want {}",
                    rec.candidate_tree
                ),
                false,
            ));
        }

        // Exact sole parent: commit_parents(C) == [B] (R49, §6).
        let parents = git.commit_parents(cand_oid)?;
        if parents.len() != 1 || parents[0] != base_oid {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SPEC_MISMATCH,
                format!(
                    "candidate {} must have exact sole parent {}, got {parents:?}",
                    rec.candidate_commit, rec.base_commit
                ),
                false,
            ));
        }

        // Write-once binding per (project, ref, B, C) (R50).
        let mut binding_created = false;
        if let Some(existing_digest) = st.bindings_by_key.get(&b_key) {
            if existing_digest != &rec_digest {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_RECEIPT_ALREADY_BOUND,
                    format!(
                        "binding slot already bound to digest {existing_digest:?}, rejecting {rec_digest:?}"
                    ),
                    false,
                ));
            }
        } else {
            binding_created = true;
        }

        // Durable one-use waiver verification (R47).
        let mut newly_consumed = Vec::new();
        if !is_retry_same_collect {
            for wid in &waiver_ids {
                if st.consumed_waivers.get(wid).copied().unwrap_or(false) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_WAIVER_ALREADY_CONSUMED,
                        format!("one-use waiver {wid:?} has already been consumed"),
                        false,
                    ));
                }
                newly_consumed.push(wid.clone());
            }
        }

        // Persist pending record, write-once binding, and consumed waivers BEFORE ref CAS.
        let mut pub_rec = if is_retry_same_collect {
            st.published_by_collect_id[req.collect_id].clone()
        } else {
            st.next_seq = Counter(st.next_seq.0 + 1);
            PublishedAdmissionRecord {
                transition_seq: st.next_seq,
                swarm_id: req.swarm_id.to_string(),
                target_ref: req.target_ref.to_string(),
                base_commit: rec.base_commit.clone(),
                candidate_commit: rec.candidate_commit.clone(),
                candidate_tree: actual_tree,
                repo_generation: cur_gen,
                swarm_epoch,
                collect_id: req.collect_id.to_string(),
                receipt_digest: rec_digest.clone(),
                receipt: rec,
                state: "pending_ref_update".to_string(),
                published_at: now,
            }
        };
        st.published_by_collect_id
            .insert(req.collect_id.to_string(), pub_rec.clone());
        st.bindings_by_key.insert(b_key.clone(), rec_digest);
        for wid in &newly_consumed {
            st.consumed_waivers.insert(wid.clone(), true);
        }
        self.save_state_unlocked(&st).map_err(infra_err)?;

        // Atomically advance target_ref: B -> C.
        if let Err(cas_err) =
            git.conditional_update_ref(req.target_ref, cand_oid, Some(base_oid))
        {
            // NEVER delete pending_ref_update without proving C did NOT land on target_ref.
            if let Ok(live_oid) = git.resolve_rev_cli(req.target_ref) {
                let landed = live_oid == cand_oid;
                let anc_res = if landed {
                    Ok(true)
                } else {
                    git.is_ancestor(cand_oid, live_oid)
                };
                match anc_res {
                    Ok(true) => {
                        pub_rec.state = "published".to_string();
                        st.published_by_collect_id
                            .insert(req.collect_id.to_string(), pub_rec.clone());
                        if let Some(sw) = st.swarms.get_mut(req.swarm_id) {
                            sw.status = SwarmStatus::Finalized;
                            sw.published_collect_id = req.collect_id.to_string();
                            sw.active_collect_id.clear();
                            if let Some(t) = req.pin_expires_at {
                                sw.pin_expires_at = Some(t);
                            }
                            sw.updated_at = now;
                        }
                        self.save_state_unlocked(&st).map_err(infra_err)?;
                        return Ok(pub_rec);
                    }
                    Ok(false) => {
                        st.published_by_collect_id.remove(req.collect_id);
                        if binding_created {
                            st.bindings_by_key.remove(&b_key);
                        }
                        for wid in &newly_consumed {
                            st.consumed_waivers.remove(wid);
                        }
                        let _ = self.save_state_unlocked(&st);
                    }
                    Err(_) => {}
                }
            }
            return Err(cas_err.into());
        }

        pub_rec.state = "published".to_string();
        st.published_by_collect_id
            .insert(req.collect_id.to_string(), pub_rec.clone());
        if let Some(sw) = st.swarms.get_mut(req.swarm_id) {
            sw.status = SwarmStatus::Finalized;
            sw.published_collect_id = req.collect_id.to_string();
            sw.active_collect_id.clear();
            if let Some(t) = req.pin_expires_at {
                sw.pin_expires_at = Some(t);
            }
            sw.updated_at = now;
        }
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(pub_rec)
    }

    /// Reconciles derived swarm status against actual published transition history
    /// on `target_ref` after an interruption/crash.
    pub fn recover_derived_state(&self, target_ref: &str) -> Result<RecoveryReport, OathError> {
        let git = self.open_git()?;
        let live_oid = git.resolve_rev_cli(target_ref)?;
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;

        let mut report = RecoveryReport {
            target_ref: target_ref.to_string(),
            live_target_commit: live_oid.to_hex_string(),
            recovered_swarms: Vec::new(),
            verified_records: 0,
        };
        let mut dirty = false;
        let keys: Vec<String> = st.published_by_collect_id.keys().cloned().collect();
        for k in keys {
            let mut pub_rec = st.published_by_collect_id[&k].clone();
            if pub_rec.target_ref != target_ref {
                continue;
            }
            let cand_oid =
                Oid::from_hex_for_kind(&pub_rec.candidate_commit, git.hash_kind())?;
            let landed = cand_oid == live_oid
                || git.is_ancestor(cand_oid, live_oid).unwrap_or(false);
            if landed {
                report.verified_records += 1;
                if pub_rec.state != "published" {
                    pub_rec.state = "published".to_string();
                    st.published_by_collect_id.insert(k.clone(), pub_rec.clone());
                    dirty = true;
                }
                if let Some(sw) = st.swarms.get_mut(&pub_rec.swarm_id)
                    && sw.status != SwarmStatus::Finalized
                {
                    sw.status = SwarmStatus::Finalized;
                    sw.published_collect_id = pub_rec.collect_id;
                    sw.active_collect_id.clear();
                    sw.updated_at = Utc::now();
                    report.recovered_swarms.push(pub_rec.swarm_id);
                    dirty = true;
                }
            }
        }
        if dirty {
            self.save_state_unlocked(&st).map_err(infra_err)?;
        }
        Ok(report)
    }

    /// Deletes a swarm pin ONLY after re-verifying ownership, swarm membership,
    /// terminal state (`finalized` or `aborted`), and expiry (`now >= pin_expires_at`).
    pub fn release_pin(
        &self,
        swarm_id: &str,
        ref_name: &str,
        caller_owner: &str,
        now: DateTime<Utc>,
    ) -> Result<(), OathError> {
        validate_id("swarmID", swarm_id)?;
        let expected_prefix = format!("{SWARM_REF_PREFIX}{swarm_id}/");
        if !ref_name.starts_with(&expected_prefix) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!("ref {ref_name:?} does not belong to swarm {swarm_id:?}"),
                false,
            ));
        }

        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        let sw = st
            .swarms
            .get_mut(swarm_id)
            .ok_or_else(|| infra_err(format!("swarmwriter: unknown swarm {swarm_id:?}")))?;
        if caller_owner.is_empty() || caller_owner != sw.owner {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!("caller {caller_owner:?} is not owner of swarm {swarm_id:?}"),
                false,
            ));
        }
        if sw.status != SwarmStatus::Finalized && sw.status != SwarmStatus::Aborted {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "cannot release pin while swarm {swarm_id:?} is in non-terminal state {:?}",
                    sw.status
                ),
                false,
            ));
        }
        if sw.pin_expires_at.is_none_or(|exp| now < exp) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!("cannot release pin for swarm {swarm_id:?} before expiry"),
                false,
            ));
        }
        let pin = sw
            .pins
            .get_mut(ref_name)
            .ok_or_else(|| infra_err(format!("swarmwriter: unknown pin {ref_name:?} for swarm {swarm_id:?}")))?;
        if pin.released {
            return Ok(());
        }
        self.delete_ref_conditional(ref_name, &pin.commit_oid)?;
        pin.released = true;
        sw.updated_at = now;
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(())
    }

    /// Verifies that every non-released pin for `swarm_id` remains reachable via
    /// `git rev-list` and counts retained receipts and audit records.
    pub fn protect_from_gc(&self, swarm_id: &str) -> Result<GCProtectionReport, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let st = self.load_state_unlocked().map_err(infra_err)?;
        let sw = st
            .swarms
            .get(swarm_id)
            .ok_or_else(|| infra_err(format!("swarmwriter: unknown swarm {swarm_id:?}")))?;

        let mut report = GCProtectionReport {
            swarm_id: swarm_id.to_string(),
            reachable_pins: Vec::new(),
            missing_pins: Vec::new(),
            retained_receipts: st.published_by_collect_id.len(),
            retained_audit_refs: st.retained_audit_ids.len(),
        };
        let git_dir = &self.git_dir;
        for (name, pin) in &sw.pins {
            if pin.released {
                continue;
            }
            match run_hardened_git(git_dir, None, false, &["rev-list", "-n", "1", name]) {
                Ok(out)
                    if out.status.success()
                        && String::from_utf8_lossy(&out.stdout).trim() == pin.commit_oid =>
                {
                    report.reachable_pins.push(name.clone());
                }
                _ => report.missing_pins.push(name.clone()),
            }
        }
        Ok(report)
    }

    /// Registers an audit record ID that GC must preserve.
    pub fn record_retained_audit_id(&self, audit_id: &str) -> Result<(), OathError> {
        if audit_id.trim().is_empty() {
            return Err(infra_err("swarmwriter: auditID must not be empty"));
        }
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let mut st = self.load_state_unlocked().map_err(infra_err)?;
        if st.retained_audit_ids.iter().any(|e| e == audit_id) {
            return Ok(());
        }
        st.retained_audit_ids.push(audit_id.to_string());
        self.save_state_unlocked(&st).map_err(infra_err)?;
        Ok(())
    }

    pub fn get_swarm(&self, swarm_id: &str) -> Result<Option<SwarmRecord>, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let st = self.load_state_unlocked().map_err(infra_err)?;
        Ok(st.swarms.get(swarm_id).cloned())
    }

    pub fn get_published_by_collect_id(
        &self,
        collect_id: &str,
    ) -> Result<Option<PublishedAdmissionRecord>, OathError> {
        let _pub = self.pub_mu.lock().unwrap_or_else(|e| e.into_inner());
        let _flock = lock_file_exclusive(&self.state_lock_path).map_err(infra_err)?;
        let st = self.load_state_unlocked().map_err(infra_err)?;
        Ok(st.published_by_collect_id.get(collect_id).cloned())
    }

    /// Writes an unrelated witness record using the physically separate witness
    /// store and lock. NEVER acquires `pub_mu` or `state_lock_path`.
    pub fn record_witness(&self, w: WitnessRecord) -> Result<(), String> {
        self.witness.append(w)
    }

    /// Reads witness records using ONLY the witness lock.
    pub fn list_witnesses(&self) -> Result<Vec<WitnessRecord>, String> {
        self.witness.list()
    }

    fn open_git(&self) -> Result<GitSession, OathError> {
        Ok(GitSession::open(&self.repo_root)?)
    }

    fn resolve_commit_oid(&self, rev: &str) -> Result<Oid, OathError> {
        let git = self.open_git()?;
        let oid = git.resolve_rev_cli(rev)?;
        let _ = git.open_commit(oid)?;
        Ok(oid)
    }

    fn delete_ref_conditional(&self, ref_name: &str, expected_old_oid: &str) -> Result<(), OathError> {
        let mut stdin = Vec::with_capacity(64 + ref_name.len() + expected_old_oid.len());
        stdin.extend_from_slice(b"start\0delete ");
        stdin.extend_from_slice(ref_name.as_bytes());
        stdin.push(0);
        stdin.extend_from_slice(expected_old_oid.to_ascii_lowercase().as_bytes());
        stdin.push(0);
        stdin.extend_from_slice(b"prepare\0commit\0");

        let out = run_hardened_git(
            &self.git_dir,
            Some(&stdin),
            false,
            &["update-ref", "--stdin", "-z"],
        )?;
        if !out.status.success() {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_HEAD_ADVANCED,
                format!(
                    "delete ref {ref_name} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                false,
            ));
        }
        Ok(())
    }

    fn load_state_unlocked(&self) -> Result<PersistedSwarmState, String> {
        reject_direct_symlink(&self.state_path, "state path")?;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(&self.state_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PersistedSwarmState::default()),
            Err(e) => return Err(format!("swarmwriter: read state: {e}")),
        };
        let mut data = Vec::new();
        file.take((MAX_STATE_BYTES as u64) + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("swarmwriter: read state: {e}"))?;
        if data.len() > MAX_STATE_BYTES {
            return Err(format!("swarmwriter: state exceeds {MAX_STATE_BYTES} byte cap"));
        }
        if data.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(PersistedSwarmState::default());
        }
        let st: PersistedSwarmState =
            decode_strict_json(&data).map_err(|e| format!("swarmwriter: decode state: {e}"))?;
        if st.schema_version != SCHEMA_VERSION_SWARM_STATE {
            return Err(format!(
                "swarmwriter: unsupported state schema {:?}",
                st.schema_version
            ));
        }
        Ok(st)
    }

    fn save_state_unlocked(&self, st: &PersistedSwarmState) -> Result<(), String> {
        let raw = serde_json::to_vec(st).map_err(|e| format!("swarmwriter: marshal state: {e}"))?;
        let canon =
            canonicalize_json(&raw).map_err(|e| format!("swarmwriter: canonicalize state: {e}"))?;
        write_file_atomic(&self.state_path, &canon, 0o600)
    }
}

fn infra_err(msg: impl Into<String>) -> OathError {
    OathError::gate(GateStatus::Inconclusive, REASON_INFRA_FAULT, msg, false)
}

fn check_gen_epoch(
    cur_gen: Counter,
    cur_epoch: Counter,
    exp_gen: Counter,
    exp_epoch: Counter,
) -> Result<(), OathError> {
    if exp_gen != cur_gen {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_AUTHORITATIVE_CONFLICT,
            format!("stale repo_generation: got {} want {}", exp_gen.0, cur_gen.0),
            false,
        ));
    }
    if exp_epoch != cur_epoch {
        return Err(OathError::gate(
            GateStatus::Stale,
            REASON_AUTHORITATIVE_CONFLICT,
            format!("stale swarm_epoch: got {} want {}", exp_epoch.0, cur_epoch.0),
            false,
        ));
    }
    Ok(())
}

fn mint_collect_id(swarm_id: &str, epoch: Counter) -> Result<String, String> {
    let mut rnd = [0u8; 16];
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(&mut rnd)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(format!("collect-{swarm_id}-e{}-{}", epoch.0, hex::encode(rnd)))
}

fn validate_id(kind: &str, id: &str) -> Result<(), OathError> {
    if id.is_empty()
        || id.len() > 128
        || id.contains("..")
        || id.starts_with('-')
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("swarmwriter: invalid {kind} {id:?}"),
            false,
        ));
    }
    Ok(())
}

fn binding_key_string(
    project_id: &str,
    target_ref: &str,
    base_commit: &str,
    candidate_commit: &str,
) -> String {
    serde_json::to_string(&[project_id, target_ref, base_commit, candidate_commit])
        .unwrap_or_default()
}

fn absolutize(p: &Path) -> Result<PathBuf, String> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .map_err(|e| format!("current_dir: {e}"))
    }
}

fn clean_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolves symlinks using the longest existing ancestor so non-existent leaf
/// files under symlinked directories are still canonicalized.
fn resolve_path_with_symlinks(p: &Path) -> Result<PathBuf, String> {
    let clean = clean_lexical(p);
    let mut tail = Vec::new();
    let mut cur = clean.as_path();
    loop {
        match fs::canonicalize(cur) {
            Ok(mut resolved) => {
                for seg in tail.into_iter().rev() {
                    resolved.push(seg);
                }
                return Ok(clean_lexical(&resolved));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let Some(parent) = cur.parent() else {
                    return Ok(clean);
                };
                if parent == cur {
                    return Ok(clean);
                }
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                }
                cur = parent;
            }
            Err(e) => {
                return Err(format!("swarmwriter: eval symlinks {:?}: {e}", cur.display()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::witness::MAX_WITNESS_STORE_BYTES;
    use chrono::TimeZone;
    use oath_core::{
        is_allowlisted_reason_code, AssuranceDimensions, AssignmentSnapshot, AuthoritativeView,
        CaseOutcomeStatus, DiagnosticFinding, InTotoStatement, InTotoSubject, Inventory,
        InventoryCase, IsolationTier, ObservedCase, PlatformRule, IN_TOTO_STATEMENT_TYPE_V1,
        REASON_REQUIRED_CASE_FAILED, SCHEMA_VERSION_ADMISSION,
    };
    use oath_evidence::dsse::sign_statement;
    use oath_evidence::keys::{generate_ed25519_keypair, parse_openssh_public_key};
    use serde_json::value::RawValue;
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use std::process::{Command, Stdio};
    use std::sync::{mpsc, Arc};
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    fn run_git_test(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    struct SwarmRepo {
        _dir: TempDir,
        path: PathBuf,
        base_oid: String,
        slice_a: String,
        slice_b: String,
        cand_oid: String,
        cand_tree: String,
    }

    fn init_swarm_repo() -> SwarmRepo {
        let dir = TempDir::new().unwrap();
        let p = dir.path().to_path_buf();
        run_git_test(&p, &["init", "-b", "main"]);
        fs::write(p.join("base.txt"), "base\n").unwrap();
        run_git_test(&p, &["add", "."]);
        run_git_test(&p, &["commit", "-m", "base"]);
        let base_oid = run_git_test(&p, &["rev-parse", "HEAD"]);

        run_git_test(&p, &["checkout", "--detach", &base_oid]);
        fs::write(p.join("slice-a.txt"), "slice-a\n").unwrap();
        run_git_test(&p, &["add", "."]);
        run_git_test(&p, &["commit", "-m", "slice A"]);
        let slice_a = run_git_test(&p, &["rev-parse", "HEAD"]);

        run_git_test(&p, &["checkout", "--detach", &base_oid]);
        fs::write(p.join("slice-b.txt"), "slice-b\n").unwrap();
        run_git_test(&p, &["add", "."]);
        run_git_test(&p, &["commit", "-m", "slice B"]);
        let slice_b = run_git_test(&p, &["rev-parse", "HEAD"]);

        run_git_test(&p, &["checkout", "--detach", &base_oid]);
        fs::write(p.join("slice-a.txt"), "slice-a\n").unwrap();
        fs::write(p.join("slice-b.txt"), "slice-b\n").unwrap();
        run_git_test(&p, &["add", "."]);
        run_git_test(&p, &["commit", "-m", "candidate C"]);
        let cand_oid = run_git_test(&p, &["rev-parse", "HEAD"]);
        let cand_tree = run_git_test(&p, &["rev-parse", "HEAD^{tree}"]);

        run_git_test(&p, &["checkout", "main"]);
        SwarmRepo {
            _dir: dir,
            path: p,
            base_oid,
            slice_a,
            slice_b,
            cand_oid,
            cand_tree,
        }
    }

    struct TestPublisher {
        signer: SignerIdentity,
        sign_fn: Box<dyn Fn(&InTotoStatement) -> DSSEEnvelope>,
    }

    fn make_test_publisher(principal: &str, role: &str, revoked: bool) -> TestPublisher {
        let (_, priv_key, pub_ssh) = generate_ed25519_keypair();
        let (_, key_id) = parse_openssh_public_key(&pub_ssh).unwrap();
        let kid = key_id.clone();
        let signer = SignerIdentity {
            principal: principal.to_string(),
            key_id,
            public_key: pub_ssh,
            role: role.to_string(),
            namespaces: vec![SSHSIG_NAMESPACE_ADMISSION.to_string()],
            revoked,
            valid_after: None,
            valid_before: None,
        };
        TestPublisher {
            signer,
            sign_fn: Box::new(move |stmt| {
                sign_statement(stmt, SSHSIG_NAMESPACE_ADMISSION, &kid, &priv_key).unwrap()
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_eligible_receipt_env(
        pub_s: &TestPublisher,
        target_ref: &str,
        base_oid: &str,
        cand_oid: &str,
        cand_tree: &str,
        now: DateTime<Utc>,
        expires_at: Option<DateTime<Utc>>,
        epoch: Counter,
        waivers: Option<Vec<String>>,
    ) -> (DSSEEnvelope, Vec<u8>, String) {
        let inv = Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "core".to_string(),
            platform: "linux/amd64".to_string(),
            cases: vec![InventoryCase {
                id: "pkg::TestOne".to_string(),
                suite: "pkg".to_string(),
                leaf: "TestOne".to_string(),
                param_id: String::new(),
                purpose: "unit".to_string(),
                profile: "core".to_string(),
                platform_rule: PlatformRule {
                    required_platforms: Some(vec!["linux/amd64".to_string()]),
                    excluded_platforms: None,
                },
                commitment: AssuranceDimensions {
                    min_isolation_tier: 1,
                    oracle_independence: "protected_blackbox".to_string(),
                    evidence_kind: "go_test_json".to_string(),
                    coverage_mode: "enumerated".to_string(),
                    ..Default::default()
                },
                claim_ids: None,
            }],
        };
        let rec = AdmissionReceipt {
            schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
            project_id: "proj-swarm".to_string(),
            target_ref: target_ref.to_string(),
            base_commit: base_oid.to_string(),
            candidate_commit: cand_oid.to_string(),
            candidate_tree: cand_tree.to_string(),
            source_manifest_digest: "a".repeat(64),
            view: AuthoritativeView {
                mode: "git_only".to_string(),
                base_commit: base_oid.to_string(),
                ledger_commit: String::new(),
                regression_set_revision: String::new(),
                regression_set_digest: String::new(),
                view_digest: "b".repeat(64),
            },
            active_policy_digest: "c".repeat(64),
            proposed_policy_digest: "c".repeat(64),
            expected_spec_digest: "d".repeat(64),
            actual_spec_digest: "d".repeat(64),
            spec_lineage_digest: String::new(),
            trust_epoch: epoch,
            required_signers: Some(vec![pub_s.signer.principal.clone()]),
            assignment_snapshot: AssignmentSnapshot {
                snapshot_id: "snap-1".to_string(),
                authoritative_lookup: true,
                authoritative_absent: true,
                assignments: None,
            },
            required_profiles: Some(vec!["core".to_string()]),
            required_verifiers: Some(vec!["go-test".to_string()]),
            expected_inventory: inv.clone(),
            observed_cases: Some(vec![ObservedCase {
                id: "pkg::TestOne".to_string(),
                package: "pkg".to_string(),
                test: "TestOne".to_string(),
                leaf: "TestOne".to_string(),
                purpose: "unit".to_string(),
                status: CaseOutcomeStatus::Pass,
                duration_ms: Counter(0),
                terminal_count: Counter(1),
                platform: "linux/amd64".to_string(),
                independent: true,
                event_id: String::new(),
                diagnostic: String::new(),
            }]),
            next_inventory: inv,
            sealed_group_ids: Some(vec!["grp-1".to_string()]),
            sealed_run_ids: Some(vec!["run-1".to_string()]),
            design_evidence_digests: None,
            impl_evidence_digests: Some(vec!["e".repeat(64)]),
            approval_refs: None,
            waiver_refs: waivers,
            revocation_check_digest: String::new(),
            expires_at,
            status: GateStatus::Eligible,
            issued_at: now,
        };
        let (canon, digest) = canonical_json_and_sha256(&rec).unwrap();
        let pred = RawValue::from_string(String::from_utf8(canon.clone()).unwrap()).unwrap();
        let mut digest_map = BTreeMap::new();
        digest_map.insert("sha256".to_string(), digest.clone());
        let stmt = InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: rec.project_id.clone(),
                digest: digest_map,
            }],
            predicate_type: PREDICATE_TYPE_ADMISSION.to_string(),
            predicate: pred,
        };
        let env = (pub_s.sign_fn)(&stmt);
        (env, canon, digest)
    }

    #[test]
    fn mode_c_lifecycle_pause_resume_gc_late_slice_idempotency_and_pin_release() {
        let sr = init_swarm_repo();
        let pub_s = make_test_publisher("pub-alice", "publisher", false);
        let tmp = TempDir::new().unwrap();
        let coord = Coordinator::with_config(CoordinatorConfig {
            repo_root: sr.path.clone(),
            state_path: tmp.path().join("swarm-state.json"),
            witness_path: tmp.path().join("witness-store.json"),
            allowed_signers: vec![pub_s.signer.clone()],
            active_trust_epoch: Counter(1),
        })
        .unwrap();

        coord.record_retained_audit_id("audit-retained-001").unwrap();

        let sw = coord.create_swarm("swarm-1", &sr.base_oid, "owner-alice").unwrap();
        assert_eq!(sw.repo_generation, Counter(1));
        assert_eq!(sw.swarm_epoch, Counter(1));
        assert_eq!(sw.status, SwarmStatus::Active);

        coord
            .submit_slice("swarm-1", "peer-a", &sr.slice_a, Counter(1), Counter(1))
            .unwrap();
        coord
            .submit_slice("swarm-1", "peer-b", &sr.slice_b, Counter(1), Counter(1))
            .unwrap();

        // Reject stale repo_generation and stale swarm_epoch.
        assert!(coord
            .submit_slice("swarm-1", "peer-c", &sr.slice_a, Counter(99), Counter(1))
            .is_err());
        assert!(coord
            .submit_slice("swarm-1", "peer-c", &sr.slice_a, Counter(1), Counter(99))
            .is_err());

        // Pause preserves all pins; aggressive gc --prune=now keeps everything reachable!
        coord.pause("swarm-1", Counter(1), Counter(1)).unwrap();
        run_git_test(&sr.path, &["gc", "--prune=now", "--quiet"]);

        let gc_rep = coord.protect_from_gc("swarm-1").unwrap();
        assert!(gc_rep.missing_pins.is_empty());
        assert_eq!(gc_rep.reachable_pins.len(), 3);
        assert_eq!(gc_rep.retained_audit_refs, 1);

        coord.resume("swarm-1", Counter(1), Counter(1)).unwrap();
        let collect_id = coord
            .prepare_collect("swarm-1", Counter(1), Counter(1))
            .unwrap();

        // Late slice rejected once collecting.
        assert!(coord
            .submit_slice("swarm-1", "peer-late", &sr.slice_a, Counter(1), Counter(1))
            .is_err());

        let now = Utc.with_ymd_and_hms(2027, 1, 1, 3, 0, 0).unwrap();
        let expiry = now + chrono::Duration::hours(1);
        let slice_a_pin = format!("{SWARM_REF_PREFIX}swarm-1/slices/peer-a");
        assert!(coord
            .release_pin(
                "swarm-1",
                &slice_a_pin,
                "owner-alice",
                now + chrono::Duration::hours(2)
            )
            .is_err());

        let (receipt_env, _, receipt_digest) = make_eligible_receipt_env(
            &pub_s,
            "refs/heads/main",
            &sr.base_oid,
            &sr.cand_oid,
            &sr.cand_tree,
            now,
            Some(expiry),
            Counter(1),
            None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "swarm-1",
                target_ref: "refs/heads/main",
                expected_gen: Counter(1),
                expected_epoch: Counter(1),
                collect_id: "wrong-collect-id",
                receipt_envelope: Some(&receipt_env),
                expected_receipt_digest: &receipt_digest,
                pin_expires_at: Some(expiry),
                now: Some(now),
            })
            .is_err());

        let pub1 = coord
            .finalize(FinalizeRequest {
                swarm_id: "swarm-1",
                target_ref: "refs/heads/main",
                expected_gen: Counter(1),
                expected_epoch: Counter(1),
                collect_id: &collect_id,
                receipt_envelope: Some(&receipt_env),
                expected_receipt_digest: &receipt_digest,
                pin_expires_at: Some(expiry),
                now: Some(now),
            })
            .unwrap();
        assert_eq!(pub1.collect_id, collect_id);
        assert_eq!(pub1.candidate_commit, sr.cand_oid);
        assert_eq!(
            run_git_test(&sr.path, &["rev-parse", "refs/heads/main"]),
            sr.cand_oid
        );

        let stored = coord.get_published_by_collect_id(&collect_id).unwrap().unwrap();
        assert_eq!(stored.collect_id, collect_id);

        // Idempotent repeat Finalize.
        let pub2 = coord
            .finalize(FinalizeRequest {
                swarm_id: "swarm-1",
                target_ref: "refs/heads/main",
                expected_gen: Counter(1),
                expected_epoch: Counter(1),
                collect_id: &collect_id,
                receipt_envelope: Some(&receipt_env),
                expected_receipt_digest: &receipt_digest,
                pin_expires_at: Some(expiry),
                now: Some(now),
            })
            .unwrap();
        assert_eq!(pub2.transition_seq, pub1.transition_seq);
        assert_eq!(pub2.receipt_digest, pub1.receipt_digest);

        // Abort after finalize rejected.
        assert!(coord
            .abort("swarm-1", Counter(1), Counter(1), "too late", None)
            .is_err());

        // Pin release enforces ownership AND expiry.
        assert!(coord
            .release_pin(
                "swarm-1",
                &slice_a_pin,
                "mallory",
                now + chrono::Duration::hours(2)
            )
            .is_err());
        assert!(coord
            .release_pin(
                "swarm-1",
                &slice_a_pin,
                "owner-alice",
                now + chrono::Duration::minutes(30)
            )
            .is_err());
        coord
            .release_pin("swarm-1", &slice_a_pin, "owner-alice", expiry)
            .unwrap();
    }

    #[test]
    fn abort_racing_finalize_and_witness_isolation_and_recovery() {
        let sr = init_swarm_repo();
        let pub_s = make_test_publisher("pub-bob", "publisher", false);
        let tmp = TempDir::new().unwrap();
        let coord = Arc::new(
            Coordinator::with_config(CoordinatorConfig {
                repo_root: sr.path.clone(),
                state_path: tmp.path().join("swarm-state.json"),
                witness_path: tmp.path().join("witness-store.json"),
                allowed_signers: vec![pub_s.signer.clone()],
                active_trust_epoch: Counter(1),
            })
            .unwrap(),
        );

        // 1. Concurrent witness write succeeds EVEN WHILE pub_mu is held!
        {
            let _held = coord.pub_mu.lock().unwrap();
            let (tx, rx) = mpsc::channel();
            let c2 = Arc::clone(&coord);
            thread::spawn(move || {
                let res = c2.record_witness(WitnessRecord {
                    witness_id: "wit-1".to_string(),
                    case_id: "pkg::TestX".to_string(),
                    verdict: "fail".to_string(),
                    error_enum: String::new(),
                    spec_ref: String::new(),
                    origin_tier: IsolationTier::Tier2,
                    tainted: false,
                    hidden: false,
                    finding: Some(DiagnosticFinding {
                        reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                        case_id: String::new(),
                        path: String::new(),
                        retryable: false,
                        counterexample: "bad\x1b[31m<script>alert(1)</script>input".to_string(),
                    }),
                    recorded_at: Utc::now(),
                });
                let _ = tx.send(res);
            });
            let res = rx.recv_timeout(Duration::from_millis(500)).expect("witness blocked on pub_mu!");
            assert!(res.is_ok(), "{res:?}");
        }

        let witnesses = coord.list_witnesses().unwrap();
        assert_eq!(witnesses.len(), 1);
        assert!(!witnesses[0]
            .finding
            .as_ref()
            .unwrap()
            .counterexample
            .contains("<script>"));

        // 2. Abort racing Finalize: strictly serialized through pub_mu, so exactly one wins!
        coord
            .create_swarm("swarm-race", &sr.base_oid, "owner-bob")
            .unwrap();
        coord
            .submit_slice("swarm-race", "peer-a", &sr.slice_a, Counter(1), Counter(1))
            .unwrap();
        let collect_id = coord
            .prepare_collect("swarm-race", Counter(1), Counter(1))
            .unwrap();
        let now = Utc::now();
        let exp = now + chrono::Duration::hours(1);
        let (receipt_env, _, receipt_digest) = make_eligible_receipt_env(
            &pub_s,
            "refs/heads/main",
            &sr.base_oid,
            &sr.cand_oid,
            &sr.cand_tree,
            now,
            Some(exp),
            Counter(1),
            None,
        );

        let c_abort = Arc::clone(&coord);
        let c_fin = Arc::clone(&coord);
        let cid_fin = collect_id.clone();
        let env_fin = receipt_env.clone();
        let dig_fin = receipt_digest.clone();
        let h_abort = thread::spawn(move || {
            c_abort.abort("swarm-race", Counter(1), Counter(1), "race-abort", None)
        });
        let h_fin = thread::spawn(move || {
            c_fin.finalize(FinalizeRequest {
                swarm_id: "swarm-race",
                target_ref: "refs/heads/main",
                expected_gen: Counter(1),
                expected_epoch: Counter(1),
                collect_id: &cid_fin,
                receipt_envelope: Some(&env_fin),
                expected_receipt_digest: &dig_fin,
                pin_expires_at: None,
                now: Some(now),
            })
        });
        let abort_res = h_abort.join().unwrap();
        let fin_res = h_fin.join().unwrap();
        assert_ne!(
            abort_res.is_ok(),
            fin_res.is_ok(),
            "expected exactly one winner: abort={abort_res:?} fin={fin_res:?}"
        );
        if abort_res.is_ok() {
            let sw = coord.get_swarm("swarm-race").unwrap().unwrap();
            assert_eq!(sw.swarm_epoch, Counter(2));
            assert_eq!(sw.status, SwarmStatus::Aborted);
            assert_eq!(
                run_git_test(&sr.path, &["rev-parse", "refs/heads/main"]),
                sr.base_oid
            );
        } else {
            assert_eq!(
                run_git_test(&sr.path, &["rev-parse", "refs/heads/main"]),
                sr.cand_oid
            );
        }

        // 3. Crash recovery + repo_generation bump fencing.
        let sr2 = init_swarm_repo();
        let tmp2 = TempDir::new().unwrap();
        let coord2 = Coordinator::with_config(CoordinatorConfig {
            repo_root: sr2.path.clone(),
            state_path: tmp2.path().join("state.json"),
            witness_path: tmp2.path().join("wit.json"),
            allowed_signers: vec![pub_s.signer.clone()],
            active_trust_epoch: Counter(1),
        })
        .unwrap();
        coord2
            .create_swarm("swarm-crash", &sr2.base_oid, "owner-c")
            .unwrap();
        let cid = coord2
            .prepare_collect("swarm-crash", Counter(1), Counter(1))
            .unwrap();
        let (_, raw2, dig2) = make_eligible_receipt_env(
            &pub_s,
            "refs/heads/main",
            &sr2.base_oid,
            &sr2.cand_oid,
            &sr2.cand_tree,
            now,
            Some(exp),
            Counter(1),
            None,
        );
        let parsed2: AdmissionReceipt = decode_strict_json(&raw2).unwrap();
        {
            let _held = coord2.pub_mu.lock().unwrap();
            let mut st = coord2.load_state_unlocked().unwrap();
            st.next_seq = Counter(st.next_seq.0 + 1);
            st.published_by_collect_id.insert(
                cid.clone(),
                PublishedAdmissionRecord {
                    transition_seq: st.next_seq,
                    swarm_id: "swarm-crash".to_string(),
                    target_ref: "refs/heads/main".to_string(),
                    base_commit: sr2.base_oid.clone(),
                    candidate_commit: sr2.cand_oid.clone(),
                    candidate_tree: sr2.cand_tree.clone(),
                    repo_generation: Counter(1),
                    swarm_epoch: Counter(1),
                    collect_id: cid.clone(),
                    receipt_digest: dig2,
                    receipt: parsed2,
                    state: "pending_ref_update".to_string(),
                    published_at: now,
                },
            );
            coord2.save_state_unlocked(&st).unwrap();
        }
        run_git_test(
            &sr2.path,
            &["update-ref", "refs/heads/main", &sr2.cand_oid, &sr2.base_oid],
        );

        let rep = coord2.recover_derived_state("refs/heads/main").unwrap();
        assert_eq!(rep.recovered_swarms, vec!["swarm-crash"]);
        let sw_rec = coord2.get_swarm("swarm-crash").unwrap().unwrap();
        assert_eq!(sw_rec.status, SwarmStatus::Finalized);
        assert_eq!(sw_rec.published_collect_id, cid);

        coord2
            .create_swarm("swarm-gen", &sr2.base_oid, "owner-d")
            .unwrap();
        coord2.bump_repo_generation().unwrap();
        let err = coord2
            .prepare_collect("swarm-gen", Counter(1), Counter(1))
            .unwrap_err();
        let (status, _, _) = err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT);
        assert_eq!(status, GateStatus::Stale);
    }

    #[test]
    fn p006_p007_p108_security_regressions() {
        let sr = init_swarm_repo();
        let pub_s = make_test_publisher("pub-sec", "publisher", false);
        let bad_role = make_test_publisher("bot-agent", "agent", false);
        let revoked_pub = make_test_publisher("pub-rev", "publisher", true);
        let tmp = TempDir::new().unwrap();

        // P1-08: symlink witness/state collision rejected.
        let state_path = tmp.path().join("state.json");
        fs::write(&state_path, "{}").unwrap();
        let sym_witness = tmp.path().join("witness-link.json");
        symlink(&state_path, &sym_witness).unwrap();
        assert!(Coordinator::new(&sr.path, &state_path, &sym_witness).is_err());

        let dir_a = tmp.path().join("dir-a");
        fs::create_dir_all(&dir_a).unwrap();
        let dir_alias = tmp.path().join("dir-alias");
        symlink(&dir_a, &dir_alias).unwrap();
        assert!(Coordinator::new(&sr.path, dir_a.join("s.json"), dir_alias.join("s.json")).is_err());

        let coord = Coordinator::with_config(CoordinatorConfig {
            repo_root: sr.path.clone(),
            state_path: tmp.path().join("real-state.json"),
            witness_path: tmp.path().join("real-witness.json"),
            allowed_signers: vec![
                pub_s.signer.clone(),
                bad_role.signer.clone(),
                revoked_pub.signer.clone(),
            ],
            active_trust_epoch: Counter(2),
        })
        .unwrap();

        // P1-08: non-commit blob/tree OID rejected.
        let blob_oid = run_git_test(&sr.path, &["rev-parse", &format!("{}:base.txt", sr.base_oid)]);
        let tree_oid = run_git_test(&sr.path, &["rev-parse", &format!("{}^{{tree}}", sr.base_oid)]);
        assert!(coord.create_swarm("sw-blob", &blob_oid, "alice").is_err());
        assert!(coord.create_swarm("sw-tree", &tree_oid, "alice").is_err());
        coord.create_swarm("sw-sec", &sr.base_oid, "alice").unwrap();
        assert!(coord
            .submit_slice("sw-sec", "p-blob", &blob_oid, Counter(1), Counter(1))
            .is_err());
        assert!(coord
            .submit_slice("sw-sec", "p-tree", &tree_oid, Counter(1), Counter(1))
            .is_err());

        // P1-08: hidden witness redaction + oversized WitnessStore cap.
        coord
            .record_witness(WitnessRecord {
                witness_id: "wit-hidden".to_string(),
                case_id: "secret::HeldOutTest42".to_string(),
                verdict: "fail".to_string(),
                error_enum: "SECRET_INTERNAL_STACKTRACE".to_string(),
                spec_ref: "heldout/spec-secret.md#L99".to_string(),
                origin_tier: IsolationTier::Tier3,
                tainted: false,
                hidden: true,
                finding: Some(DiagnosticFinding {
                    reason_code: "SECRET_LEAK".to_string(),
                    case_id: "secret::HeldOutTest42".to_string(),
                    path: "heldout/secret.go".to_string(),
                    retryable: false,
                    counterexample: "secret-counterexample".to_string(),
                }),
                recorded_at: Utc::now(),
            })
            .unwrap();
        let hw = &coord.list_witnesses().unwrap()[0];
        assert!(hw.case_id.is_empty() && hw.spec_ref.is_empty());
        assert!(is_allowlisted_reason_code(&hw.error_enum));

        let huge_wit = tmp.path().join("huge-witness.json");
        let hf = File::create(&huge_wit).unwrap();
        hf.set_len((MAX_WITNESS_STORE_BYTES + 1024) as u64).unwrap();
        drop(hf);
        let ws_huge = WitnessStore::new(&huge_wit).unwrap();
        assert!(ws_huge.list().is_err());

        // P0-06: Finalize security invariants.
        let cid = coord
            .prepare_collect("sw-sec", Counter(1), Counter(1))
            .unwrap();
        let now = Utc.with_ymd_and_hms(2027, 2, 1, 12, 0, 0).unwrap();
        let exp = now + chrono::Duration::hours(1);
        let past = now - chrono::Duration::minutes(1);

        let (valid_env, _, valid_dig) = make_eligible_receipt_env(
            &pub_s,
            "refs/heads/main",
            &sr.base_oid,
            &sr.cand_oid,
            &sr.cand_tree,
            now,
            Some(exp),
            Counter(2),
            Some(vec!["waiver-once".to_string()]),
        );

        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec",
                target_ref: "refs/oath/forged",
                expected_gen: Counter(1),
                expected_epoch: Counter(1),
                collect_id: &cid,
                receipt_envelope: Some(&valid_env),
                expected_receipt_digest: &valid_dig,
                pin_expires_at: None,
                now: Some(now),
            })
            .is_err());
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec",
                target_ref: "refs/heads/foo..bar",
                expected_gen: Counter(1),
                expected_epoch: Counter(1),
                collect_id: &cid,
                receipt_envelope: Some(&valid_env),
                expected_receipt_digest: &valid_dig,
                pin_expires_at: None,
                now: Some(now),
            })
            .is_err());
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec",
                target_ref: "refs/heads/main",
                expected_gen: Counter(1),
                expected_epoch: Counter(1),
                collect_id: &cid,
                receipt_envelope: None,
                expected_receipt_digest: "",
                pin_expires_at: None,
                now: Some(now),
            })
            .is_err());

        let (bad_role_env, _, _) = make_eligible_receipt_env(
            &bad_role, "refs/heads/main", &sr.base_oid, &sr.cand_oid, &sr.cand_tree, now, Some(exp), Counter(2), None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&bad_role_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .is_err());

        let (rev_env, _, _) = make_eligible_receipt_env(
            &revoked_pub, "refs/heads/main", &sr.base_oid, &sr.cand_oid, &sr.cand_tree, now, Some(exp), Counter(2), None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&rev_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .is_err());

        let (nil_exp_env, _, _) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr.base_oid, &sr.cand_oid, &sr.cand_tree, now, None, Counter(2), None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&nil_exp_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .is_err());

        let (past_env, _, _) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr.base_oid, &sr.cand_oid, &sr.cand_tree, now, Some(past), Counter(2), None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&past_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .is_err());

        let (wrong_epoch_env, _, _) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr.base_oid, &sr.cand_oid, &sr.cand_tree, now, Some(exp), Counter(1), None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&wrong_epoch_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .is_err());

        // Orphan commit (0 parents) and merge commit (2 parents) rejected!
        let make_raw_commit = |args: &[&str]| -> String {
            let mut child = Command::new("git")
                .args(args)
                .current_dir(&sr.path)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(b"msg\n").unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let orphan_oid = make_raw_commit(&["commit-tree", &sr.cand_tree]);
        let (orphan_env, _, _) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr.base_oid, &orphan_oid, &sr.cand_tree, now, Some(exp), Counter(2), None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&orphan_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .is_err());

        let merge_oid = make_raw_commit(&["commit-tree", &sr.cand_tree, "-p", &sr.slice_a, "-p", &sr.slice_b]);
        let (merge_env, _, _) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr.base_oid, &merge_oid, &sr.cand_tree, now, Some(exp), Counter(2), None,
        );
        assert!(coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&merge_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .is_err());

        // Valid Finalize consumes waiver "waiver-once" and creates write-once binding.
        coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-sec", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid, receipt_envelope: Some(&valid_env), expected_receipt_digest: &valid_dig, pin_expires_at: None, now: Some(now),
            })
            .unwrap();

        // Write-once binding conflict rejected.
        coord.create_swarm("sw-dup", &sr.base_oid, "alice").unwrap();
        let cid_dup = coord.prepare_collect("sw-dup", Counter(1), Counter(1)).unwrap();
        let (diff_env, _, _) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr.base_oid, &sr.cand_oid, &sr.cand_tree, now, Some(exp + chrono::Duration::minutes(1)), Counter(2), None,
        );
        let dup_err = coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-dup", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid_dup, receipt_envelope: Some(&diff_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .unwrap_err();
        assert_eq!(dup_err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT).1, REASON_RECEIPT_ALREADY_BOUND);

        // One-use waiver replay rejected.
        coord.create_swarm("sw-waiver", &sr.base_oid, "alice").unwrap();
        let cid_w = coord.prepare_collect("sw-waiver", Counter(1), Counter(1)).unwrap();
        let slice_a_tree = run_git_test(&sr.path, &["rev-parse", &format!("{}^{{tree}}", sr.slice_a)]);
        let (replay_env, _, _) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr.base_oid, &sr.slice_a, &slice_a_tree, now, Some(exp), Counter(2), Some(vec!["waiver-once".to_string()]),
        );
        let w_err = coord
            .finalize(FinalizeRequest {
                swarm_id: "sw-waiver", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid_w, receipt_envelope: Some(&replay_env), expected_receipt_digest: "", pin_expires_at: None, now: Some(now),
            })
            .unwrap_err();
        assert_eq!(w_err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT).1, REASON_WAIVER_ALREADY_CONSUMED);

        // P0-07: Finalize retry after crash post-ref-update MUST reconcile (NEVER delete record!).
        let sr3 = init_swarm_repo();
        let tmp3 = TempDir::new().unwrap();
        let coord3 = Coordinator::with_config(CoordinatorConfig {
            repo_root: sr3.path.clone(),
            state_path: tmp3.path().join("state.json"),
            witness_path: tmp3.path().join("wit.json"),
            allowed_signers: vec![pub_s.signer.clone()],
            active_trust_epoch: Counter(2),
        })
        .unwrap();
        coord3.create_swarm("sw-p007", &sr3.base_oid, "owner").unwrap();
        let cid3 = coord3.prepare_collect("sw-p007", Counter(1), Counter(1)).unwrap();
        let (env3, raw3, dig3) = make_eligible_receipt_env(
            &pub_s, "refs/heads/main", &sr3.base_oid, &sr3.cand_oid, &sr3.cand_tree, now, Some(exp), Counter(2), Some(vec!["w-crash".to_string()]),
        );
        let parsed3: AdmissionReceipt = decode_strict_json(&raw3).unwrap();
        {
            let _held = coord3.pub_mu.lock().unwrap();
            let mut st3 = coord3.load_state_unlocked().unwrap();
            st3.next_seq = Counter(st3.next_seq.0 + 1);
            st3.published_by_collect_id.insert(
                cid3.clone(),
                PublishedAdmissionRecord {
                    transition_seq: st3.next_seq,
                    swarm_id: "sw-p007".to_string(),
                    target_ref: "refs/heads/main".to_string(),
                    base_commit: sr3.base_oid.clone(),
                    candidate_commit: sr3.cand_oid.clone(),
                    candidate_tree: sr3.cand_tree.clone(),
                    repo_generation: Counter(1),
                    swarm_epoch: Counter(1),
                    collect_id: cid3.clone(),
                    receipt_digest: dig3.clone(),
                    receipt: parsed3,
                    state: "pending_ref_update".to_string(),
                    published_at: now,
                },
            );
            coord3.save_state_unlocked(&st3).unwrap();
        }
        run_git_test(
            &sr3.path,
            &["update-ref", "refs/heads/main", &sr3.cand_oid, &sr3.base_oid],
        );

        let reconciled = coord3
            .finalize(FinalizeRequest {
                swarm_id: "sw-p007", target_ref: "refs/heads/main", expected_gen: Counter(1), expected_epoch: Counter(1),
                collect_id: &cid3, receipt_envelope: Some(&env3), expected_receipt_digest: &dig3, pin_expires_at: None, now: Some(now),
            })
            .unwrap();
        assert_eq!(reconciled.state, "published");
        let stored3 = coord3.get_published_by_collect_id(&cid3).unwrap().unwrap();
        assert_eq!(stored3.state, "published");
        let sw3 = coord3.get_swarm("sw-p007").unwrap().unwrap();
        assert_eq!(sw3.status, SwarmStatus::Finalized);
        assert_eq!(sw3.published_collect_id, cid3);
    }
}
