//! Setup qualification, conditional `B -> C` target-ref publication, crash
//! reconciliation, and administrative trust-epoch recovery (R48-R51).
//!
//! Parity with `internal/publish/publisher.go`.

use crate::binding::{validate_eligible_receipt, BindingStore};
use chrono::{DateTime, Utc};
use git_core::{GitSession, Oid};
use oath_core::{
    AdmissionReceipt, AuthoritativeView, CapabilityProbe, Counter, DeploymentMode, GateStatus,
    OathError, ReceiptBindingKey, REASON_ASSIGNMENT_ADVANCED, REASON_ASSIGNMENT_MISSING,
    REASON_AUTHORITATIVE_CONFLICT, REASON_COMPETING_WRITE_PATH, REASON_HEAD_ADVANCED,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OBSERVABLE_INPUTS_MISMATCH,
    REASON_OK, REASON_RECEIPT_ALREADY_BOUND, REASON_SPEC_MISMATCH, REASON_WAIVER_EXPIRED,
    REASON_WRITER_NOT_QUALIFIED,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

/// Git plumbing interface required by [`Publisher`].
///
/// Matches Go's `oath.GitPlumbing`. Production callers pass [`SessionGitPlumbing`].
pub trait GitPlumbing: Send + Sync {
    fn rev_parse(&self, rev: &str) -> Result<String, OathError>;
    fn commit_tree(&self, commit_oid: &str) -> Result<String, OathError>;
    fn commit_parents(&self, commit_oid: &str) -> Result<Vec<String>, OathError>;
    fn is_ancestor(&self, ancestor_oid: &str, descendant_oid: &str) -> Result<bool, OathError>;
    fn conditional_update_ref(
        &self,
        ref_name: &str,
        new_oid: &str,
        expected_old_oid: &str,
    ) -> Result<(), OathError>;
    fn probe_capabilities(&self, target_ref: &str) -> Result<CapabilityProbe, OathError>;
}

/// Thread-safe (`Send + Sync`) [`GitPlumbing`] implementation backed by
/// [`git_core::GitSession`], opening a fresh session per call so `gix`'s
/// non-`Send` internal caches are never shared across threads.
#[derive(Debug, Clone)]
pub struct SessionGitPlumbing {
    repo_path: PathBuf,
}

impl SessionGitPlumbing {
    pub fn new(repo_path: impl Into<PathBuf>) -> Self {
        Self {
            repo_path: repo_path.into(),
        }
    }

    fn open(&self) -> Result<GitSession, OathError> {
        Ok(GitSession::open(&self.repo_path)?)
    }
}

impl GitPlumbing for SessionGitPlumbing {
    fn rev_parse(&self, rev: &str) -> Result<String, OathError> {
        let session = self.open()?;
        let oid = session.resolve_rev_cli(rev)?;
        Ok(oid.to_hex_string())
    }

    fn commit_tree(&self, commit_oid: &str) -> Result<String, OathError> {
        let session = self.open()?;
        let oid = Oid::from_hex(commit_oid)?;
        let snap = session.open_commit(oid)?;
        Ok(snap.tree_oid.to_hex_string())
    }

    fn commit_parents(&self, commit_oid: &str) -> Result<Vec<String>, OathError> {
        let session = self.open()?;
        let oid = Oid::from_hex(commit_oid)?;
        let parents = session.commit_parents(oid)?;
        Ok(parents.into_iter().map(|p| p.to_hex_string()).collect())
    }

    fn is_ancestor(&self, ancestor_oid: &str, descendant_oid: &str) -> Result<bool, OathError> {
        let session = self.open()?;
        let anc = Oid::from_hex(ancestor_oid)?;
        let desc = Oid::from_hex(descendant_oid)?;
        Ok(session.is_ancestor(anc, desc)?)
    }

    fn conditional_update_ref(
        &self,
        ref_name: &str,
        new_oid: &str,
        expected_old_oid: &str,
    ) -> Result<(), OathError> {
        let session = self.open()?;
        let new_o = Oid::from_hex(new_oid)?;
        let exp_opt =
            if expected_old_oid.is_empty() || expected_old_oid.bytes().all(|b| b == b'0') {
                None
            } else {
                Some(Oid::from_hex(expected_old_oid)?)
            };
        session.conditional_update_ref(ref_name, new_o, exp_opt)?;
        Ok(())
    }

    fn probe_capabilities(&self, target_ref: &str) -> Result<CapabilityProbe, OathError> {
        let session = self.open()?;
        let p = session.probe_capabilities(target_ref)?;
        Ok(CapabilityProbe {
            git_version: p.git_version,
            git_meets_minimum: p.git_meets_minimum,
            target_ref: p.target_ref,
            base_commit: p.base_commit.unwrap_or_default(),
            supports_merge_tree: p.supports_merge_tree,
            supports_atomic_push: p.supports_atomic_push,
            competing_write_paths: if p.competing_write_paths.is_empty() {
                None
            } else {
                Some(p.competing_write_paths)
            },
            sole_parent_enforceable: p.sole_parent_enforceable,
            recommended_mode: DeploymentMode::Observe,
            blockers: if p.blockers.is_empty() {
                None
            } else {
                Some(p.blockers)
            },
        })
    }
}

/// Reports whether a target ref is qualified for enforced exact-C publication
/// (`DeploymentMode::Enforced` / B2) or must stay in observation (`Observe` / B1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationResult {
    pub target_ref: String,
    pub recommended_mode: DeploymentMode,
    pub qualified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<CapabilityProbe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blockers: Vec<String>,
    pub reason_code: String,
}

/// Outcome of a conditional `B -> C` publication attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishResult {
    pub status: GateStatus,
    pub reason_code: String,
    pub target_ref: String,
    pub base_commit: String,
    pub candidate_commit: String,
    pub receipt_digest: String,
    pub binding_created: bool,
    pub landed: bool,
    pub retryable: bool,
}

/// Crash-recovery outcomes (R50).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileState {
    Landed,
    #[serde(rename = "retryable_after_revalidation")]
    RetryableAfterReval,
    #[serde(rename = "halt_for_reconciliation")]
    HaltInconsistent,
}

/// Result of reconciling after a lost response or crash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOutcome {
    pub state: ReconcileState,
    pub status: GateStatus,
    pub reason_code: String,
    pub target_ref: String,
    pub current_head: String,
    pub binding_matched: bool,
    pub detail: String,
}

struct PublisherState {
    suspended: bool,
    trust_epoch: Counter,
}

/// Enforces setup qualification, write-once receipt binding, conditional exact-C
/// ref updates, crash reconciliation, and administrative recovery (R48-R51).
pub struct Publisher {
    git: Option<Arc<dyn GitPlumbing>>,
    store: Option<Arc<BindingStore>>,
    /// Serializes `publish_transition` against `admin_recover` / `resume` (P1-11).
    pub_mu: Mutex<()>,
    state: RwLock<PublisherState>,
}

impl Publisher {
    /// Constructs a [`Publisher`] over git plumbing and a durable [`BindingStore`].
    pub fn new(
        git: Option<Arc<dyn GitPlumbing>>,
        store: Option<Arc<BindingStore>>,
        initial_trust_epoch: Counter,
    ) -> Self {
        Self {
            git,
            store,
            pub_mu: Mutex::new(()),
            state: RwLock::new(PublisherState {
                suspended: false,
                trust_epoch: initial_trust_epoch,
            }),
        }
    }

    /// Returns the publisher's current active trust epoch.
    pub fn trust_epoch(&self) -> Counter {
        self.state.read().expect("publisher state lock").trust_epoch
    }

    /// Reports whether publication is suspended pending administrative recovery.
    pub fn is_suspended(&self) -> bool {
        self.state.read().expect("publisher state lock").suspended
    }

    /// Suspends publication and strictly advances the trust epoch, invalidating
    /// all open grants minted under prior epochs until restored (R51).
    pub fn admin_recover(&self, new_trust_epoch: Counter) -> Counter {
        let _pub_guard = self.pub_mu.lock().expect("publisher mutex");
        let mut st = self.state.write().expect("publisher state lock");
        st.suspended = true;
        if new_trust_epoch > st.trust_epoch {
            st.trust_epoch = new_trust_epoch;
        } else {
            st.trust_epoch = Counter(st.trust_epoch.0 + 1);
        }
        st.trust_epoch
    }

    /// Lifts the administrative suspension while keeping the bumped trust epoch.
    pub fn resume(&self) {
        let _pub_guard = self.pub_mu.lock().expect("publisher mutex");
        let mut st = self.state.write().expect("publisher state lock");
        st.suspended = false;
    }

    /// Verifies real Git capabilities, authoritative writer identity, absence of
    /// competing write/rewind/delete/recreate paths, and sole-parent exact-C
    /// enforceability (R49). Returns `Observe` (B1) if any condition fails.
    pub fn qualify_setup(
        &self,
        target_ref: &str,
        competing_paths: &[String],
        writer_verified: bool,
    ) -> Result<QualificationResult, OathError> {
        let mut res = QualificationResult {
            target_ref: target_ref.to_string(),
            recommended_mode: DeploymentMode::Observe,
            qualified: false,
            probe: None,
            blockers: Vec::new(),
            reason_code: REASON_OK.to_string(),
        };

        if !writer_verified {
            res.blockers
                .push("authoritative publisher writer identity is not verified".to_string());
            res.reason_code = REASON_WRITER_NOT_QUALIFIED.to_string();
        }
        if !competing_paths.is_empty() {
            for cp in competing_paths {
                res.blockers
                    .push(format!("competing write path not blocked: {cp}"));
            }
            res.reason_code = REASON_COMPETING_WRITE_PATH.to_string();
        }

        let Some(git) = self.git.as_ref() else {
            res.blockers.push("git plumbing unavailable".to_string());
            if res.reason_code == REASON_OK {
                res.reason_code = REASON_INFRA_FAULT.to_string();
            }
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                &res.reason_code,
                "git plumbing is nil",
                false,
            ));
        };

        let probe = match git.probe_capabilities(target_ref) {
            Ok(p) => p,
            Err(e) => {
                res.blockers.push(format!("capability probe failed: {e}"));
                if res.reason_code == REASON_OK {
                    res.reason_code = REASON_INFRA_FAULT.to_string();
                }
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    &res.reason_code,
                    format!("probe capabilities: {e}"),
                    true,
                ));
            }
        };

        if !probe.git_meets_minimum {
            res.blockers.push(format!(
                "git version {:?} does not meet >= 2.38 minimum",
                probe.git_version
            ));
            if res.reason_code == REASON_OK {
                res.reason_code = REASON_WRITER_NOT_QUALIFIED.to_string();
            }
        }
        if !probe.sole_parent_enforceable {
            res.blockers
                .push("sole-parent exact-C conditional transition is not enforceable".to_string());
            if res.reason_code == REASON_OK {
                res.reason_code = REASON_WRITER_NOT_QUALIFIED.to_string();
            }
        }
        if let Some(cps) = &probe.competing_write_paths
            && !cps.is_empty()
        {
            for cp in cps {
                res.blockers
                    .push(format!("probe detected competing write path: {cp}"));
            }
            res.reason_code = REASON_COMPETING_WRITE_PATH.to_string();
        }
        if let Some(bs) = &probe.blockers
            && !bs.is_empty()
        {
            res.blockers.extend(bs.iter().cloned());
            if res.reason_code == REASON_OK {
                res.reason_code = REASON_WRITER_NOT_QUALIFIED.to_string();
            }
        }
        res.probe = Some(probe);

        if res.blockers.is_empty() {
            res.recommended_mode = DeploymentMode::Enforced;
            res.qualified = true;
            res.reason_code = REASON_OK.to_string();
        }
        Ok(res)
    }

    /// Validates expiry, trust epoch, live authoritative view, live `head == B`,
    /// candidate tree match, exact sole parent `commit_parents(C) == [B]`, binds
    /// the eligible receipt write-once with 2-phase waiver reservation, and
    /// executes `conditional_update_ref(target_ref, C, B)`.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_transition(
        &self,
        target_ref: &str,
        receipt: &AdmissionReceipt,
        receipt_digest: &str,
        live_view: &AuthoritativeView,
        trust_epoch: Counter,
        now: Option<DateTime<Utc>>,
    ) -> (PublishResult, Option<OathError>) {
        // Never skip expiry checks when `now` is absent (P1-12).
        let now = now.unwrap_or_else(Utc::now);

        let _pub_guard = self.pub_mu.lock().expect("publisher mutex");
        let (suspended, active_epoch) = {
            let st = self.state.read().expect("publisher state lock");
            (st.suspended, st.trust_epoch)
        };

        let mut res = PublishResult {
            status: GateStatus::Inconclusive,
            reason_code: REASON_INFRA_FAULT.to_string(),
            target_ref: target_ref.to_string(),
            base_commit: receipt.base_commit.clone(),
            candidate_commit: receipt.candidate_commit.clone(),
            receipt_digest: receipt_digest.to_string(),
            binding_created: false,
            landed: false,
            retryable: false,
        };

        if suspended {
            res.status = GateStatus::Inconclusive;
            res.reason_code = REASON_WRITER_NOT_QUALIFIED.to_string();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_WRITER_NOT_QUALIFIED,
                    "publication is suspended pending administrative recovery",
                    false,
                )),
            );
        }
        let (Some(git), Some(store)) = (self.git.as_ref(), self.store.as_ref()) else {
            res.status = GateStatus::Inconclusive;
            res.reason_code = REASON_INFRA_FAULT.to_string();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    "publisher dependencies not configured",
                    false,
                )),
            );
        };

        // Validate full AdmissionReceipt completeness and canonical SHA-256 digest (P0-14).
        if let Err(err) = validate_eligible_receipt(receipt, receipt_digest) {
            let (st, rc, retry) =
                err.gate_details(GateStatus::PolicyViolation, REASON_INVALID_SIGNATURE_OR_SCHEMA);
            res.status = st;
            res.reason_code = rc.to_string();
            res.retryable = retry;
            return (res, Some(err));
        }
        if receipt.target_ref != target_ref {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_OBSERVABLE_INPUTS_MISMATCH.to_string();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    format!(
                        "receipt target_ref {:?} does not match {:?}",
                        receipt.target_ref, target_ref
                    ),
                    false,
                )),
            );
        }

        // Deadline / expiry check (R51, P1-12).
        if let Some(exp) = receipt.expires_at
            && now >= exp
        {
            res.status = GateStatus::Failed;
            res.reason_code = REASON_WAIVER_EXPIRED.to_string();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Failed,
                    REASON_WAIVER_EXPIRED,
                    "admission receipt has expired",
                    false,
                )),
            );
        }

        // Trust epoch check (R51).
        if trust_epoch != active_epoch || receipt.trust_epoch != active_epoch {
            res.status = GateStatus::Stale;
            res.reason_code = REASON_ASSIGNMENT_ADVANCED.to_string();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Stale,
                    REASON_ASSIGNMENT_ADVANCED,
                    format!(
                        "trust epoch mismatch (active={}, caller={}, receipt={})",
                        active_epoch.0, trust_epoch.0, receipt.trust_epoch.0
                    ),
                    false,
                )),
            );
        }

        // Authoritative view consistency check (R42).
        if live_view.view_digest.is_empty() || live_view.view_digest != receipt.view.view_digest {
            let reason = if !live_view.base_commit.is_empty()
                && live_view.base_commit != receipt.base_commit
            {
                REASON_HEAD_ADVANCED
            } else {
                REASON_ASSIGNMENT_ADVANCED
            };
            res.status = GateStatus::Stale;
            res.reason_code = reason.to_string();
            res.retryable = true;
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Stale,
                    reason,
                    "live authoritative view differs from receipt view",
                    true,
                )),
            );
        }

        // Live head == B check (R48).
        let head = match git.rev_parse(target_ref) {
            Ok(h) => h,
            Err(e) => {
                res.status = GateStatus::Inconclusive;
                res.reason_code = REASON_INFRA_FAULT.to_string();
                res.retryable = true;
                return (
                    res,
                    Some(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("resolve target ref head: {e}"),
                        true,
                    )),
                );
            }
        };
        if head != receipt.base_commit {
            res.status = GateStatus::Stale;
            res.reason_code = REASON_HEAD_ADVANCED.to_string();
            res.retryable = true;
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Stale,
                    REASON_HEAD_ADVANCED,
                    format!(
                        "target ref head {head} advanced past base {}",
                        receipt.base_commit
                    ),
                    true,
                )),
            );
        }

        // Verify candidate commit tree matches receipt.candidate_tree (P0-14).
        let actual_tree = match git.commit_tree(&receipt.candidate_commit) {
            Ok(t) => t,
            Err(e) => {
                res.status = GateStatus::Inconclusive;
                res.reason_code = REASON_INFRA_FAULT.to_string();
                res.retryable = true;
                return (
                    res,
                    Some(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("read candidate commit tree: {e}"),
                        true,
                    )),
                );
            }
        };
        if actual_tree != receipt.candidate_tree {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_OBSERVABLE_INPUTS_MISMATCH.to_string();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    format!(
                        "candidate commit tree {actual_tree} does not match receipt candidate_tree {}",
                        receipt.candidate_tree
                    ),
                    false,
                )),
            );
        }

        // Exact sole parent commit_parents(C) == [B] check (R49).
        let parents = match git.commit_parents(&receipt.candidate_commit) {
            Ok(p) => p,
            Err(e) => {
                res.status = GateStatus::Inconclusive;
                res.reason_code = REASON_INFRA_FAULT.to_string();
                res.retryable = true;
                return (
                    res,
                    Some(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        format!("read candidate commit parents: {e}"),
                        true,
                    )),
                );
            }
        };
        if parents.len() != 1 || parents[0] != receipt.base_commit {
            res.status = GateStatus::PolicyViolation;
            res.reason_code = REASON_SPEC_MISMATCH.to_string();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_SPEC_MISMATCH,
                    format!(
                        "candidate {} must have exact sole parent {}, got {:?}",
                        receipt.candidate_commit, receipt.base_commit, parents
                    ),
                    false,
                )),
            );
        }

        // Phase 1 of unified 2-phase one-use waiver lifecycle (R47, R50).
        let key = ReceiptBindingKey {
            project_id: receipt.project_id.clone(),
            target_ref: target_ref.to_string(),
            base_commit: receipt.base_commit.clone(),
            candidate_commit: receipt.candidate_commit.clone(),
        };
        let waivers = receipt.waiver_refs.as_deref().unwrap_or(&[]);
        let created = match store.reserve_binding_and_waivers(&key, receipt, receipt_digest, waivers)
        {
            Ok((_, c)) => c,
            Err(err) => {
                let (st, rc, retry) =
                    err.gate_details(GateStatus::PolicyViolation, REASON_RECEIPT_ALREADY_BOUND);
                res.status = st;
                res.reason_code = rc.to_string();
                res.retryable = retry;
                return (res, Some(err));
            }
        };
        res.binding_created = created;

        // Conditional forward-only update B -> C (R49, R50).
        if let Err(upd_err) =
            git.conditional_update_ref(target_ref, &receipt.candidate_commit, &receipt.base_commit)
        {
            if let Ok(post_head) = git.rev_parse(target_ref) {
                if post_head == receipt.candidate_commit {
                    if let Err(c_err) =
                        store.commit_waivers_consumed(&key, receipt_digest, waivers)
                    {
                        res.status = GateStatus::Inconclusive;
                        res.reason_code = REASON_INFRA_FAULT.to_string();
                        res.landed = true;
                        res.retryable = true;
                        return (
                            res,
                            Some(OathError::gate(
                                GateStatus::Inconclusive,
                                REASON_INFRA_FAULT,
                                format!("transition landed but failed to persist waiver consumption; run crash reconciliation: {c_err}"),
                                true,
                            )),
                        );
                    }
                    res.status = GateStatus::Landed;
                    res.reason_code = REASON_OK.to_string();
                    res.landed = true;
                    return (res, None);
                }
                if post_head == receipt.base_commit {
                    let _ = store.release_waiver_reservations(&key, receipt_digest, waivers);
                    res.status = GateStatus::Inconclusive;
                    res.reason_code = REASON_INFRA_FAULT.to_string();
                    res.retryable = true;
                    return (
                        res,
                        Some(OathError::gate(
                            GateStatus::Inconclusive,
                            REASON_INFRA_FAULT,
                            format!("conditional ref update failed while ref remained at base: {upd_err}"),
                            true,
                        )),
                    );
                }
                match git.is_ancestor(&receipt.candidate_commit, &post_head) {
                    Ok(true) => {
                        if let Err(c_err) =
                            store.commit_waivers_consumed(&key, receipt_digest, waivers)
                        {
                            res.status = GateStatus::Inconclusive;
                            res.reason_code = REASON_INFRA_FAULT.to_string();
                            res.landed = true;
                            res.retryable = true;
                            return (
                                res,
                                Some(OathError::gate(
                                    GateStatus::Inconclusive,
                                    REASON_INFRA_FAULT,
                                    format!("transition landed (ancestor of head) but failed to persist waiver consumption; run crash reconciliation: {c_err}"),
                                    true,
                                )),
                            );
                        }
                        res.status = GateStatus::Landed;
                        res.reason_code = REASON_OK.to_string();
                        res.landed = true;
                        return (res, None);
                    }
                    Ok(false) => {
                        let _ = store.release_waiver_reservations(&key, receipt_digest, waivers);
                        res.status = GateStatus::Stale;
                        res.reason_code = REASON_HEAD_ADVANCED.to_string();
                        res.retryable = true;
                        return (
                            res,
                            Some(OathError::gate(
                                GateStatus::Stale,
                                REASON_HEAD_ADVANCED,
                                format!("target ref moved during conditional update; run crash reconciliation: {upd_err}"),
                                true,
                            )),
                        );
                    }
                    Err(_) => {
                        // Ambiguous state — keep reservation in-flight until crash reconciliation.
                    }
                }
            }
            res.status = GateStatus::Inconclusive;
            res.reason_code = REASON_INFRA_FAULT.to_string();
            res.retryable = true;
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("conditional ref update outcome ambiguous; run crash reconciliation: {upd_err}"),
                    true,
                )),
            );
        }

        // Phase 2a: commit reserved waivers as consumed strictly upon confirmed publication.
        if let Err(c_err) = store.commit_waivers_consumed(&key, receipt_digest, waivers) {
            res.status = GateStatus::Inconclusive;
            res.reason_code = REASON_INFRA_FAULT.to_string();
            res.retryable = true;
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!("commit waivers consumed after publish: {c_err}"),
                    true,
                )),
            );
        }

        res.status = GateStatus::Landed;
        res.reason_code = REASON_OK.to_string();
        res.landed = true;
        (res, None)
    }

    /// Handles lost-response recovery (R50):
    /// - If `C` is at or an ancestor of `target_ref` with sole parent `B` and matching
    ///   bound receipt digest, commits waivers consumed and returns `ReconcileState::Landed`.
    /// - If `target_ref` is still at `B` and binding is valid, returns `RetryableAfterReval`.
    /// - Otherwise returns `HaltInconsistent`.
    pub fn reconcile_after_crash(
        &self,
        target_ref: &str,
        key: &ReceiptBindingKey,
        expected_receipt_digest: &str,
    ) -> (ReconcileOutcome, Option<OathError>) {
        let mut out = ReconcileOutcome {
            state: ReconcileState::HaltInconsistent,
            status: GateStatus::Inconclusive,
            reason_code: REASON_AUTHORITATIVE_CONFLICT.to_string(),
            target_ref: target_ref.to_string(),
            current_head: String::new(),
            binding_matched: false,
            detail: String::new(),
        };

        let (Some(git), Some(store)) = (self.git.as_ref(), self.store.as_ref()) else {
            out.reason_code = REASON_INFRA_FAULT.to_string();
            out.detail = "publisher dependencies not configured".to_string();
            let err = OathError::gate(GateStatus::Inconclusive, REASON_INFRA_FAULT, &out.detail, false);
            return (out, Some(err));
        };
        if key.target_ref != target_ref {
            out.status = GateStatus::PolicyViolation;
            out.reason_code = REASON_OBSERVABLE_INPUTS_MISMATCH.to_string();
            out.detail = format!(
                "binding target_ref {:?} does not match {:?}",
                key.target_ref, target_ref
            );
            return (out, None);
        }

        let Some(binding) = store.lookup_binding(key) else {
            out.reason_code = REASON_ASSIGNMENT_MISSING.to_string();
            out.detail = "no write-once eligible receipt binding found for transition".to_string();
            return (out, None);
        };
        if expected_receipt_digest.is_empty() || binding.receipt_digest != expected_receipt_digest {
            out.status = GateStatus::PolicyViolation;
            out.reason_code = REASON_RECEIPT_ALREADY_BOUND.to_string();
            out.detail = format!(
                "bound receipt digest {:?} does not match expected {:?}",
                binding.receipt_digest, expected_receipt_digest
            );
            return (out, None);
        }
        out.binding_matched = true;

        let head = match git.rev_parse(target_ref) {
            Ok(h) => h,
            Err(e) => {
                out.reason_code = REASON_INFRA_FAULT.to_string();
                out.detail = format!("failed to read target ref head: {e}");
                return (out, Some(e));
            }
        };
        out.current_head = head.clone();

        let parents = match git.commit_parents(&key.candidate_commit) {
            Ok(p) => p,
            Err(e) => {
                out.reason_code = REASON_INFRA_FAULT.to_string();
                out.detail = format!("failed to read candidate commit parents: {e}");
                return (out, Some(e));
            }
        };
        if parents.len() != 1 || parents[0] != key.base_commit {
            out.status = GateStatus::PolicyViolation;
            out.reason_code = REASON_SPEC_MISMATCH.to_string();
            out.detail = format!(
                "candidate {} does not have exact sole parent {}",
                key.candidate_commit, key.base_commit
            );
            return (out, None);
        }

        let waivers = binding.receipt.waiver_refs.as_deref().unwrap_or(&[]);
        if head == key.candidate_commit {
            if let Err(c_err) =
                store.commit_waivers_consumed(key, &binding.receipt_digest, waivers)
            {
                out.reason_code = REASON_INFRA_FAULT.to_string();
                out.detail = format!(
                    "candidate landed at head but failed to commit waiver consumption: {c_err}"
                );
                return (out, Some(c_err));
            }
            out.state = ReconcileState::Landed;
            out.status = GateStatus::Landed;
            out.reason_code = REASON_OK.to_string();
            out.detail =
                "candidate commit is currently at target ref head with matching bound receipt"
                    .to_string();
            return (out, None);
        }

        let is_anc = match git.is_ancestor(&key.candidate_commit, &head) {
            Ok(a) => a,
            Err(e) => {
                out.reason_code = REASON_INFRA_FAULT.to_string();
                out.detail = format!("failed to check ancestry of candidate commit: {e}");
                return (out, Some(e));
            }
        };
        if is_anc {
            if let Err(c_err) =
                store.commit_waivers_consumed(key, &binding.receipt_digest, waivers)
            {
                out.reason_code = REASON_INFRA_FAULT.to_string();
                out.detail = format!(
                    "candidate landed as ancestor of head but failed to commit waiver consumption: {c_err}"
                );
                return (out, Some(c_err));
            }
            out.state = ReconcileState::Landed;
            out.status = GateStatus::Landed;
            out.reason_code = REASON_OK.to_string();
            out.detail =
                "candidate commit is an ancestor of target ref head with matching bound receipt"
                    .to_string();
            return (out, None);
        }

        if head == key.base_commit {
            out.state = ReconcileState::RetryableAfterReval;
            out.status = GateStatus::Inconclusive;
            out.reason_code = REASON_OK.to_string();
            out.detail =
                "target ref is still at base commit with valid binding; retry only after revalidation"
                    .to_string();
            return (out, None);
        }

        out.state = ReconcileState::HaltInconsistent;
        out.status = GateStatus::Stale;
        out.reason_code = REASON_HEAD_ADVANCED.to_string();
        out.detail = format!(
            "target ref head {head} diverged from both base {} and candidate {}",
            key.base_commit, key.candidate_commit
        );
        (out, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use oath_core::jcs::canonical_json_and_sha256;
    use oath_core::{Inventory, SCHEMA_VERSION_ADMISSION};
    use std::collections::HashMap;
    use tempfile::TempDir;

    struct MockGit {
        inner: Mutex<MockGitInner>,
    }

    struct MockGitInner {
        refs: HashMap<String, String>,
        parents: HashMap<String, Vec<String>>,
        trees: HashMap<String, String>,
        probe: CapabilityProbe,
        fail_update_mode: Option<&'static str>, // "lost_response" | "fail_no_move" | "moved_unrelated" | "moved_descendant"
        descendant_oid: String,
    }

    impl MockGit {
        fn new(base: &str, cand: &str, tree: &str) -> Self {
            let mut refs = HashMap::new();
            refs.insert("refs/heads/main".to_string(), base.to_string());
            let mut parents = HashMap::new();
            parents.insert(cand.to_string(), vec![base.to_string()]);
            let mut trees = HashMap::new();
            trees.insert(cand.to_string(), tree.to_string());
            Self {
                inner: Mutex::new(MockGitInner {
                    refs,
                    parents,
                    trees,
                    probe: CapabilityProbe {
                        git_version: "2.45.0".to_string(),
                        git_meets_minimum: true,
                        target_ref: "refs/heads/main".to_string(),
                        base_commit: base.to_string(),
                        supports_merge_tree: true,
                        supports_atomic_push: true,
                        competing_write_paths: None,
                        sole_parent_enforceable: true,
                        recommended_mode: DeploymentMode::Enforced,
                        blockers: None,
                    },
                    fail_update_mode: None,
                    descendant_oid: String::new(),
                }),
            }
        }
    }

    impl GitPlumbing for MockGit {
        fn rev_parse(&self, rev: &str) -> Result<String, OathError> {
            let g = self.inner.lock().unwrap();
            g.refs
                .get(rev)
                .cloned()
                .ok_or_else(|| OathError::gate(GateStatus::Inconclusive, REASON_INFRA_FAULT, "missing ref", true))
        }

        fn commit_tree(&self, commit_oid: &str) -> Result<String, OathError> {
            let g = self.inner.lock().unwrap();
            g.trees
                .get(commit_oid)
                .cloned()
                .ok_or_else(|| OathError::gate(GateStatus::Inconclusive, REASON_INFRA_FAULT, "missing tree", true))
        }

        fn commit_parents(&self, commit_oid: &str) -> Result<Vec<String>, OathError> {
            let g = self.inner.lock().unwrap();
            Ok(g.parents.get(commit_oid).cloned().unwrap_or_default())
        }

        fn is_ancestor(&self, ancestor_oid: &str, descendant_oid: &str) -> Result<bool, OathError> {
            let g = self.inner.lock().unwrap();
            if ancestor_oid == descendant_oid {
                return Ok(true);
            }
            let mut stack = vec![descendant_oid.to_string()];
            while let Some(cur) = stack.pop() {
                if let Some(ps) = g.parents.get(&cur) {
                    for p in ps {
                        if p == ancestor_oid {
                            return Ok(true);
                        }
                        stack.push(p.clone());
                    }
                }
            }
            Ok(false)
        }

        fn conditional_update_ref(
            &self,
            ref_name: &str,
            new_oid: &str,
            expected_old_oid: &str,
        ) -> Result<(), OathError> {
            let mut g = self.inner.lock().unwrap();
            let cur = g.refs.get(ref_name).cloned().unwrap_or_default();
            if cur != expected_old_oid {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_HEAD_ADVANCED,
                    "stale ref",
                    true,
                ));
            }
            match g.fail_update_mode {
                Some("lost_response") => {
                    g.refs.insert(ref_name.to_string(), new_oid.to_string());
                    Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        "simulated lost response",
                        true,
                    ))
                }
                Some("fail_no_move") => Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    "simulated failure",
                    true,
                )),
                Some("moved_unrelated") => {
                    g.refs.insert(ref_name.to_string(), "9".repeat(40));
                    Err(OathError::gate(
                        GateStatus::Stale,
                        REASON_HEAD_ADVANCED,
                        "moved unrelated",
                        true,
                    ))
                }
                Some("moved_descendant") => {
                    let desc = g.descendant_oid.clone();
                    g.refs.insert(ref_name.to_string(), desc);
                    Err(OathError::gate(
                        GateStatus::Inconclusive,
                        REASON_INFRA_FAULT,
                        "lost response after later merge",
                        true,
                    ))
                }
                _ => {
                    g.refs.insert(ref_name.to_string(), new_oid.to_string());
                    Ok(())
                }
            }
        }

        fn probe_capabilities(&self, _target_ref: &str) -> Result<CapabilityProbe, OathError> {
            Ok(self.inner.lock().unwrap().probe.clone())
        }
    }

    fn make_receipt(
        base: &str,
        cand: &str,
        tree: &str,
        epoch: u64,
        waivers: Option<Vec<String>>,
    ) -> (AdmissionReceipt, String, AuthoritativeView) {
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let view = AuthoritativeView {
            mode: "B2".to_string(),
            base_commit: base.to_string(),
            view_digest: "b".repeat(64),
            ..Default::default()
        };
        let d64 = "a".repeat(64);
        let r = AdmissionReceipt {
            schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.to_string(),
            candidate_commit: cand.to_string(),
            candidate_tree: tree.to_string(),
            source_manifest_digest: d64.clone(),
            view: view.clone(),
            active_policy_digest: d64.clone(),
            proposed_policy_digest: d64.clone(),
            expected_spec_digest: d64.clone(),
            actual_spec_digest: d64.clone(),
            spec_lineage_digest: String::new(),
            trust_epoch: Counter(epoch),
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
            expires_at: Some(now + chrono::Duration::hours(1)),
            status: GateStatus::Eligible,
            issued_at: now,
        };
        let (_, dig) = canonical_json_and_sha256(&r).unwrap();
        (r, dig, view)
    }

    #[test]
    fn qualify_setup_modes_and_blockers() {
        let base = "1".repeat(40);
        let cand = "2".repeat(40);
        let tree = "3".repeat(40);
        let git = Arc::new(MockGit::new(&base, &cand, &tree));
        let store = Arc::new(BindingStore::in_memory());
        let p = Publisher::new(Some(git.clone()), Some(store), Counter(1));

        let ok = p.qualify_setup("refs/heads/main", &[], true).unwrap();
        assert!(ok.qualified);
        assert_eq!(ok.recommended_mode, DeploymentMode::Enforced);

        let no_writer = p.qualify_setup("refs/heads/main", &[], false).unwrap();
        assert!(!no_writer.qualified);
        assert_eq!(no_writer.recommended_mode, DeploymentMode::Observe);
        assert_eq!(no_writer.reason_code, REASON_WRITER_NOT_QUALIFIED);

        let competing = p
            .qualify_setup("refs/heads/main", &["direct_push".to_string()], true)
            .unwrap();
        assert!(!competing.qualified);
        assert_eq!(competing.reason_code, REASON_COMPETING_WRITE_PATH);

        git.inner.lock().unwrap().probe.sole_parent_enforceable = false;
        let bad_probe = p.qualify_setup("refs/heads/main", &[], true).unwrap();
        assert!(!bad_probe.qualified);
        assert_eq!(bad_probe.recommended_mode, DeploymentMode::Observe);
    }

    #[test]
    fn publish_transition_and_recovery_and_crash_reconcile() {
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("store.json");
        let base = "1".repeat(40);
        let cand = "2".repeat(40);
        let tree = "3".repeat(40);
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 30, 0).unwrap();

        let git = Arc::new(MockGit::new(&base, &cand, &tree));
        let store = Arc::new(BindingStore::open(&store_path).unwrap());
        let pub_ = Publisher::new(Some(git.clone()), Some(store.clone()), Counter(1));
        let (rec, dig, view) = make_receipt(&base, &cand, &tree, 1, Some(vec!["w-1".to_string()]));

        // Proven non-landed failure releases waiver reservation.
        git.inner.lock().unwrap().fail_update_mode = Some("fail_no_move");
        let (res_fail, err_fail) =
            pub_.publish_transition("refs/heads/main", &rec, &dig, &view, Counter(1), Some(now));
        assert!(err_fail.is_some());
        assert!(!res_fail.landed);
        assert!(store.is_waiver_reserved("w-1").is_none());
        assert!(!store.is_waiver_consumed("w-1"));

        // Lost response where C actually landed returns Landed and commits waiver.
        git.inner.lock().unwrap().fail_update_mode = Some("lost_response");
        let (res_lost, err_lost) =
            pub_.publish_transition("refs/heads/main", &rec, &dig, &view, Counter(1), Some(now));
        assert!(err_lost.is_none());
        assert!(res_lost.landed);
        assert_eq!(res_lost.status, GateStatus::Landed);
        assert!(store.is_waiver_consumed("w-1"));

        // AdminRecover suspends and bumps trust epoch.
        assert_eq!(pub_.admin_recover(Counter(5)), Counter(5));
        assert!(pub_.is_suspended());
        let (_, susp_err) =
            pub_.publish_transition("refs/heads/main", &rec, &dig, &view, Counter(5), Some(now));
        assert!(susp_err.is_some());
        pub_.resume();
        let (stale_res, stale_err) =
            pub_.publish_transition("refs/heads/main", &rec, &dig, &view, Counter(1), Some(now));
        assert!(stale_err.is_some());
        assert_eq!(stale_res.status, GateStatus::Stale);

        // Crash reconciliation: ancestor of later merge still reports Landed.
        let desc = "5".repeat(40);
        {
            let mut g = git.inner.lock().unwrap();
            g.parents.insert(desc.clone(), vec![cand.clone()]);
            g.refs.insert("refs/heads/main".to_string(), desc);
        }
        let key = ReceiptBindingKey {
            project_id: "proj/core".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: base.clone(),
            candidate_commit: cand.clone(),
        };
        let (ro, ro_err) = pub_.reconcile_after_crash("refs/heads/main", &key, &dig);
        assert!(ro_err.is_none());
        assert_eq!(ro.state, ReconcileState::Landed);
        assert!(ro.binding_matched);

        // Still at base -> RetryableAfterReval.
        git.inner
            .lock()
            .unwrap()
            .refs
            .insert("refs/heads/main".to_string(), base);
        let (ro2, ro2_err) = pub_.reconcile_after_crash("refs/heads/main", &key, &dig);
        assert!(ro2_err.is_none());
        assert_eq!(ro2.state, ReconcileState::RetryableAfterReval);

        // Diverged unrelated head -> HaltInconsistent.
        git.inner
            .lock()
            .unwrap()
            .refs
            .insert("refs/heads/main".to_string(), "9".repeat(40));
        let (ro3, ro3_err) = pub_.reconcile_after_crash("refs/heads/main", &key, &dig);
        assert!(ro3_err.is_none());
        assert_eq!(ro3.state, ReconcileState::HaltInconsistent);
    }

    #[test]
    fn reject_non_sole_parent_and_tree_mismatch() {
        let base = "1".repeat(40);
        let cand = "2".repeat(40);
        let tree = "3".repeat(40);
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 30, 0).unwrap();

        let git = Arc::new(MockGit::new(&base, &cand, &"8".repeat(40)));
        let store = Arc::new(BindingStore::in_memory());
        let pub_ = Publisher::new(Some(git.clone()), Some(store), Counter(1));
        let (rec, dig, view) = make_receipt(&base, &cand, &tree, 1, None);

        let (r1, e1) = pub_.publish_transition("refs/heads/main", &rec, &dig, &view, Counter(1), Some(now));
        assert!(e1.is_some());
        assert_eq!(r1.status, GateStatus::PolicyViolation);

        // Fix tree, break sole parent.
        {
            let mut g = git.inner.lock().unwrap();
            g.trees.insert(cand.clone(), tree);
            g.parents.insert(cand.clone(), vec![base.clone(), "7".repeat(40)]);
        }
        let (r2, e2) = pub_.publish_transition("refs/heads/main", &rec, &dig, &view, Counter(1), Some(now));
        assert!(e2.is_some());
        assert_eq!(r2.status, GateStatus::PolicyViolation);
        assert_eq!(r2.reason_code, REASON_SPEC_MISMATCH);
    }
}
