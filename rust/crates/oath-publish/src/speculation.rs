//! Bounded speculation over stacked transitions S1 (B -> C1), S2 (C1 -> C2), ..., Sk
//! with full per-tree reclassification, accepted-inventory propagation across prefixes,
//! suffix invalidation, ordered publication with tree-match verification, and strictly
//! gated monotonic-predicate bisection (R64, SPEC §8).
//!
//! Parity with `internal/speculation/speculation.go` and `speculation_test.go`.

use chrono::{DateTime, Utc};
use git_core::{is_valid_git_ref_name, DiffBackendPolicy, GitSession, Oid};
use oath_core::diff::normalize_diff;
use oath_core::inventory::reconcile_inventory;
use oath_core::jcs::{canonical_json_and_sha256, sha256_hex};
use oath_core::manifest::build_source_manifest;
use oath_core::policy::classify_diff;
use oath_core::{
    safe_reason_code, AdmissionReceipt, ChangeClass, Counter, DSSEEnvelope, DiagnosticFinding,
    DiffClassificationResult, GateStatus, Inventory, InventoryCase, InventoryReconcileInput,
    InventoryReconcileResult, OathError, ObservedCase, Policy, SignerIdentity,
    PREDICATE_TYPE_ADMISSION, REASON_AUTHORITATIVE_CONFLICT, REASON_CONTROL_CHANGE_UNAPPROVED,
    REASON_DUPLICATE_TERMINAL_EVENT, REASON_HEAD_ADVANCED, REASON_INCOMPLETE_EXECUTION,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_POLICY_VIOLATION,
    REASON_REQUIRED_CASE_FAILED, REASON_REQUIRED_CASE_MISSING, REASON_REQUIRED_CASE_SKIPPED,
    REASON_SPEC_MISMATCH, REASON_UNCLASSIFIED_CASE, SSHSIG_NAMESPACE_ADMISSION,
    SSHSIG_NAMESPACE_SPEC,
};
use oath_evidence::dsse::verify_envelope_quorum;
use oath_evidence::keys::parse_openssh_public_key;
use oath_evidence::sshsig::verify_sshsig;
use oath_evidence::validate::validate_admission_receipt;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use thiserror::Error;

/// Authorized signer roles for speculative publication receipts.
pub const ALLOWED_ADMISSION_ROLES: &[&str] = &["publisher", "maintainer", "owner", "security"];

/// Authorized signer roles for monotonic bisection proofs.
pub const ALLOWED_PROOF_ROLES: &[&str] = &["verifier", "publisher", "maintainer", "owner", "security"];

/// Error message when bisection is requested without a verified monotonic proof.
pub const ERR_MONOTONIC_PROOF_REQUIRED: &str =
    "speculation: bisection refused without verified monotonic proof";

/// Errors returned by bounded speculation operations.
#[derive(Debug, Error)]
pub enum SpeculationError {
    #[error("{ERR_MONOTONIC_PROOF_REQUIRED}")]
    MonotonicProofRequired { result: Box<BisectionResult> },

    #[error(transparent)]
    Oath(#[from] OathError),

    #[error(transparent)]
    Git(#[from] git_core::GitError),

    #[error("{0}")]
    Other(String),
}

impl SpeculationError {
    pub fn is_monotonic_proof_required(&self) -> bool {
        matches!(self, Self::MonotonicProofRequired { .. })
    }
}

/// Clock source function for deterministic testing.
pub type NowFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Configures `Engine` with trust anchors for `AdmissionReceipt` and `MonotonicProof` verification.
pub struct EngineConfig {
    pub git: GitSession,
    pub allowed_signers: Vec<SignerIdentity>,
    pub active_trust_epoch: Counter,
    pub now_fn: Option<NowFn>,
}

/// One candidate transition in a speculative stack.
#[derive(Clone)]
pub struct StackedTransition {
    pub id: String,
    pub base_commit: String,
    pub candidate_commit: String,
    /// Optional expected/signed tree OID.
    pub candidate_tree: String,
    pub policy: Policy,
    pub platform: String,
    pub signed_requirements: Inventory,
    pub authorized_renames: BTreeMap<String, String>,
    pub authorized_retires: BTreeMap<String, bool>,
    pub approved_additions: Vec<InventoryCase>,
    pub observed_cases: Vec<ObservedCase>,
    pub observed_by_candidate: bool,
    /// Optional parsed copy cross-checked against `receipt_envelope`.
    pub receipt: Option<AdmissionReceipt>,
    /// Mandatory DSSE-signed `AdmissionReceipt` for `publish_ordered`.
    pub receipt_envelope: Option<DSSEEnvelope>,
    pub revision: i64,
}

/// Evaluation outcome for one stack element.
#[derive(Debug, Clone)]
pub struct TransitionEvalResult {
    pub id: String,
    pub index: usize,
    pub base_commit: String,
    pub candidate_commit: String,
    pub candidate_tree: String,
    pub diff_class: Option<DiffClassificationResult>,
    pub inventory_result: Option<InventoryReconcileResult>,
    pub input_inventory_digest: String,
    pub next_inventory_digest: String,
    pub effective_key: String,
    pub passed: bool,
    pub recomputed: bool,
    pub invalidated_by: String,
    pub reason_code: String,
    pub findings: Vec<DiagnosticFinding>,
}

/// Attests that a failure predicate is monotonic over stack prefixes
/// (once prefix `i` fails, all prefixes `j >= i` fail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MonotonicProof {
    pub verified_monotonic: bool,
    pub proof_id: String,
    pub method: String,
    pub domain_digest: String,
    pub attested_by: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signature_pem: String,
}

impl MonotonicProof {
    /// Structural completeness check. Cryptographic verification against allowed
    /// signers and stack domain digest is enforced by `Engine::bisect_failure`.
    pub fn is_valid(&self) -> bool {
        self.verified_monotonic
            && !self.proof_id.trim().is_empty()
            && !self.method.trim().is_empty()
            && !self.domain_digest.trim().is_empty()
            && !self.attested_by.trim().is_empty()
            && !self.signature_pem.trim().is_empty()
    }
}

/// Canonical SHA-256 digest signed by SSHSIG for a `MonotonicProof`
/// (excluding `key_id` and `signature_pem`).
pub fn monotonic_proof_digest(p: &MonotonicProof) -> Result<String, OathError> {
    #[derive(Serialize)]
    struct ProofPayload<'a> {
        verified_monotonic: bool,
        proof_id: &'a str,
        method: &'a str,
        domain_digest: &'a str,
        attested_by: &'a str,
    }
    let payload = ProofPayload {
        verified_monotonic: p.verified_monotonic,
        proof_id: &p.proof_id,
        method: &p.method,
        domain_digest: &p.domain_digest,
        attested_by: &p.attested_by,
    };
    Ok(canonical_json_and_sha256(&payload)?.1)
}

/// Canonical SHA-256 domain digest binding a `MonotonicProof` to the exact stack.
pub fn stack_domain_digest(stack: &[StackedTransition]) -> Result<String, OathError> {
    let mut digests = Vec::with_capacity(stack.len());
    for tr in stack {
        digests.push(transition_input_digest(tr)?);
    }
    Ok(canonical_json_and_sha256(&digests)?.1)
}

/// Summary of either monotonic binary search or safe fallback to full suffix evaluation.
#[derive(Debug, Clone)]
pub struct BisectionResult {
    pub used_bisection: bool,
    pub refused_reason: String,
    pub evaluations_count: usize,
    /// `None` if no prefix failed.
    pub first_failing_index: Option<usize>,
    pub first_failing_id: String,
    pub results: Vec<TransitionEvalResult>,
}

/// Summary of ordered publication across a speculative stack.
#[derive(Debug, Clone, Default)]
pub struct PublishResult {
    pub published_ids: Vec<String>,
    pub published_commits: Vec<String>,
    pub failed_id: String,
    pub reason_code: String,
}

/// Evaluates, invalidates, publishes, and (when proven monotonic) bisects bounded
/// speculative transition stacks.
pub struct Engine {
    git: GitSession,
    allowed_signers: Vec<SignerIdentity>,
    active_trust_epoch: Counter,
    now_fn: NowFn,
}

impl Engine {
    /// Creates an `Engine` with no preconfigured signers. Call `set_trust_config`
    /// or use `with_config` before `publish_ordered` or verified monotonic
    /// `bisect_failure` (both fail closed without allowed signers).
    pub fn new(git: GitSession) -> Self {
        Self::with_config(EngineConfig {
            git,
            allowed_signers: Vec::new(),
            active_trust_epoch: Counter(0),
            now_fn: None,
        })
    }

    /// Creates an `Engine` with role-scoped allowed signers and active trust epoch.
    pub fn with_config(cfg: EngineConfig) -> Self {
        let now_fn = cfg.now_fn.unwrap_or_else(|| Arc::new(Utc::now));
        Self {
            git: cfg.git,
            allowed_signers: cfg.allowed_signers,
            active_trust_epoch: cfg.active_trust_epoch,
            now_fn,
        }
    }

    pub fn set_trust_config(&mut self, allowed_signers: Vec<SignerIdentity>, active_trust_epoch: Counter) {
        self.allowed_signers = allowed_signers;
        self.active_trust_epoch = active_trust_epoch;
    }

    pub fn git(&self) -> &GitSession {
        &self.git
    }

    /// Evaluates S1..Sk in order:
    /// 1. Reclassifies every stacked tree (B -> T1, T1 -> T2, ...).
    /// 2. Propagates `next_inventory(Si)` directly into `S(i+1)`'s `accepted_inventory`.
    /// 3. Invalidates and recomputes ALL dependent suffixes whenever any prefix changes.
    pub fn evaluate_stack(
        &self,
        initial_accepted: &Inventory,
        stack: &[StackedTransition],
        prev_cache: Option<&BTreeMap<String, TransitionEvalResult>>,
    ) -> Result<(Vec<TransitionEvalResult>, BTreeMap<String, TransitionEvalResult>), SpeculationError> {
        let mut results = Vec::with_capacity(stack.len());
        let mut next_cache = BTreeMap::new();

        let mut current_accepted = initial_accepted.clone();
        let mut prev_effective_key = "root".to_string();
        let mut prefix_dirty = false;
        let mut invalidated_by = String::new();

        for (i, tr) in stack.iter().enumerate() {
            let mut res = TransitionEvalResult {
                id: tr.id.clone(),
                index: i,
                base_commit: tr.base_commit.clone(),
                candidate_commit: tr.candidate_commit.clone(),
                candidate_tree: String::new(),
                diff_class: None,
                inventory_result: None,
                input_inventory_digest: String::new(),
                next_inventory_digest: String::new(),
                effective_key: String::new(),
                passed: false,
                recomputed: false,
                invalidated_by: String::new(),
                reason_code: REASON_OK.to_string(),
                findings: Vec::new(),
            };

            if i > 0 && tr.base_commit != stack[i - 1].candidate_commit {
                res.passed = false;
                res.recomputed = true;
                res.reason_code = REASON_HEAD_ADVANCED.to_string();
                res.findings.push(DiagnosticFinding {
                    reason_code: REASON_HEAD_ADVANCED.to_string(),
                    case_id: String::new(),
                    path: tr.id.clone(),
                    retryable: false,
                    counterexample: String::new(),
                });
                prefix_dirty = true;
                if invalidated_by.is_empty() {
                    invalidated_by = tr.id.clone();
                }
                next_cache.insert(tr.id.clone(), res.clone());
                results.push(res);
                continue;
            }

            let in_inv_digest = canonical_json_and_sha256(&current_accepted)?.1;
            let tr_digest = transition_input_digest(tr)?;
            #[derive(Serialize)]
            struct EffKey<'a> {
                prev: &'a str,
                tr: &'a str,
                inv: &'a str,
            }
            let eff_key = canonical_json_and_sha256(&EffKey {
                prev: &prev_effective_key,
                tr: &tr_digest,
                inv: &in_inv_digest,
            })?
            .1;
            res.input_inventory_digest = in_inv_digest;
            res.effective_key = eff_key.clone();

            if !prefix_dirty
                && let Some(cache) = prev_cache
                && let Some(cached) = cache.get(&tr.id)
                && cached.effective_key == eff_key
            {
                let mut hit = cached.clone();
                hit.index = i;
                hit.recomputed = false;
                hit.invalidated_by.clear();
                if let Some(inv) = &hit.inventory_result
                    && !inv.next_inventory.cases.is_empty()
                {
                    current_accepted = inv.next_inventory.clone();
                }
                next_cache.insert(tr.id.clone(), hit.clone());
                results.push(hit);
                prev_effective_key = eff_key;
                continue;
            }

            res.recomputed = true;
            if prefix_dirty {
                res.invalidated_by = invalidated_by.clone();
            } else {
                prefix_dirty = true;
                invalidated_by = tr.id.clone();
            }

            let base_oid = Oid::from_hex_for_kind(&tr.base_commit, self.git.hash_kind())?;
            let cand_oid = Oid::from_hex_for_kind(&tr.candidate_commit, self.git.hash_kind())?;
            let base_snap = self.git.open_commit(base_oid)?;
            let cand_snap = self.git.open_commit(cand_oid)?;
            let cand_tree = cand_snap.tree_oid.to_hex_string();
            res.candidate_tree = cand_tree.clone();

            if (!tr.candidate_tree.is_empty() && tr.candidate_tree != cand_tree)
                || tr
                    .receipt
                    .as_ref()
                    .is_some_and(|r| !r.candidate_tree.is_empty() && r.candidate_tree != cand_tree)
            {
                res.passed = false;
                res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                res.findings.push(DiagnosticFinding {
                    reason_code: REASON_AUTHORITATIVE_CONFLICT.to_string(),
                    case_id: String::new(),
                    path: tr.id.clone(),
                    retryable: false,
                    counterexample: String::new(),
                });
                next_cache.insert(tr.id.clone(), res.clone());
                results.push(res);
                prev_effective_key = eff_key;
                continue;
            }

            // 1. Reclassify EVERY stacked tree.
            let diff_report =
                self.git
                    .diff_trees(base_snap.tree_oid, cand_snap.tree_oid, DiffBackendPolicy::Auto)?;
            let normalized_diff = normalize_diff(&diff_report.entries)?;
            let built_manifest = build_source_manifest(
                &self.git,
                &cand_snap,
                tr.policy.allow_submodules,
                tr.policy.allow_lfs,
            )?;
            let diff_class = classify_diff(
                Some(&tr.policy),
                &normalized_diff,
                Some(&built_manifest.manifest),
            )?;
            res.diff_class = Some(diff_class.clone());

            // 2. Propagate accepted inventory across S1 -> S2 -> ... -> Sk.
            let inv_res = reconcile_inventory(&InventoryReconcileInput {
                policy: Some(tr.policy.clone()),
                target_platform: tr.platform.clone(),
                accepted_inventory: current_accepted.clone(),
                signed_requirements: tr.signed_requirements.clone(),
                authorized_renames: tr.authorized_renames.clone(),
                authorized_retires: tr.authorized_retires.clone(),
                approved_additions: tr.approved_additions.clone(),
                observed_cases: tr.observed_cases.clone(),
                observed_by_candidate: tr.observed_by_candidate,
            })?;
            if !inv_res.next_inventory.cases.is_empty() {
                res.next_inventory_digest = canonical_json_and_sha256(&inv_res.next_inventory)?.1;
            }

            // Fail closed: ONLY ordinary and pre_authorized diffs may pass without approval.
            res.passed = true;
            if diff_class.class != ChangeClass::Ordinary
                && diff_class.class != ChangeClass::PreAuthorized
            {
                res.passed = false;
                res.reason_code = if diff_class.class == ChangeClass::ReviewRequired {
                    REASON_CONTROL_CHANGE_UNAPPROVED.to_string()
                } else {
                    REASON_POLICY_VIOLATION.to_string()
                };
                if let Some(proh) = &diff_class.prohibited_findings {
                    res.findings.extend(proh.clone());
                }
                if let Some(reasons) = &diff_class.review_reasons {
                    for dec in reasons {
                        res.findings.push(DiagnosticFinding {
                            reason_code: safe_reason_code(&dec.reason_code).to_string(),
                            case_id: String::new(),
                            path: dec.id.clone(),
                            retryable: false,
                            counterexample: String::new(),
                        });
                    }
                }
                if res.findings.is_empty() {
                    res.findings.push(DiagnosticFinding {
                        reason_code: res.reason_code.clone(),
                        case_id: String::new(),
                        path: tr.id.clone(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
            } else if !inv_res.passed {
                res.passed = false;
                res.reason_code = classify_inv_failure(&inv_res).to_string();
                for id in &inv_res.missing_cases {
                    res.findings.push(DiagnosticFinding {
                        reason_code: REASON_REQUIRED_CASE_MISSING.to_string(),
                        case_id: id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
                for id in &inv_res.failed_cases {
                    res.findings.push(DiagnosticFinding {
                        reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
                        case_id: id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
                for id in &inv_res.skipped_cases {
                    res.findings.push(DiagnosticFinding {
                        reason_code: REASON_REQUIRED_CASE_SKIPPED.to_string(),
                        case_id: id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
                res.findings.extend(inv_res.downgrade_reasons.clone());
            }

            if !inv_res.next_inventory.cases.is_empty() {
                current_accepted = inv_res.next_inventory.clone();
            }
            res.inventory_result = Some(inv_res);
            next_cache.insert(tr.id.clone(), res.clone());
            results.push(res);
            prev_effective_key = eff_key;
        }

        Ok((results, next_cache))
    }

    /// Publishes validated transitions strictly in order (S1 before S2 ...),
    /// enforcing protected branch `refs/heads/*`, exact `results[i]`-to-`stack[i]`
    /// binding, exact sole parent `commit_parents(C) == [expected_base]`, and a
    /// mandatory DSSE-signed, validated `AdmissionReceipt`.
    pub fn publish_ordered(
        &self,
        target_ref: &str,
        initial_base_oid: &str,
        results: &[TransitionEvalResult],
        stack: &[StackedTransition],
    ) -> (PublishResult, Result<(), SpeculationError>) {
        let mut pub_res = PublishResult::default();
        if results.len() != stack.len() {
            return (
                pub_res,
                Err(SpeculationError::Other(
                    "speculation: results and stack length mismatch".into(),
                )),
            );
        }
        if !target_ref.starts_with("refs/heads/") || !is_valid_git_ref_name(target_ref) {
            return (
                pub_res,
                Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("target_ref {target_ref:?} must be a valid protected branch ref under refs/heads/"),
                    false,
                )
                .into()),
            );
        }
        if self.allowed_signers.is_empty() {
            return (
                pub_res,
                Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "publish refused: no allowed signers configured for admission receipt verification",
                    false,
                )
                .into()),
            );
        }

        let now = (self.now_fn)();
        let mut expected_base = initial_base_oid.to_string();

        for (i, tr) in stack.iter().enumerate() {
            let res = &results[i];
            if !res.passed {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = safe_reason_code(&res.reason_code).to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::Failed,
                        safe_reason_code(&res.reason_code),
                        format!("cannot publish transition {:?} or dependent suffixes: failed evaluation", tr.id),
                        false,
                    )
                    .into()),
                );
            }
            if res.id != tr.id
                || res.base_commit != tr.base_commit
                || res.candidate_commit != tr.candidate_commit
            {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("results[{i}] does not match stack[{i}] ({:?})", tr.id),
                        false,
                    )
                    .into()),
                );
            }
            if tr.base_commit != expected_base {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_HEAD_ADVANCED.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::Stale,
                        REASON_HEAD_ADVANCED,
                        format!("transition {:?} base {} does not match current target {expected_base}", tr.id, tr.base_commit),
                        false,
                    )
                    .into()),
                );
            }

            let live_oid = match self.git.resolve_rev_cli(target_ref) {
                Ok(oid) => oid.to_hex_string(),
                Err(e) => return (pub_res, Err(e.into())),
            };
            if live_oid != expected_base {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_HEAD_ADVANCED.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::Stale,
                        REASON_HEAD_ADVANCED,
                        format!("target ref {target_ref} at {live_oid}, expected {expected_base}"),
                        false,
                    )
                    .into()),
                );
            }

            let cand_oid = match Oid::from_hex_for_kind(&tr.candidate_commit, self.git.hash_kind()) {
                Ok(o) => o,
                Err(e) => return (pub_res, Err(e.into())),
            };
            let cand_snap = match self.git.open_commit(cand_oid) {
                Ok(s) => s,
                Err(e) => return (pub_res, Err(e.into())),
            };
            let actual_tree = cand_snap.tree_oid.to_hex_string();
            if res.candidate_tree != actual_tree {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("transition {:?} evaluated tree {} != actual tree {actual_tree}", tr.id, res.candidate_tree),
                        false,
                    )
                    .into()),
                );
            }
            if !tr.candidate_tree.is_empty() && actual_tree != tr.candidate_tree {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("transition {:?} tree {actual_tree} != expected {}", tr.id, tr.candidate_tree),
                        false,
                    )
                    .into()),
                );
            }

            // Exact sole parent: commit_parents(C) == [expected_base] (R49).
            let parents = match self.git.commit_parents(cand_oid) {
                Ok(p) => p,
                Err(e) => {
                    pub_res.failed_id = tr.id.clone();
                    pub_res.reason_code = REASON_INFRA_FAULT.to_string();
                    return (pub_res, Err(e.into()));
                }
            };
            if parents.len() != 1 || parents[0].to_hex_string() != expected_base {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_SPEC_MISMATCH.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_SPEC_MISMATCH,
                        format!(
                            "transition {:?} candidate {} must have exact sole parent {expected_base}, got {parents:?}",
                            tr.id, tr.candidate_commit
                        ),
                        false,
                    )
                    .into()),
                );
            }

            let Some(env) = &tr.receipt_envelope else {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("transition {:?} missing required DSSE-signed AdmissionReceipt envelope", tr.id),
                        false,
                    )
                    .into()),
                );
            };
            let (stmt, _) = match verify_envelope_quorum(
                env,
                SSHSIG_NAMESPACE_ADMISSION,
                &self.allowed_signers,
                ALLOWED_ADMISSION_ROLES,
                1,
                now,
            ) {
                Ok(v) => v,
                Err(e) => {
                    pub_res.failed_id = tr.id.clone();
                    pub_res.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                    return (pub_res, Err(e.into()));
                }
            };
            if stmt.predicate_type != PREDICATE_TYPE_ADMISSION {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!(
                            "transition {:?} expected predicateType {:?}, got {:?}",
                            tr.id, PREDICATE_TYPE_ADMISSION, stmt.predicate_type
                        ),
                        false,
                    )
                    .into()),
                );
            }
            // Bind statement subject sha256 to signed predicate digest.
            let pred_bytes = stmt.predicate.get().as_bytes();
            let pred_hex = sha256_hex(pred_bytes);
            let subject_matched = stmt.subject.iter().any(|subj| {
                subj.digest
                    .get("sha256")
                    .is_some_and(|d| d.eq_ignore_ascii_case(&pred_hex))
            });
            if !subject_matched {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("transition {:?} admission envelope subject sha256 does not bind predicate digest", tr.id),
                        false,
                    )
                    .into()),
                );
            }
            let rec = match validate_admission_receipt(pred_bytes) {
                Ok(r) => r,
                Err(e) => {
                    pub_res.failed_id = tr.id.clone();
                    pub_res.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                    return (pub_res, Err(e.into()));
                }
            };
            let Some(expires_at) = rec.expires_at else {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("transition {:?} admission receipt missing expires_at", tr.id),
                        false,
                    )
                    .into()),
                );
            };
            if now >= expires_at {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::Stale,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("transition {:?} admission receipt expired", tr.id),
                        false,
                    )
                    .into()),
                );
            }
            if self.active_trust_epoch.0 == 0 || rec.trust_epoch != self.active_trust_epoch {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!(
                            "transition {:?} receipt trust_epoch {} != active {}",
                            tr.id, rec.trust_epoch.0, self.active_trust_epoch.0
                        ),
                        false,
                    )
                    .into()),
                );
            }
            if rec.status != GateStatus::Eligible
                || rec.target_ref != target_ref
                || rec.base_commit != tr.base_commit
                || rec.candidate_commit != tr.candidate_commit
                || rec.candidate_tree != actual_tree
            {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("transition {:?} receipt does not match target/commit/tree", tr.id),
                        false,
                    )
                    .into()),
                );
            }
            if let Some(raw_rec) = &tr.receipt {
                let d1 = canonical_json_and_sha256(&rec).map(|(_, d)| d);
                let d2 = canonical_json_and_sha256(raw_rec).map(|(_, d)| d);
                match (d1, d2) {
                    (Ok(a), Ok(b)) if a == b => {}
                    _ => {
                        pub_res.failed_id = tr.id.clone();
                        pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                        return (
                            pub_res,
                            Err(OathError::gate(
                                GateStatus::PolicyViolation,
                                REASON_AUTHORITATIVE_CONFLICT,
                                format!("transition {:?} receipt field does not match signed envelope", tr.id),
                                false,
                            )
                            .into()),
                        );
                    }
                }
            }

            let expected_old_oid = match Oid::from_hex_for_kind(&expected_base, self.git.hash_kind()) {
                Ok(o) => o,
                Err(e) => return (pub_res, Err(e.into())),
            };
            if let Err(e) =
                self.git
                    .conditional_update_ref(target_ref, cand_oid, Some(expected_old_oid))
            {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_HEAD_ADVANCED.to_string();
                return (pub_res, Err(e.into()));
            }

            // Re-verify landed ref commit tree matches signed candidate tree.
            let landed_oid = match self.git.resolve_rev_cli(target_ref) {
                Ok(o) => o,
                Err(e) => return (pub_res, Err(e.into())),
            };
            let landed_snap = match self.git.open_commit(landed_oid) {
                Ok(s) => s,
                Err(e) => return (pub_res, Err(e.into())),
            };
            let landed_hex = landed_oid.to_hex_string();
            let landed_tree = landed_snap.tree_oid.to_hex_string();
            if landed_hex != tr.candidate_commit || landed_tree != actual_tree {
                pub_res.failed_id = tr.id.clone();
                pub_res.reason_code = REASON_AUTHORITATIVE_CONFLICT.to_string();
                return (
                    pub_res,
                    Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_AUTHORITATIVE_CONFLICT,
                        format!("post-publish mismatch for {:?}", tr.id),
                        false,
                    )
                    .into()),
                );
            }

            pub_res.published_ids.push(tr.id.clone());
            pub_res.published_commits.push(landed_hex.clone());
            expected_base = landed_hex;
        }

        (pub_res, Ok(()))
    }

    /// Locates the earliest failing prefix in `stack`.
    /// STRICTLY requires an independently established signed `MonotonicProof`.
    /// If absent or invalid, bisection is REFUSED and the engine falls back to
    /// full sequential evaluation while returning `SpeculationError::MonotonicProofRequired`.
    pub fn bisect_failure<F>(
        &self,
        initial_accepted: &Inventory,
        stack: &[StackedTransition],
        mut predicate: Option<F>,
        proof: Option<&MonotonicProof>,
    ) -> Result<BisectionResult, SpeculationError>
    where
        F: FnMut(&[StackedTransition]) -> Result<(bool, Option<TransitionEvalResult>), SpeculationError>,
    {
        if stack.is_empty() {
            return Ok(BisectionResult {
                used_bisection: false,
                refused_reason: String::new(),
                evaluations_count: 0,
                first_failing_index: None,
                first_failing_id: String::new(),
                results: Vec::new(),
            });
        }

        if !self.verify_monotonic_proof(proof, stack) {
            let mut out = BisectionResult {
                used_bisection: false,
                refused_reason: "monotonic_proof_required".to_string(),
                evaluations_count: 0,
                first_failing_index: None,
                first_failing_id: String::new(),
                results: Vec::new(),
            };
            if let Some(ref mut pred) = predicate {
                for i in 0..stack.len() {
                    let (failed, eval_res) = pred(&stack[..=i])?;
                    out.evaluations_count += 1;
                    if let Some(r) = eval_res {
                        out.results.push(r);
                    }
                    if failed && out.first_failing_index.is_none() {
                        out.first_failing_index = Some(i);
                        out.first_failing_id = stack[i].id.clone();
                    }
                }
                return Err(SpeculationError::MonotonicProofRequired {
                    result: Box::new(out),
                });
            }
            let (res, _) = self.evaluate_stack(initial_accepted, stack, None)?;
            out.evaluations_count = res.len();
            for (i, r) in res.iter().enumerate() {
                if !r.passed {
                    out.first_failing_index = Some(i);
                    out.first_failing_id = r.id.clone();
                    break;
                }
            }
            out.results = res;
            return Err(SpeculationError::MonotonicProofRequired {
                result: Box::new(out),
            });
        }

        let Some(ref mut pred) = predicate else {
            return Err(SpeculationError::Other(
                "speculation: predicate must not be nil for monotonic bisection".into(),
            ));
        };

        let mut out = BisectionResult {
            used_bisection: true,
            refused_reason: String::new(),
            evaluations_count: 0,
            first_failing_index: None,
            first_failing_id: String::new(),
            results: Vec::new(),
        };

        let (last_failed, last_res) = pred(stack)?;
        out.evaluations_count += 1;
        if let Some(r) = last_res {
            out.results.push(r);
        }
        if !last_failed {
            return Ok(out);
        }

        let mut lo = 0usize;
        let mut hi = stack.len() - 1;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (failed, mid_res) = pred(&stack[..=mid])?;
            out.evaluations_count += 1;
            if let Some(r) = mid_res {
                out.results.push(r);
            }
            if failed {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        out.first_failing_index = Some(lo);
        out.first_failing_id = stack[lo].id.clone();
        Ok(out)
    }

    fn verify_monotonic_proof(
        &self,
        proof: Option<&MonotonicProof>,
        stack: &[StackedTransition],
    ) -> bool {
        let Some(proof) = proof else {
            return false;
        };
        if !proof.is_valid() || self.allowed_signers.is_empty() {
            return false;
        }
        let Ok(stack_digest) = stack_domain_digest(stack) else {
            return false;
        };
        if proof.domain_digest != stack_digest {
            return false;
        }
        let Ok(proof_digest) = monotonic_proof_digest(proof) else {
            return false;
        };
        let now = (self.now_fn)();
        let sig_pem = proof.signature_pem.as_bytes();
        let msg = proof_digest.as_bytes();

        for signer in &self.allowed_signers {
            if signer.revoked {
                continue;
            }
            if let Some(va) = signer.valid_after
                && now < va
            {
                continue;
            }
            if let Some(vb) = signer.valid_before
                && now >= vb
            {
                continue;
            }
            if !signer.namespaces.is_empty()
                && !signer.namespaces.iter().any(|ns| ns == SSHSIG_NAMESPACE_SPEC)
            {
                continue;
            }
            if !ALLOWED_PROOF_ROLES.iter().any(|r| *r == signer.role) {
                continue;
            }
            let Ok((pub_key, derived_key_id)) = parse_openssh_public_key(&signer.public_key) else {
                continue;
            };
            if !proof.key_id.is_empty()
                && proof.key_id != signer.key_id
                && proof.key_id != derived_key_id
            {
                continue;
            }
            if verify_sshsig(sig_pem, &pub_key, SSHSIG_NAMESPACE_SPEC, msg).is_ok()
                && proof.attested_by == signer.principal
            {
                let globally_revoked = self.allowed_signers.iter().any(|cand| {
                    cand.revoked
                        && parse_openssh_public_key(&cand.public_key)
                            .is_ok_and(|(_, r_id)| r_id == derived_key_id)
                });
                if !globally_revoked {
                    return true;
                }
            }
        }
        false
    }
}

fn transition_input_digest(tr: &StackedTransition) -> Result<String, OathError> {
    let policy_digest = canonical_json_and_sha256(&tr.policy)?.1;
    let receipt_digest = match &tr.receipt {
        Some(r) => canonical_json_and_sha256(r)?.1,
        None => String::new(),
    };
    let envelope_digest = match &tr.receipt_envelope {
        Some(e) => canonical_json_and_sha256(e)?.1,
        None => String::new(),
    };

    fn slice_is_empty<T>(s: &[T]) -> bool {
        s.is_empty()
    }

    #[derive(Serialize)]
    struct TrDigestInput<'a> {
        id: &'a str,
        base_commit: &'a str,
        candidate_commit: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        candidate_tree: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        policy_digest: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        receipt_digest: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        envelope_digest: &'a str,
        platform: &'a str,
        revision: i64,
        signed_requirements: &'a Inventory,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        authorized_renames: &'a BTreeMap<String, String>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        authorized_retires: &'a BTreeMap<String, bool>,
        #[serde(skip_serializing_if = "slice_is_empty")]
        approved_additions: &'a [InventoryCase],
        #[serde(skip_serializing_if = "slice_is_empty")]
        observed_cases: &'a [ObservedCase],
        observed_by_candidate: bool,
    }

    Ok(canonical_json_and_sha256(&TrDigestInput {
        id: &tr.id,
        base_commit: &tr.base_commit,
        candidate_commit: &tr.candidate_commit,
        candidate_tree: &tr.candidate_tree,
        policy_digest: &policy_digest,
        receipt_digest: &receipt_digest,
        envelope_digest: &envelope_digest,
        platform: &tr.platform,
        revision: tr.revision,
        signed_requirements: &tr.signed_requirements,
        authorized_renames: &tr.authorized_renames,
        authorized_retires: &tr.authorized_retires,
        approved_additions: &tr.approved_additions,
        observed_cases: &tr.observed_cases,
        observed_by_candidate: tr.observed_by_candidate,
    })?
    .1)
}

fn classify_inv_failure(inv: &InventoryReconcileResult) -> &'static str {
    if !inv.missing_cases.is_empty() {
        REASON_REQUIRED_CASE_MISSING
    } else if !inv.failed_cases.is_empty() {
        REASON_REQUIRED_CASE_FAILED
    } else if !inv.skipped_cases.is_empty() {
        REASON_REQUIRED_CASE_SKIPPED
    } else if !inv.duplicate_cases.is_empty() {
        REASON_DUPLICATE_TERMINAL_EVENT
    } else if !inv.incomplete_cases.is_empty() {
        REASON_INCOMPLETE_EXECUTION
    } else if !inv.unclassified_cases.is_empty() {
        REASON_UNCLASSIFIED_CASE
    } else if let Some(first) = inv.downgrade_reasons.first() {
        safe_reason_code(&first.reason_code)
    } else {
        REASON_POLICY_VIOLATION
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use oath_core::{
        AssuranceDimensions, AssignmentSnapshot, AuthoritativeView, CaseOutcomeStatus,
        InTotoStatement, InTotoSubject, PlatformRule, IN_TOTO_STATEMENT_TYPE_V1,
        SCHEMA_VERSION_ADMISSION, SCHEMA_VERSION_POLICY,
    };
    use oath_evidence::dsse::sign_statement;
    use oath_evidence::keys::generate_ed25519_keypair;
    use oath_evidence::sshsig::sign_sshsig;
    use serde_json::value::RawValue;
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use tempfile::TempDir;

    type SignRawFn = Box<dyn Fn(&str, &[u8]) -> Vec<u8>>;

    struct TestSigner {
        signer: SignerIdentity,
        sign_stmt: Box<dyn Fn(&InTotoStatement) -> DSSEEnvelope>,
        sign_raw: SignRawFn,
    }

    fn make_spec_test_signer(principal: &str, role: &str, namespaces: Vec<String>) -> TestSigner {
        let (_, priv_key, pub_ssh) = generate_ed25519_keypair();
        let (_, key_id) = parse_openssh_public_key(&pub_ssh).unwrap();
        let priv_stmt = priv_key.clone();
        let kid = key_id.clone();
        let signer = SignerIdentity {
            principal: principal.to_string(),
            key_id,
            public_key: pub_ssh,
            role: role.to_string(),
            namespaces,
            revoked: false,
            valid_after: None,
            valid_before: None,
        };
        TestSigner {
            signer,
            sign_stmt: Box::new(move |stmt| {
                sign_statement(stmt, SSHSIG_NAMESPACE_ADMISSION, &kid, &priv_stmt).unwrap()
            }),
            sign_raw: Box::new(move |ns, msg| sign_sshsig(&priv_key, ns, msg).unwrap()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_admission_for_stack(
        s: &TestSigner,
        target_ref: &str,
        base_oid: &str,
        cand_oid: &str,
        cand_tree: &str,
        now: DateTime<Utc>,
        expires_at: Option<DateTime<Utc>>,
        epoch: Counter,
    ) -> (DSSEEnvelope, AdmissionReceipt) {
        let inv = Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "core".to_string(),
            platform: "linux/amd64".to_string(),
            cases: vec![make_case("pkg::TestBase")],
        };
        let rec = AdmissionReceipt {
            schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
            project_id: "proj-spec".to_string(),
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
            required_signers: Some(vec![s.signer.principal.clone()]),
            assignment_snapshot: AssignmentSnapshot {
                snapshot_id: "snap-1".to_string(),
                authoritative_lookup: true,
                authoritative_absent: true,
                assignments: None,
            },
            required_profiles: Some(vec!["core".to_string()]),
            required_verifiers: Some(vec!["go-test".to_string()]),
            expected_inventory: inv.clone(),
            observed_cases: Some(vec![make_observed_pass("pkg::TestBase")]),
            next_inventory: inv,
            sealed_group_ids: Some(vec!["grp-1".to_string()]),
            sealed_run_ids: Some(vec!["run-1".to_string()]),
            design_evidence_digests: None,
            impl_evidence_digests: Some(vec!["e".repeat(64)]),
            approval_refs: None,
            waiver_refs: None,
            revocation_check_digest: String::new(),
            expires_at,
            status: GateStatus::Eligible,
            issued_at: now,
        };
        let (canon, dig) = canonical_json_and_sha256(&rec).unwrap();
        let pred = RawValue::from_string(String::from_utf8(canon).unwrap()).unwrap();
        let mut digest_map = BTreeMap::new();
        digest_map.insert("sha256".to_string(), dig);
        let stmt = InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: rec.project_id.clone(),
                digest: digest_map,
            }],
            predicate_type: PREDICATE_TYPE_ADMISSION.to_string(),
            predicate: pred,
        };
        let env = (s.sign_stmt)(&stmt);
        (env, rec)
    }

    fn run_git(dir: &Path, args: &[&str]) -> String {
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

    struct StackRepo {
        _dir: TempDir,
        path: std::path::PathBuf,
        base_oid: String,
        c1: String,
        t1: String,
        c2: String,
        t2: String,
        c3: String,
        t3: String,
    }

    fn init_stack_repo() -> StackRepo {
        let dir = TempDir::new().unwrap();
        let p = dir.path().to_path_buf();
        run_git(&p, &["init", "-b", "main"]);
        fs::write(p.join("src.go"), "package main\nfunc main() {}\n").unwrap();
        run_git(&p, &["add", "."]);
        run_git(&p, &["commit", "-m", "B"]);
        let base_oid = run_git(&p, &["rev-parse", "HEAD"]);

        run_git(&p, &["checkout", "--detach", &base_oid]);
        fs::write(p.join("src.go"), "package main\n// s1\nfunc main() {}\n").unwrap();
        run_git(&p, &["add", "."]);
        run_git(&p, &["commit", "-m", "C1"]);
        let c1 = run_git(&p, &["rev-parse", "HEAD"]);
        let t1 = run_git(&p, &["rev-parse", "HEAD^{tree}"]);

        fs::write(p.join("src.go"), "package main\n// s1+s2\nfunc main() {}\n").unwrap();
        run_git(&p, &["add", "."]);
        run_git(&p, &["commit", "-m", "C2"]);
        let c2 = run_git(&p, &["rev-parse", "HEAD"]);
        let t2 = run_git(&p, &["rev-parse", "HEAD^{tree}"]);

        fs::write(p.join("src.go"), "package main\n// s1+s2+s3\nfunc main() {}\n").unwrap();
        run_git(&p, &["add", "."]);
        run_git(&p, &["commit", "-m", "C3"]);
        let c3 = run_git(&p, &["rev-parse", "HEAD"]);
        let t3 = run_git(&p, &["rev-parse", "HEAD^{tree}"]);

        run_git(&p, &["checkout", "main"]);
        StackRepo {
            _dir: dir,
            path: p,
            base_oid,
            c1,
            t1,
            c2,
            t2,
            c3,
            t3,
        }
    }

    fn test_policy() -> Policy {
        let floor = AssuranceDimensions {
            min_isolation_tier: 1,
            oracle_independence: "protected_blackbox".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            ..Default::default()
        };
        Policy {
            schema_version: SCHEMA_VERSION_POLICY.to_string(),
            project_id: "proj-spec".to_string(),
            target_ref: "refs/heads/main".to_string(),
            mode: "B2".to_string(),
            strict_mode: false,
            trust_epoch: Counter(1),
            salt: "salt-1".to_string(),
            spec_root_prefixes: Some(vec![".oath/spec-chain/".to_string()]),
            evidence_prefixes: Some(vec![".oath/evidence/".to_string()]),
            allow_submodules: false,
            allow_lfs: false,
            allow_multi_assignment: false,
            allow_cross_job_import: false,
            allow_selective_reuse: false,
            default_profile: "core".to_string(),
            required_profiles: Some(vec!["core".to_string()]),
            required_verifiers: Some(vec!["go-test".to_string()]),
            hard_floors: floor.clone(),
            default_new_case_floor: floor,
            allowed_env_vars: None,
            pre_declared_platform_map: None,
            control_patterns: None,
            required_review_quorum: Counter(0),
            require_personal_sig: false,
            max_infra_retries: Counter(0),
            global_worker_budget: Counter(0),
            allow_solo_maintainer: false,
            digest: String::new(),
        }
    }

    fn make_case(id: &str) -> InventoryCase {
        InventoryCase {
            id: id.to_string(),
            suite: "pkg".to_string(),
            leaf: id.to_string(),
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
        }
    }

    fn make_observed_pass(id: &str) -> ObservedCase {
        ObservedCase {
            id: id.to_string(),
            package: "pkg".to_string(),
            test: id.to_string(),
            leaf: id.to_string(),
            purpose: "unit".to_string(),
            status: CaseOutcomeStatus::Pass,
            duration_ms: Counter(0),
            terminal_count: Counter(1),
            platform: "linux/amd64".to_string(),
            independent: true,
            event_id: String::new(),
            diagnostic: String::new(),
        }
    }

    #[test]
    fn add_then_remove_across_s1_and_s2_is_caught() {
        let sr = init_stack_repo();
        let eng = Engine::new(GitSession::open(&sr.path).unwrap());
        let pol = test_policy();
        let base_case = make_case("pkg::TestBase");
        let new_case = make_case("pkg::TestAddedInS1");
        let initial = Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "core".to_string(),
            platform: "linux/amd64".to_string(),
            cases: vec![base_case],
        };
        let stack = vec![
            StackedTransition {
                id: "S1".to_string(),
                base_commit: sr.base_oid.clone(),
                candidate_commit: sr.c1.clone(),
                candidate_tree: sr.t1.clone(),
                policy: pol.clone(),
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: vec![new_case],
                observed_cases: vec![
                    make_observed_pass("pkg::TestBase"),
                    make_observed_pass("pkg::TestAddedInS1"),
                ],
                observed_by_candidate: false,
                receipt: None,
                receipt_envelope: None,
                revision: 0,
            },
            StackedTransition {
                id: "S2".to_string(),
                base_commit: sr.c1.clone(),
                candidate_commit: sr.c2.clone(),
                candidate_tree: sr.t2.clone(),
                policy: pol,
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_observed_pass("pkg::TestBase")],
                observed_by_candidate: false,
                receipt: None,
                receipt_envelope: None,
                revision: 0,
            },
        ];

        let (results, _) = eng.evaluate_stack(&initial, &stack, None).unwrap();
        assert!(results[0].passed, "{:?}", results[0]);
        assert!(!results[1].passed, "S2 must fail when propagated case is dropped");
        assert_eq!(results[1].reason_code, REASON_REQUIRED_CASE_MISSING);
    }

    #[test]
    fn suffix_invalidation_and_ordered_publication_tree_match() {
        let sr = init_stack_repo();
        let pub_s = make_spec_test_signer(
            "pub-alice",
            "publisher",
            vec![SSHSIG_NAMESPACE_ADMISSION.to_string()],
        );
        let now = Utc.with_ymd_and_hms(2027, 2, 1, 12, 0, 0).unwrap();
        let exp = now + chrono::Duration::hours(1);
        let eng = Engine::with_config(EngineConfig {
            git: GitSession::open(&sr.path).unwrap(),
            allowed_signers: vec![pub_s.signer.clone()],
            active_trust_epoch: Counter(1),
            now_fn: Some(Arc::new(move || now)),
        });
        let pol = test_policy();
        let initial = Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "core".to_string(),
            platform: "linux/amd64".to_string(),
            cases: vec![make_case("pkg::TestBase")],
        };

        let (env1, rec1) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.base_oid, &sr.c1, &sr.t1, now, Some(exp), Counter(1));
        let (env2, rec2) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.c1, &sr.c2, &sr.t2, now, Some(exp), Counter(1));
        let (env3, rec3) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.c2, &sr.c3, &sr.t3, now, Some(exp), Counter(1));

        let mut stack = vec![
            StackedTransition {
                id: "S1".to_string(),
                base_commit: sr.base_oid.clone(),
                candidate_commit: sr.c1.clone(),
                candidate_tree: sr.t1.clone(),
                policy: pol.clone(),
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_observed_pass("pkg::TestBase")],
                observed_by_candidate: false,
                receipt: Some(rec1),
                receipt_envelope: Some(env1),
                revision: 1,
            },
            StackedTransition {
                id: "S2".to_string(),
                base_commit: sr.c1.clone(),
                candidate_commit: sr.c2.clone(),
                candidate_tree: sr.t2.clone(),
                policy: pol.clone(),
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_observed_pass("pkg::TestBase")],
                observed_by_candidate: false,
                receipt: Some(rec2),
                receipt_envelope: Some(env2),
                revision: 1,
            },
            StackedTransition {
                id: "S3".to_string(),
                base_commit: sr.c2.clone(),
                candidate_commit: sr.c3.clone(),
                candidate_tree: sr.t3.clone(),
                policy: pol,
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_observed_pass("pkg::TestBase")],
                observed_by_candidate: false,
                receipt: Some(rec3),
                receipt_envelope: Some(env3),
                revision: 1,
            },
        ];

        let (res1, cache1) = eng.evaluate_stack(&initial, &stack, None).unwrap();
        for r in &res1 {
            assert!(r.passed && r.recomputed);
        }

        let (res2, cache2) = eng.evaluate_stack(&initial, &stack, Some(&cache1)).unwrap();
        for r in &res2 {
            assert!(!r.recomputed, "expected cache hit for {}", r.id);
        }

        stack[1].revision = 2;
        let (res3, _) = eng.evaluate_stack(&initial, &stack, Some(&cache2)).unwrap();
        assert!(!res3[0].recomputed);
        assert!(res3[1].recomputed && res3[2].recomputed);
        assert_eq!(res3[2].invalidated_by, "S2");

        // Ordered publication refuses mismatched candidate tree on S2 after S1 lands.
        let mut bad_stack = stack.clone();
        bad_stack[1].candidate_tree = "f".repeat(64);
        let (bad_pub, bad_err) = eng.publish_ordered("refs/heads/main", &sr.base_oid, &res3, &bad_stack);
        assert!(bad_err.is_err());
        assert_eq!(bad_pub.failed_id, "S2");
        assert_eq!(bad_pub.published_ids, vec!["S1"]);

        // Reset ref to base_oid and verify clean ordered publication S1 -> S2 -> S3.
        let b_oid = Oid::from_hex_for_kind(&sr.base_oid, eng.git().hash_kind()).unwrap();
        let c1_oid = Oid::from_hex_for_kind(&sr.c1, eng.git().hash_kind()).unwrap();
        eng.git()
            .conditional_update_ref("refs/heads/main", b_oid, Some(c1_oid))
            .unwrap();
        let (pub_res, pub_err) = eng.publish_ordered("refs/heads/main", &sr.base_oid, &res3, &stack);
        assert!(pub_err.is_ok(), "{pub_err:?}");
        assert_eq!(pub_res.published_ids, vec!["S1", "S2", "S3"]);
        assert_eq!(run_git(&sr.path, &["rev-parse", "refs/heads/main"]), sr.c3);
    }

    #[test]
    fn bisection_monotonic_proof_and_non_monotonic_refusal() {
        let sr = init_stack_repo();
        let prover = make_spec_test_signer(
            "oath-proof-checker",
            "verifier",
            vec![SSHSIG_NAMESPACE_SPEC.to_string()],
        );
        let now = Utc.with_ymd_and_hms(2027, 2, 1, 12, 0, 0).unwrap();
        let eng = Engine::with_config(EngineConfig {
            git: GitSession::open(&sr.path).unwrap(),
            allowed_signers: vec![prover.signer.clone()],
            active_trust_epoch: Counter(1),
            now_fn: Some(Arc::new(move || now)),
        });
        let pol = test_policy();
        let stack = vec![
            StackedTransition {
                id: "S1".to_string(),
                base_commit: sr.base_oid.clone(),
                candidate_commit: sr.c1.clone(),
                candidate_tree: sr.t1.clone(),
                policy: pol.clone(),
                platform: String::new(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: Vec::new(),
                observed_by_candidate: false,
                receipt: None,
                receipt_envelope: None,
                revision: 0,
            },
            StackedTransition {
                id: "S2".to_string(),
                base_commit: sr.c1.clone(),
                candidate_commit: sr.c2.clone(),
                candidate_tree: sr.t2.clone(),
                policy: pol.clone(),
                platform: String::new(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: Vec::new(),
                observed_by_candidate: false,
                receipt: None,
                receipt_envelope: None,
                revision: 0,
            },
            StackedTransition {
                id: "S3".to_string(),
                base_commit: sr.c2.clone(),
                candidate_commit: sr.c3.clone(),
                candidate_tree: sr.t3.clone(),
                policy: pol,
                platform: String::new(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: Vec::new(),
                observed_by_candidate: false,
                receipt: None,
                receipt_envelope: None,
                revision: 0,
            },
        ];

        let non_mono_pred = |prefix: &[StackedTransition]| Ok((prefix.len() == 2, None));
        let err = eng
            .bisect_failure(&Inventory::default(), &stack, Some(non_mono_pred), None)
            .unwrap_err();
        match err {
            SpeculationError::MonotonicProofRequired { result } => {
                assert!(!result.used_bisection);
                assert_eq!(result.refused_reason, "monotonic_proof_required");
                assert_eq!(result.evaluations_count, 3);
                assert_eq!(result.first_failing_id, "S2");
            }
            other => panic!("expected MonotonicProofRequired, got {other:?}"),
        }

        let unverified = MonotonicProof {
            verified_monotonic: false,
            proof_id: "p0".to_string(),
            method: "heuristic".to_string(),
            domain_digest: "d0".to_string(),
            attested_by: "checker".to_string(),
            key_id: String::new(),
            signature_pem: String::new(),
        };
        let err2 = eng
            .bisect_failure(
                &Inventory::default(),
                &stack,
                Some(non_mono_pred),
                Some(&unverified),
            )
            .unwrap_err();
        assert!(err2.is_monotonic_proof_required());

        let unsigned = MonotonicProof {
            verified_monotonic: true,
            proof_id: "forged-1".to_string(),
            method: "formal_monotonicity".to_string(),
            domain_digest: "a".repeat(64),
            attested_by: "oath-proof-checker".to_string(),
            key_id: String::new(),
            signature_pem: String::new(),
        };
        let err3 = eng
            .bisect_failure(
                &Inventory::default(),
                &stack,
                Some(non_mono_pred),
                Some(&unsigned),
            )
            .unwrap_err();
        assert!(err3.is_monotonic_proof_required());

        let mono_pred = |prefix: &[StackedTransition]| Ok((prefix.len() >= 2, None));
        let dom_dig = stack_domain_digest(&stack).unwrap();
        let mut proof = MonotonicProof {
            verified_monotonic: true,
            proof_id: "mono-proof-1".to_string(),
            method: "formal_monotonicity".to_string(),
            domain_digest: dom_dig,
            attested_by: prover.signer.principal.clone(),
            key_id: prover.signer.key_id.clone(),
            signature_pem: String::new(),
        };
        let p_dig = monotonic_proof_digest(&proof).unwrap();
        let sig_pem = (prover.sign_raw)(SSHSIG_NAMESPACE_SPEC, p_dig.as_bytes());
        proof.signature_pem = String::from_utf8(sig_pem).unwrap();

        let bisected = eng
            .bisect_failure(&Inventory::default(), &stack, Some(mono_pred), Some(&proof))
            .unwrap();
        assert!(bisected.used_bisection);
        assert_eq!(bisected.first_failing_id, "S2");
        assert_eq!(bisected.first_failing_index, Some(1));
    }

    #[test]
    fn p008_p009_p109_speculation_security_regressions() {
        let sr = init_stack_repo();
        let pub_s = make_spec_test_signer(
            "pub-spec",
            "publisher",
            vec![SSHSIG_NAMESPACE_ADMISSION.to_string()],
        );
        let now = Utc.with_ymd_and_hms(2027, 2, 1, 12, 0, 0).unwrap();
        let exp = now + chrono::Duration::hours(1);
        let past = now - chrono::Duration::minutes(1);
        let eng = Engine::with_config(EngineConfig {
            git: GitSession::open(&sr.path).unwrap(),
            allowed_signers: vec![pub_s.signer.clone()],
            active_trust_epoch: Counter(2),
            now_fn: Some(Arc::new(move || now)),
        });
        let mut pol = test_policy();
        pol.trust_epoch = Counter(2);
        let initial = Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "core".to_string(),
            platform: "linux/amd64".to_string(),
            cases: vec![make_case("pkg::TestBase")],
        };

        // P0-08: ChangeClass::ReviewRequired (.github/workflows/ci.yml) MUST NOT pass!
        run_git(&sr.path, &["checkout", "--detach", &sr.base_oid]);
        let wf_dir = sr.path.join(".github").join("workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(wf_dir.join("ci.yml"), "name: evil\n").unwrap();
        run_git(&sr.path, &["add", "."]);
        run_git(&sr.path, &["commit", "-m", "touch workflow"]);
        let wf_commit = run_git(&sr.path, &["rev-parse", "HEAD"]);
        let wf_tree = run_git(&sr.path, &["rev-parse", "HEAD^{tree}"]);
        run_git(&sr.path, &["checkout", "main"]);

        let (wf_env, wf_rec) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.base_oid, &wf_commit, &wf_tree, now, Some(exp), Counter(2));
        let wf_stack = vec![StackedTransition {
            id: "S-wf".to_string(),
            base_commit: sr.base_oid.clone(),
            candidate_commit: wf_commit,
            candidate_tree: wf_tree,
            policy: pol.clone(),
            platform: "linux/amd64".to_string(),
            signed_requirements: Inventory::default(),
            authorized_renames: BTreeMap::new(),
            authorized_retires: BTreeMap::new(),
            approved_additions: Vec::new(),
            observed_cases: vec![make_observed_pass("pkg::TestBase")],
            observed_by_candidate: false,
            receipt: Some(wf_rec),
            receipt_envelope: Some(wf_env),
            revision: 0,
        }];
        let (wf_res, _) = eng.evaluate_stack(&initial, &wf_stack, None).unwrap();
        assert!(!wf_res[0].passed, "P0-08: workflow modification must fail");
        assert_eq!(wf_res[0].reason_code, REASON_CONTROL_CHANGE_UNAPPROVED);

        // P1-09: Policy tightening on S2 invalidates S2 and suffix S3.
        let (env1, rec1) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.base_oid, &sr.c1, &sr.t1, now, Some(exp), Counter(2));
        let (env2, rec2) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.c1, &sr.c2, &sr.t2, now, Some(exp), Counter(2));
        let (env3, rec3) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.c2, &sr.c3, &sr.t3, now, Some(exp), Counter(2));
        let mut stack = vec![
            StackedTransition {
                id: "S1".to_string(),
                base_commit: sr.base_oid.clone(),
                candidate_commit: sr.c1.clone(),
                candidate_tree: sr.t1.clone(),
                policy: pol.clone(),
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_observed_pass("pkg::TestBase")],
                observed_by_candidate: false,
                receipt: Some(rec1),
                receipt_envelope: Some(env1),
                revision: 0,
            },
            StackedTransition {
                id: "S2".to_string(),
                base_commit: sr.c1.clone(),
                candidate_commit: sr.c2.clone(),
                candidate_tree: sr.t2.clone(),
                policy: pol.clone(),
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_observed_pass("pkg::TestBase")],
                observed_by_candidate: false,
                receipt: Some(rec2),
                receipt_envelope: Some(env2),
                revision: 0,
            },
            StackedTransition {
                id: "S3".to_string(),
                base_commit: sr.c2.clone(),
                candidate_commit: sr.c3.clone(),
                candidate_tree: sr.t3.clone(),
                policy: pol.clone(),
                platform: "linux/amd64".to_string(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_observed_pass("pkg::TestBase")],
                observed_by_candidate: false,
                receipt: Some(rec3),
                receipt_envelope: Some(env3),
                revision: 0,
            },
        ];
        let (_, cache1) = eng.evaluate_stack(&initial, &stack, None).unwrap();
        let mut tight_pol = pol.clone();
        tight_pol.strict_mode = true;
        tight_pol.control_patterns = Some(vec!["src.go".to_string()]);
        stack[1].policy = tight_pol;
        let (tight_res, _) = eng.evaluate_stack(&initial, &stack, Some(&cache1)).unwrap();
        assert!(!tight_res[0].recomputed);
        assert!(tight_res[1].recomputed && tight_res[2].recomputed);
        assert_eq!(tight_res[2].invalidated_by, "S2");

        // Restore clean pol for P0-09 PublishOrdered negative tests.
        stack[1].policy = pol;
        let (clean_res, _) = eng.evaluate_stack(&initial, &stack, None).unwrap();

        // (a) Non-refs/heads/* rejected.
        assert!(eng.publish_ordered("refs/oath/forged", &sr.base_oid, &clean_res, &stack).1.is_err());
        // (b) Mismatched results[i] vs stack[i] rejected.
        let mut swapped = clean_res.clone();
        swapped[0].id = "DIFFERENT".to_string();
        assert!(eng.publish_ordered("refs/heads/main", &sr.base_oid, &swapped, &stack).1.is_err());
        // (c) Nil receipt_envelope rejected.
        let mut no_env = stack.clone();
        no_env[0].receipt_envelope = None;
        assert!(eng.publish_ordered("refs/heads/main", &sr.base_oid, &clean_res, &no_env).1.is_err());
        // (d) Expired receipt rejected.
        let (exp_env, exp_rec) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.base_oid, &sr.c1, &sr.t1, now, Some(past), Counter(2));
        let mut exp_stack = stack.clone();
        exp_stack[0].receipt_envelope = Some(exp_env);
        exp_stack[0].receipt = Some(exp_rec);
        assert!(eng.publish_ordered("refs/heads/main", &sr.base_oid, &clean_res, &exp_stack).1.is_err());
        // (e) Wrong trust_epoch rejected.
        let (te_env, te_rec) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.base_oid, &sr.c1, &sr.t1, now, Some(exp), Counter(1));
        let mut te_stack = stack.clone();
        te_stack[0].receipt_envelope = Some(te_env);
        te_stack[0].receipt = Some(te_rec);
        assert!(eng.publish_ordered("refs/heads/main", &sr.base_oid, &clean_res, &te_stack).1.is_err());
        // (f) Orphan commit (0 parents) rejected.
        let orphan_oid = run_git(&sr.path, &["commit-tree", &sr.t1, "-m", "orphan"]);
        let (o_env, o_rec) =
            sign_admission_for_stack(&pub_s, "refs/heads/main", &sr.base_oid, &orphan_oid, &sr.t1, now, Some(exp), Counter(2));
        let mut o_res = clean_res;
        o_res[0].candidate_commit = orphan_oid.clone();
        let mut o_stack = stack;
        o_stack[0].candidate_commit = orphan_oid;
        o_stack[0].receipt_envelope = Some(o_env);
        o_stack[0].receipt = Some(o_rec);
        assert!(eng.publish_ordered("refs/heads/main", &sr.base_oid, &o_res, &o_stack).1.is_err());
    }
}
