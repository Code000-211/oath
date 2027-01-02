//! Unified deterministic Core Promotion Gate evaluator (B1/B2, R01-R64,
//! SPEC §5, Freeze-Review Addendum §2A/§2B).

use crate::review::Resolver;
use chrono::{DateTime, SecondsFormat, Utc};
use git_core::diff::RawDiffEntry;
use oath_core::diff::{normalize_diff, GitDiffEntry};
use oath_core::inventory::{check_assurance_downgrade, reconcile_inventory};
use oath_core::policy::classify_diff;
use oath_core::sanitize::sanitize_peer_finding;
use oath_core::types::{
    safe_reason_code, AdmissionReceipt, AssignmentSnapshot, AssuranceDimensions,
    AuthoritativeView, CLISummary, CaseOutcomeStatus, ChangeClass, DeploymentMode,
    DiagnosticFinding, DiffClassificationResult, DomainVerdict, GateEvaluation, GateStatus,
    Inventory, InventoryCase, InventoryReconcileInput, InventoryReconcileResult, IsolationTier,
    OathError, ObservedCase, OpenDecision, OpenObligation, OracleControl, Policy, SignerIdentity,
    SourceManifest, SubjectKind, VerifierOutcome, Waiver, REASON_ASSIGNMENT_ADVANCED, REASON_ASSIGNMENT_MISSING, REASON_ASSIGNMENT_PENDING,
    REASON_ASSURANCE_DOWNGRADE, REASON_AUTHORITATIVE_CONFLICT, REASON_CONTROL_CHANGE_UNAPPROVED,
    REASON_CROSS_JOB_IMPORT_UNSUPPORTED, REASON_DUPLICATE_TERMINAL_EVENT,
    REASON_HARD_FLOOR_VIOLATION, REASON_HEAD_ADVANCED, REASON_INCOMPLETE_EXECUTION,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_MISSING_EXECUTION_ERROR_FIELD,
    REASON_MISSING_INDEPENDENT_OBSERVER, REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_OK,
    REASON_ORACLE_NOT_QUALIFIED, REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED,
    REASON_REQUIRED_CASE_MISSING, REASON_REQUIRED_CASE_SKIPPED, REASON_SALT_MISMATCH,
    REASON_SPEC_MISMATCH, REASON_SPEC_UNAPPROVED_EDIT, REASON_SUBJECT_KIND_MISMATCH,
    REASON_UNCLASSIFIED_CASE, REASON_UNVERIFIED_ISOLATION, REASON_WAIVER_ALREADY_CONSUMED,
    REASON_WAIVER_INVALID, REASON_ZERO_TEST_SUITE, SCHEMA_VERSION_ADMISSION,
    SCHEMA_VERSION_GATE_EVALUATION, SCHEMA_VERSION_VERIFIER_OUTCOME,
};
use oath_evidence::validate::{validate_waiver, validate_waiver_crypto_context};
use oath_runner::oracle::qualify_oracle;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// Policy evaluation interface used by `Evaluator`.
///
/// The default production implementation is [`DefaultPolicyEngine`], which wires
/// directly to `oath_core::{diff, policy, inventory}`.
pub trait PolicyEngine: Send + Sync {
    fn classify_diff(
        &self,
        pol: Option<&Policy>,
        diff: &[GitDiffEntry],
        manifest: Option<&SourceManifest>,
    ) -> Result<DiffClassificationResult, OathError>;

    fn reconcile_inventory(
        &self,
        input: &InventoryReconcileInput,
    ) -> Result<InventoryReconcileResult, OathError>;

    fn check_assurance_downgrade(
        &self,
        committed: &AssuranceDimensions,
        observed: &AssuranceDimensions,
        hard_floor: &AssuranceDimensions,
    ) -> Vec<DiagnosticFinding>;
}

/// Receipt/waiver/sanitization interface used by `Evaluator`.
///
/// The default production implementation is [`DefaultReceiptService`], which
/// wires directly to `oath_evidence::validate` and `oath_core::sanitize`.
pub trait ReceiptService: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn validate_waiver(
        &self,
        waiver: &Waiver,
        pol: &Policy,
        base_commit: &str,
        cand_commit: &str,
        tree_digest: &str,
        diff_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<(), OathError>;

    fn sanitize_peer_finding(&self, f: &DiagnosticFinding, hidden: bool) -> DiagnosticFinding;
}

/// Production `PolicyEngine` backed directly by `oath_core`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPolicyEngine;

impl PolicyEngine for DefaultPolicyEngine {
    fn classify_diff(
        &self,
        pol: Option<&Policy>,
        diff: &[GitDiffEntry],
        manifest: Option<&SourceManifest>,
    ) -> Result<DiffClassificationResult, OathError> {
        let raw_entries: Vec<RawDiffEntry> = diff
            .iter()
            .map(|e| RawDiffEntry {
                status: e.status.clone(),
                old_path: e.old_path.as_bytes().to_vec(),
                new_path: e.new_path.as_bytes().to_vec(),
                old_mode: e.old_mode.clone(),
                new_mode: e.new_mode.clone(),
                old_oid: e.old_oid.clone(),
                new_oid: e.new_oid.clone(),
                symlink_target: e.symlink_target.as_bytes().to_vec(),
            })
            .collect();
        let normalized = normalize_diff(&raw_entries)?;
        classify_diff(pol, &normalized, manifest)
    }

    fn reconcile_inventory(
        &self,
        input: &InventoryReconcileInput,
    ) -> Result<InventoryReconcileResult, OathError> {
        reconcile_inventory(input)
    }

    fn check_assurance_downgrade(
        &self,
        committed: &AssuranceDimensions,
        observed: &AssuranceDimensions,
        hard_floor: &AssuranceDimensions,
    ) -> Vec<DiagnosticFinding> {
        check_assurance_downgrade(committed, observed, hard_floor)
    }
}

/// Production `ReceiptService` backed directly by `oath_evidence` and `oath_core`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultReceiptService;

impl ReceiptService for DefaultReceiptService {
    #[allow(clippy::too_many_arguments)]
    fn validate_waiver(
        &self,
        waiver: &Waiver,
        pol: &Policy,
        base_commit: &str,
        cand_commit: &str,
        tree_digest: &str,
        diff_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<(), OathError> {
        validate_waiver(
            waiver,
            pol,
            base_commit,
            cand_commit,
            tree_digest,
            diff_digest,
            now,
        )
    }

    fn sanitize_peer_finding(&self, f: &DiagnosticFinding, hidden: bool) -> DiagnosticFinding {
        sanitize_peer_finding(f, hidden)
    }
}

/// Complete input bundle for the unified Core gate evaluator (`eligible(B, C)`).
#[derive(Debug, Clone)]
pub struct GateInput {
    pub mode: DeploymentMode,
    pub scope: String,
    pub project_id: String,
    pub target_ref: String,
    pub base_commit: String,
    pub candidate_commit: String,
    pub live_head_commit: String,
    pub view: AuthoritativeView,
    pub live_view_digest: String,
    pub policy: Option<Policy>,
    pub proposed_policy: Option<Policy>,
    pub proposed_policy_digest: String,
    pub parent_spec_digest: String,
    pub candidate_spec_digest: String,
    pub detached_spec_digest: String,
    pub expected_observable_digest: String,
    pub source_manifest: Option<SourceManifest>,
    pub diff: Vec<GitDiffEntry>,
    pub assignment_snapshot: AssignmentSnapshot,
    pub accepted_inventory: Inventory,
    pub signed_requirements: Inventory,
    pub authorized_renames: BTreeMap<String, String>,
    pub authorized_retires: BTreeMap<String, bool>,
    pub approved_additions: Vec<InventoryCase>,
    pub oracle_controls: Vec<OracleControl>,
    pub verifier_outcomes: Vec<Option<VerifierOutcome>>,
    pub verified_signers: HashMap<String, SignerIdentity>,
    pub configured_required_signers: Vec<String>,
    pub waivers: Vec<Option<Waiver>>,
    pub verified_waiver_signers: HashMap<String, Vec<SignerIdentity>>,
    pub consumed_waiver_ids: HashSet<String>,
    pub platform: String,
    pub cross_job_import_used: bool,
    pub cross_job_provenance_ok: bool,
    pub selective_reuse_used: bool,
    pub selective_reuse_proven: bool,
    pub now: DateTime<Utc>,
}

/// Output of the unified Core gate evaluator.
#[derive(Debug, Clone)]
pub struct GateOutput {
    pub status: GateStatus,
    pub exit_code: i32,
    pub reason_code: String,
    pub retryable: bool,
    pub receipt: Option<AdmissionReceipt>,
    pub evaluation: Option<GateEvaluation>,
    pub diff_class: Option<DiffClassificationResult>,
    pub inventory_result: Option<InventoryReconcileResult>,
    pub findings: Vec<DiagnosticFinding>,
    pub cli_summary: CLISummary,
}

/// Executes the closed-form `eligible(B, C)` decision rule.
pub struct Evaluator {
    pol_engine: Arc<dyn PolicyEngine>,
    receipt_svc: Arc<dyn ReceiptService>,
    handoff: Resolver,
}

impl Evaluator {
    /// Constructs an `Evaluator` wired directly to real `oath_core` and `oath_evidence` engines.
    pub fn new(handoff: Option<Resolver>) -> Self {
        Self {
            pol_engine: Arc::new(DefaultPolicyEngine),
            receipt_svc: Arc::new(DefaultReceiptService),
            handoff: handoff.unwrap_or_default(),
        }
    }

    /// Constructs an `Evaluator` with explicit `PolicyEngine` and `ReceiptService` implementations.
    pub fn with_services(
        pol_engine: Arc<dyn PolicyEngine>,
        receipt_svc: Arc<dyn ReceiptService>,
        handoff: Option<Resolver>,
    ) -> Self {
        Self {
            pol_engine,
            receipt_svc,
            handoff: handoff.unwrap_or_default(),
        }
    }

    /// Computes the deterministic gate decision for `B -> C`.
    ///
    /// Emits EITHER `AdmissionReceipt` (strictly when `status == GateStatus::Eligible`,
    /// `evaluation == None`) OR `GateEvaluation` (for every non-eligible status,
    /// `receipt == None`, never inventing `next_inventory`).
    pub fn evaluate(&self, input: &GateInput) -> GateOutput {
        let Some(pol) = input.policy.as_ref() else {
            return self.build_blocked(
                input,
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                false,
                None,
                None,
                &input.parent_spec_digest,
                &input.candidate_spec_digest,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![diag(REASON_INFRA_FAULT, "", "", false)],
            );
        };

        let is_local_advisory = input.mode == DeploymentMode::Local && input.scope == "check";
        let existing_digests = collect_outcome_digests(&input.verifier_outcomes);
        let (cand_tree, manifest_digest) = match input.source_manifest.as_ref() {
            Some(m) => (m.tree_oid.as_str(), m.digest.as_str()),
            None => ("", ""),
        };

        // 1. Staleness checks (R48, R42, R12).
        if !input.live_head_commit.is_empty() && input.live_head_commit != input.base_commit {
            return self.build_blocked(
                input,
                GateStatus::Stale,
                REASON_HEAD_ADVANCED,
                true,
                None,
                None,
                &input.parent_spec_digest,
                &input.candidate_spec_digest,
                existing_digests,
                Vec::new(),
                Vec::new(),
                vec![diag(REASON_HEAD_ADVANCED, "", "", true)],
            );
        }
        if !input.live_view_digest.is_empty() && input.live_view_digest != input.view.view_digest {
            return self.build_blocked(
                input,
                GateStatus::Stale,
                REASON_ASSIGNMENT_ADVANCED,
                true,
                None,
                None,
                &input.parent_spec_digest,
                &input.candidate_spec_digest,
                existing_digests,
                Vec::new(),
                Vec::new(),
                vec![diag(REASON_ASSIGNMENT_ADVANCED, "", "", true)],
            );
        }

        // 2. Non-cancellable pre-flight diff classification (R26, R27, R52).
        let diff_res = match self
            .pol_engine
            .classify_diff(Some(pol), &input.diff, input.source_manifest.as_ref())
        {
            Ok(dr) => dr,
            Err(_) => {
                return self.build_blocked(
                    input,
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    false,
                    None,
                    None,
                    &input.parent_spec_digest,
                    &input.candidate_spec_digest,
                    existing_digests,
                    Vec::new(),
                    Vec::new(),
                    vec![diag(REASON_INFRA_FAULT, "", "", false)],
                );
            }
        };
        if diff_res.class == ChangeClass::PolicyViolation {
            let mut findings: Vec<DiagnosticFinding> = diff_res
                .prohibited_findings
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|f| self.receipt_svc.sanitize_peer_finding(f, true))
                .collect();
            if findings.is_empty() {
                findings.push(diag(REASON_POLICY_VIOLATION, "", "", false));
            }
            let primary = safe_reason_code(&findings[0].reason_code);
            return self.build_blocked(
                input,
                GateStatus::PolicyViolation,
                primary,
                false,
                Some(diff_res),
                None,
                &input.parent_spec_digest,
                &input.candidate_spec_digest,
                existing_digests,
                Vec::new(),
                Vec::new(),
                findings,
            );
        }

        // 3. Core unsupported-feature explicit rejections (R31, R35, R40).
        if input.cross_job_import_used
            && (!pol.allow_cross_job_import || !input.cross_job_provenance_ok)
        {
            return self.build_blocked(
                input,
                GateStatus::PolicyViolation,
                REASON_CROSS_JOB_IMPORT_UNSUPPORTED,
                false,
                Some(diff_res),
                None,
                &input.parent_spec_digest,
                &input.candidate_spec_digest,
                existing_digests,
                Vec::new(),
                Vec::new(),
                vec![diag(REASON_CROSS_JOB_IMPORT_UNSUPPORTED, "", "", false)],
            );
        }
        if input.selective_reuse_used
            && (!pol.allow_selective_reuse || !input.selective_reuse_proven)
        {
            return self.build_blocked(
                input,
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                false,
                Some(diff_res),
                None,
                &input.parent_spec_digest,
                &input.candidate_spec_digest,
                existing_digests,
                Vec::new(),
                Vec::new(),
                vec![diag(REASON_INCOMPLETE_EXECUTION, "", "", false)],
            );
        }

        // 4. Protected assignment & spec handoff (R37-R42).
        let handoff_res = match self.handoff.resolve_handoff(
            Some(pol),
            &input.assignment_snapshot,
            &input.parent_spec_digest,
            &input.candidate_spec_digest,
            &input.detached_spec_digest,
            input.now,
        ) {
            Ok(hr) => hr,
            Err(_) => {
                return self.build_blocked(
                    input,
                    GateStatus::Inconclusive,
                    REASON_ASSIGNMENT_MISSING,
                    false,
                    Some(diff_res),
                    None,
                    &input.parent_spec_digest,
                    &input.candidate_spec_digest,
                    existing_digests,
                    Vec::new(),
                    Vec::new(),
                    vec![diag(REASON_ASSIGNMENT_MISSING, "", "", false)],
                );
            }
        };
        let expected_spec = handoff_res.expected_spec_digest.clone();
        let actual_spec = handoff_res.actual_spec_digest.clone();
        if handoff_res.status != GateStatus::Eligible {
            let mut f = diag(
                safe_reason_code(&handoff_res.reason_code),
                "",
                "",
                handoff_res.status == GateStatus::Stale,
            );
            if handoff_res.status == GateStatus::PolicyViolation {
                f = self.receipt_svc.sanitize_peer_finding(&f, true);
            }
            return self.build_blocked(
                input,
                handoff_res.status,
                &handoff_res.reason_code,
                handoff_res.status == GateStatus::Stale,
                Some(diff_res),
                None,
                &expected_spec,
                &actual_spec,
                existing_digests,
                Vec::new(),
                handoff_res.open_decisions,
                vec![f],
            );
        }
        let approval_refs = handoff_res.approval_refs;

        // 5. Oracle qualification (R02, R03, R18, R24, P0-15, P1-10).
        if input.mode == DeploymentMode::Enforced
            && !pol.hard_floors.oracle_independence.is_empty()
            && pol.hard_floors.oracle_independence != "candidate_self"
            && input.oracle_controls.is_empty()
        {
            let obs = vec![OpenObligation {
                id: "oracle-qualification".to_string(),
                kind: "oracle".to_string(),
                reason_code: REASON_ORACLE_NOT_QUALIFIED.to_string(),
                detail: "mode B2 requires at least one qualified oracle control for non-self oracle independence".to_string(),
            }];
            return self.build_blocked(
                input,
                GateStatus::Inconclusive,
                REASON_ORACLE_NOT_QUALIFIED,
                false,
                Some(diff_res),
                None,
                &expected_spec,
                &actual_spec,
                existing_digests,
                obs,
                Vec::new(),
                vec![diag(REASON_ORACLE_NOT_QUALIFIED, "", "", false)],
            );
        }
        let (oracle_status, oracle_obs, oracle_findings) = validate_oracles(&input.oracle_controls);
        if !oracle_obs.is_empty() {
            let primary_reason = oracle_findings
                .first()
                .map(|f| safe_reason_code(&f.reason_code))
                .unwrap_or(REASON_ORACLE_NOT_QUALIFIED);
            return self.build_blocked(
                input,
                oracle_status,
                primary_reason,
                false,
                Some(diff_res),
                None,
                &expected_spec,
                &actual_spec,
                existing_digests,
                oracle_obs,
                Vec::new(),
                oracle_findings,
            );
        }

        // 6. Control changes, hard floors & waivers (R01, R04, R43, R47, P0-05, P0-12, P1-01).
        // Always validate waivers against the protected policy in V — never candidate policy.
        let diff_digest = diff_res.diff_digest.as_str();
        if let Some(proposed) = input.proposed_policy.as_ref() {
            let floor_findings = self.pol_engine.check_assurance_downgrade(
                &pol.hard_floors,
                &proposed.hard_floors,
                &pol.hard_floors,
            );
            if !floor_findings.is_empty() {
                let sanitized: Vec<DiagnosticFinding> = floor_findings
                    .into_iter()
                    .map(|ff| {
                        self.receipt_svc.sanitize_peer_finding(
                            &diag(REASON_HARD_FLOOR_VIOLATION, "", &ff.path, false),
                            true,
                        )
                    })
                    .collect();
                return self.build_blocked(
                    input,
                    GateStatus::PolicyViolation,
                    REASON_HARD_FLOOR_VIOLATION,
                    false,
                    Some(diff_res),
                    None,
                    &expected_spec,
                    &actual_spec,
                    existing_digests,
                    Vec::new(),
                    Vec::new(),
                    sanitized,
                );
            }
        }
        let mut waiver_refs: Vec<String> = Vec::new();
        if diff_res.class == ChangeClass::Inconclusive {
            let open_decs = diff_res.review_reasons.clone().unwrap_or_default();
            return self.build_blocked(
                input,
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                false,
                Some(diff_res),
                None,
                &expected_spec,
                &actual_spec,
                existing_digests,
                Vec::new(),
                open_decs,
                vec![diag(REASON_INCOMPLETE_EXECUTION, "", "", false)],
            );
        }
        if diff_res.class == ChangeClass::ReviewRequired
            && needs_control_waiver(&diff_res, handoff_res.spec_approved)
        {
            let touched = diff_res.control_paths_touched.as_deref().unwrap_or(&[]);
            let (satisfied, refs, fail_reason) =
                self.validate_control_waivers(input, pol, cand_tree, diff_digest, touched, &actual_spec);
            if !satisfied {
                let mut open_decs = diff_res.review_reasons.clone().unwrap_or_default();
                if open_decs.is_empty() {
                    open_decs.push(OpenDecision {
                        id: "control-change-waiver".to_string(),
                        kind: "exception".to_string(),
                        summary: "control or policy change requires a valid scoped waiver"
                            .to_string(),
                        scope: String::new(),
                        reason_code: fail_reason.to_string(),
                    });
                }
                return self.build_blocked(
                    input,
                    GateStatus::ReviewRequired,
                    fail_reason,
                    false,
                    Some(diff_res),
                    None,
                    &expected_spec,
                    &actual_spec,
                    existing_digests,
                    Vec::new(),
                    open_decs,
                    vec![diag(fail_reason, "", "", false)],
                );
            }
            waiver_refs = refs;
        }

        // 7. Verifier outcome validation (R27, R32, R33, R36, R44, R45, R46, P0-03, P0-04, P0-06).
        let val = self.validate_outcomes(
            input,
            pol,
            cand_tree,
            manifest_digest,
            &expected_spec,
            is_local_advisory,
        );
        if !val.passed {
            return self.build_blocked(
                input,
                val.status,
                val.reason_code,
                false,
                Some(diff_res),
                None,
                &expected_spec,
                &actual_spec,
                existing_digests,
                val.open_obligations,
                Vec::new(),
                val.findings,
            );
        }

        // 8. Three-step non-demoting inventory reconciliation (R07, R08, R21, R32, R33).
        let inv_input = InventoryReconcileInput {
            policy: Some(pol.clone()),
            target_platform: input.platform.clone(),
            accepted_inventory: input.accepted_inventory.clone(),
            signed_requirements: input.signed_requirements.clone(),
            authorized_renames: input.authorized_renames.clone(),
            authorized_retires: input.authorized_retires.clone(),
            approved_additions: input.approved_additions.clone(),
            observed_cases: val.observed_cases.clone(),
            observed_by_candidate: val.observed_by_candidate_only && !val.observed_cases.is_empty(),
        };
        let inv_res = match self.pol_engine.reconcile_inventory(&inv_input) {
            Ok(ir) => ir,
            Err(err) => {
                // Preserve OathError::Gate status/reason rather than flattening to infra_fault (P1-17).
                let (st, rc, retryable) =
                    err.gate_details(GateStatus::Inconclusive, REASON_INFRA_FAULT);
                return self.build_blocked(
                    input,
                    st,
                    rc,
                    retryable,
                    Some(diff_res),
                    None,
                    &expected_spec,
                    &actual_spec,
                    existing_digests,
                    Vec::new(),
                    Vec::new(),
                    vec![diag(rc, "", "", retryable)],
                );
            }
        };
        if !inv_res.passed {
            let (status, reason, open_obs, findings) = classify_inventory_failure(&inv_res);
            return self.build_blocked(
                input,
                status,
                reason,
                false,
                Some(diff_res),
                Some(inv_res),
                &expected_spec,
                &actual_spec,
                existing_digests,
                open_obs,
                Vec::new(),
                findings,
            );
        }

        // 8b. P1-R1: Enforce per-case AssuranceDimensions against the FULL reconciled
        // expected_inventory (AcceptedInventory + SignedRequirements + AuthorizedRenames +
        // ApprovedAdditions + HardFloors).
        if !is_local_advisory {
            let mut downgrade_obs = Vec::new();
            let mut downgrade_findings = Vec::new();
            for req_case in &inv_res.expected_inventory.cases {
                if !input.platform.is_empty() && !req_case.platform_rule.applies_to(&input.platform)
                {
                    continue;
                }
                let Some(producing_out) = val.case_outcomes.get(req_case.id.as_str()) else {
                    continue;
                };
                let obs_case = observed_assurance_from_outcome(producing_out);
                let dd = self.pol_engine.check_assurance_downgrade(
                    &req_case.commitment,
                    &obs_case,
                    &pol.hard_floors,
                );
                for d in dd {
                    let rc = safe_reason_code(&d.reason_code);
                    downgrade_obs.push(OpenObligation {
                        id: req_case.id.clone(),
                        kind: "assurance".to_string(),
                        reason_code: rc.to_string(),
                        detail: format!("reconciled case assurance downgrade: {}", d.path),
                    });
                    downgrade_findings.push(diag(rc, &req_case.id, &d.path, false));
                }
            }
            if !downgrade_findings.is_empty() {
                let primary = safe_reason_code(&downgrade_findings[0].reason_code);
                return self.build_blocked(
                    input,
                    GateStatus::Failed,
                    primary,
                    false,
                    Some(diff_res),
                    Some(inv_res),
                    &expected_spec,
                    &actual_spec,
                    existing_digests,
                    downgrade_obs,
                    Vec::new(),
                    downgrade_findings,
                );
            }

            // 8c. P2-7 / R32: Verify every claim_id declared on expected inventory cases is
            // covered by a satisfied CaseClaimLink in the producing verifier outcome.
            let mut missing_claim_obs = Vec::new();
            let mut missing_claim_findings = Vec::new();
            for req_case in &inv_res.expected_inventory.cases {
                let Some(claim_ids) = req_case.claim_ids.as_deref() else {
                    continue;
                };
                if claim_ids.is_empty() {
                    continue;
                }
                if !input.platform.is_empty() && !req_case.platform_rule.applies_to(&input.platform)
                {
                    continue;
                }
                let Some(producing_out) = val.case_outcomes.get(req_case.id.as_str()) else {
                    continue;
                };
                let Some(imp) = producing_out.implementation.as_ref() else {
                    continue;
                };
                let satisfied_claims: HashSet<&str> = imp
                    .case_claim_links
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|link| {
                        link.case_id == req_case.id
                            && link.satisfied
                            && !link.event_id.trim().is_empty()
                    })
                    .map(|link| link.claim_id.as_str())
                    .collect();
                for cid in claim_ids {
                    let trimmed = cid.trim();
                    if trimmed.is_empty() || satisfied_claims.contains(trimmed) {
                        continue;
                    }
                    missing_claim_obs.push(OpenObligation {
                        id: trimmed.to_string(),
                        kind: "claim".to_string(),
                        reason_code: REASON_REQUIRED_CASE_MISSING.to_string(),
                        detail: format!(
                            "expected inventory claim_id not covered by satisfied case_claim_link on {}",
                            req_case.id
                        ),
                    });
                    missing_claim_findings.push(diag(
                        REASON_REQUIRED_CASE_MISSING,
                        trimmed,
                        "",
                        false,
                    ));
                }
            }
            if !missing_claim_findings.is_empty() {
                return self.build_blocked(
                    input,
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_MISSING,
                    false,
                    Some(diff_res),
                    Some(inv_res),
                    &expected_spec,
                    &actual_spec,
                    existing_digests,
                    missing_claim_obs,
                    Vec::new(),
                    missing_claim_findings,
                );
            }
        }

        // 9. Mode A (DeploymentMode::Local) NEVER mints a publishable AdmissionReceipt (P0-16).
        if input.mode == DeploymentMode::Local {
            let summary = CLISummary {
                scope: input.scope.clone(),
                mode: input.mode,
                status: GateStatus::Eligible,
                reason: REASON_OK.to_string(),
                case_id: String::new(),
                retryable: false,
                base_commit: input.base_commit.clone(),
                candidate_commit: input.candidate_commit.clone(),
                selected_packages: None,
                full_scope: None,
                open_count: 0,
                findings: opt_vec(val.advisory_findings.clone()),
                receipt_hash: String::new(),
            };
            return GateOutput {
                status: GateStatus::Eligible,
                exit_code: GateStatus::Eligible.exit_code().as_i32(),
                reason_code: REASON_OK.to_string(),
                retryable: false,
                receipt: None,
                evaluation: None,
                diff_class: Some(diff_res),
                inventory_result: Some(inv_res),
                findings: val.advisory_findings,
                cli_summary: summary,
            };
        }

        // 10. Exact 3-Record emission: ALL conjuncts hold -> AdmissionReceipt only (evaluation == None).
        let required_signers = collect_required_signers(input);
        let mut proposed_policy_digest = pol.digest.clone();
        if !input.proposed_policy_digest.is_empty() {
            proposed_policy_digest = input.proposed_policy_digest.clone();
        } else {
            'outer: for w in input.waivers.iter().flatten() {
                if !w.new_policy_digest.is_empty() {
                    for ref_id in &waiver_refs {
                        if ref_id == &w.waiver_id {
                            proposed_policy_digest = w.new_policy_digest.clone();
                            break 'outer;
                        }
                    }
                }
            }
        }

        let receipt_obj = AdmissionReceipt {
            schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
            project_id: input.project_id.clone(),
            target_ref: input.target_ref.clone(),
            base_commit: input.base_commit.clone(),
            candidate_commit: input.candidate_commit.clone(),
            candidate_tree: cand_tree.to_string(),
            source_manifest_digest: manifest_digest.to_string(),
            view: input.view.clone(),
            active_policy_digest: pol.digest.clone(),
            proposed_policy_digest,
            expected_spec_digest: expected_spec,
            actual_spec_digest: actual_spec,
            spec_lineage_digest: String::new(),
            trust_epoch: pol.trust_epoch,
            required_signers: opt_vec(required_signers),
            assignment_snapshot: input.assignment_snapshot.clone(),
            required_profiles: opt_vec(sorted_copy(pol.required_profiles.as_deref().unwrap_or(&[]))),
            required_verifiers: opt_vec(sorted_copy(
                pol.required_verifiers.as_deref().unwrap_or(&[]),
            )),
            expected_inventory: inv_res.expected_inventory.clone(),
            observed_cases: opt_vec(val.observed_cases),
            next_inventory: inv_res.next_inventory.clone(),
            sealed_group_ids: opt_vec(val.sealed_group_ids),
            sealed_run_ids: opt_vec(val.sealed_run_ids),
            design_evidence_digests: opt_vec(val.design_digests),
            impl_evidence_digests: opt_vec(val.impl_digests),
            approval_refs: opt_vec(approval_refs),
            waiver_refs: opt_vec(waiver_refs),
            revocation_check_digest: String::new(),
            expires_at: None,
            status: GateStatus::Eligible,
            issued_at: input.now,
        };

        let summary = CLISummary {
            scope: input.scope.clone(),
            mode: input.mode,
            status: GateStatus::Eligible,
            reason: REASON_OK.to_string(),
            case_id: String::new(),
            retryable: false,
            base_commit: input.base_commit.clone(),
            candidate_commit: input.candidate_commit.clone(),
            selected_packages: None,
            full_scope: None,
            open_count: 0,
            findings: opt_vec(val.advisory_findings.clone()),
            receipt_hash: String::new(),
        };
        GateOutput {
            status: GateStatus::Eligible,
            exit_code: GateStatus::Eligible.exit_code().as_i32(),
            reason_code: REASON_OK.to_string(),
            retryable: false,
            receipt: Some(receipt_obj),
            evaluation: None,
            diff_class: Some(diff_res),
            inventory_result: Some(inv_res),
            findings: val.advisory_findings,
            cli_summary: summary,
        }
    }

    fn validate_control_waivers(
        &self,
        input: &GateInput,
        pol: &Policy,
        tree_digest: &str,
        diff_digest: &str,
        touched_controls: &[String],
        actual_spec: &str,
    ) -> (bool, Vec<String>, &'static str) {
        let mut fail_reason = REASON_CONTROL_CHANGE_UNAPPROVED;
        let mut valid_refs = Vec::new();
        for w in input.waivers.iter().flatten() {
            if input.consumed_waiver_ids.contains(&w.waiver_id) {
                fail_reason = REASON_WAIVER_ALREADY_CONSUMED;
                continue;
            }
            // P0-R4: Fail closed if cryptographically verified waiver signers are missing.
            let Some(verified) = input
                .verified_waiver_signers
                .get(&w.waiver_id)
                .filter(|v| !v.is_empty())
            else {
                fail_reason = REASON_WAIVER_INVALID;
                continue;
            };
            // Enforce full cryptographic signer + quorum + policy/spec digest binding (P0-12, P0-R4).
            if let Err(err) = validate_waiver_crypto_context(
                w,
                pol,
                &input.base_commit,
                &input.candidate_commit,
                tree_digest,
                diff_digest,
                &input.parent_spec_digest,
                actual_spec,
                &input.proposed_policy_digest,
                verified,
                input.now,
            ) {
                let (_, rc, _) = err.gate_details(GateStatus::Failed, REASON_WAIVER_INVALID);
                fail_reason = rc;
                continue;
            }
            // Also honor any injected ReceiptService.validate_waiver check.
            if let Err(err) = self.receipt_svc.validate_waiver(
                w,
                pol,
                &input.base_commit,
                &input.candidate_commit,
                tree_digest,
                diff_digest,
                input.now,
            ) {
                let (_, rc, _) = err.gate_details(GateStatus::Failed, REASON_WAIVER_INVALID);
                fail_reason = rc;
                continue;
            }
            let allowed = w.affected_controls.as_deref().unwrap_or(&[]);
            if !covers_controls(allowed, touched_controls) {
                fail_reason = REASON_WAIVER_INVALID;
                continue;
            }
            valid_refs.push(w.waiver_id.clone());
        }
        if !valid_refs.is_empty() {
            valid_refs.sort();
            (true, valid_refs, REASON_OK)
        } else {
            (false, Vec::new(), fail_reason)
        }
    }

    fn validate_outcomes<'a>(
        &self,
        input: &'a GateInput,
        pol: &Policy,
        cand_tree: &str,
        manifest_digest: &str,
        expected_spec: &str,
        is_local_advisory: bool,
    ) -> OutcomeValidationResult<'a> {
        let mut res = OutcomeValidationResult {
            passed: true,
            status: GateStatus::Eligible,
            reason_code: REASON_OK,
            open_obligations: Vec::new(),
            findings: Vec::new(),
            advisory_findings: Vec::new(),
            observed_cases: Vec::new(),
            case_outcomes: HashMap::new(),
            observed_by_candidate_only: true,
            sealed_group_ids: Vec::new(),
            sealed_run_ids: Vec::new(),
            design_digests: Vec::new(),
            impl_digests: Vec::new(),
        };
        let mut has_conflict = false;

        let fail_conflict = |res: &mut OutcomeValidationResult<'a>, has_conflict: &mut bool, id: &str, detail: &str| {
            let reason = REASON_AUTHORITATIVE_CONFLICT;
            res.findings.push(diag(reason, id, "", false));
            res.open_obligations.push(OpenObligation {
                id: id.to_string(),
                kind: "outcome".to_string(),
                reason_code: reason.to_string(),
                detail: detail.to_string(),
            });
            *has_conflict = true;
            // Authoritative conflicts must block symmetrically in either arrival order (R44),
            // while preserving policy_violation precedence for disclosure (§5).
            if res.passed || res.status != GateStatus::PolicyViolation {
                res.passed = false;
                res.status = GateStatus::Inconclusive;
                res.reason_code = reason;
            }
        };

        // Require non-empty active policy digest (P0-04 fail closed).
        if pol.digest.trim().is_empty() {
            record_outcome_fail(
                &mut res,
                has_conflict,
                self.receipt_svc.as_ref(),
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "policy",
                "missing active policy digest",
                true,
            );
            return res;
        }

        let mut covered_impl_profiles = HashSet::new();
        let mut covered_impl_verifiers = HashSet::new();
        let mut design_profiles = HashSet::new();
        let mut design_verifiers = HashSet::new();
        let mut valid_impl_with_cases = false;

        let mut seen_group_verdict: HashMap<(&str, &str, &str, &str), DomainVerdict> =
            HashMap::new();
        let mut seen_run_digest: HashMap<&str, &str> = HashMap::new();
        let mut seen_case_status: HashMap<&str, CaseOutcomeStatus> = HashMap::new();

        let mut group_set = BTreeSet::new();
        let mut run_set = BTreeSet::new();
        let mut design_set = BTreeSet::new();
        let mut impl_set = BTreeSet::new();

        for o_opt in &input.verifier_outcomes {
            let Some(o) = o_opt.as_ref() else {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "nil-outcome",
                    "verifier outcome is nil",
                    false,
                );
                continue;
            };
            let id = if !o.run_id.is_empty() {
                o.run_id.as_str()
            } else {
                o.verifier_id.as_str()
            };

            // Authoritative contradiction check across group verdicts and duplicate run_ids (R44).
            if !o.run_id.is_empty() && !o.manifest_digest.is_empty() {
                if let Some(&prev_digest) = seen_run_digest.get(o.run_id.as_str())
                    && prev_digest != o.manifest_digest
                {
                    fail_conflict(
                        &mut res,
                        &mut has_conflict,
                        id,
                        "conflicting manifest digests for same run_id",
                    );
                    continue;
                }
                seen_run_digest.insert(o.run_id.as_str(), o.manifest_digest.as_str());
            }
            let gk = (
                o.subject_kind.as_str(),
                o.profile.as_str(),
                o.verifier_id.as_str(),
                o.group.as_str(),
            );
            if let Some(&prev) = seen_group_verdict.get(&gk)
                && prev != o.domain_verdict
            {
                fail_conflict(
                    &mut res,
                    &mut has_conflict,
                    id,
                    "conflicting authoritative verdicts for same group",
                );
                continue;
            }
            seen_group_verdict.insert(gk, o.domain_verdict);

            // Shared mandatory signed header checks (R36, R45, R46).
            if o.schema_version != SCHEMA_VERSION_VERIFIER_OUTCOME {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    id,
                    "unsupported verifier outcome schema",
                    true,
                );
                continue;
            }
            if !input.project_id.is_empty() && o.project_id != input.project_id {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Failed,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    id,
                    "outcome project_id mismatch",
                    false,
                );
                continue;
            }
            if o.salt != pol.salt {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Failed,
                    REASON_SALT_MISMATCH,
                    id,
                    "verifier outcome salt mismatch",
                    false,
                );
                continue;
            }
            if o.policy_digest != pol.digest {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Stale,
                    REASON_ASSIGNMENT_ADVANCED,
                    id,
                    "verifier outcome policy_digest mismatch",
                    false,
                );
                continue;
            }
            if o.trust_epoch != pol.trust_epoch {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Stale,
                    REASON_ASSIGNMENT_ADVANCED,
                    id,
                    "verifier outcome trust_epoch mismatch",
                    false,
                );
                continue;
            }
            if o.observable_inputs_digest.is_empty() {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Failed,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    id,
                    "missing observable_inputs_digest",
                    false,
                );
                continue;
            }
            if !input.expected_observable_digest.is_empty()
                && o.observable_inputs_digest != input.expected_observable_digest
            {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Failed,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    id,
                    "observable_inputs_digest mismatch",
                    false,
                );
                continue;
            }
            if !expected_spec.is_empty() && o.spec_identity != expected_spec {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Failed,
                    REASON_SPEC_MISMATCH,
                    id,
                    "verifier outcome spec_identity mismatch",
                    false,
                );
                continue;
            }
            if !input.platform.is_empty() && o.platform != input.platform {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Failed,
                    REASON_OBSERVABLE_INPUTS_MISMATCH,
                    id,
                    "verifier outcome platform mismatch",
                    false,
                );
                continue;
            }
            if !o.independent_observer {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Inconclusive,
                    REASON_MISSING_INDEPENDENT_OBSERVER,
                    id,
                    "outcome lacks independent observer",
                    false,
                );
                continue;
            }

            // Signer role check (R46): must be verified non-revoked verifier or publisher (NOT agent).
            let Some(signer) = input.verified_signers.get(&o.run_id).filter(|s| !s.revoked) else {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Inconclusive,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    id,
                    "missing or revoked outcome signer",
                    false,
                );
                continue;
            };
            if signer.role != "verifier" && signer.role != "publisher" {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    id,
                    "unauthorized signer role",
                    true,
                );
                continue;
            }

            // Explicit nullable execution_error check (R36, R46).
            if !o.execution_error.present {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::PolicyViolation,
                    REASON_MISSING_EXECUTION_ERROR_FIELD,
                    id,
                    "missing execution_error field",
                    true,
                );
                continue;
            }
            if !o.execution_error.is_explicit_null() {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    id,
                    "non-null execution_error",
                    false,
                );
                continue;
            }

            // Completeness and domain verdict check (R36, R46).
            if !o.complete {
                record_outcome_fail(
                    &mut res,
                    has_conflict,
                    self.receipt_svc.as_ref(),
                    GateStatus::Inconclusive,
                    REASON_INCOMPLETE_EXECUTION,
                    id,
                    "incomplete verifier execution",
                    false,
                );
                continue;
            }
            if o.domain_verdict != DomainVerdict::Pass {
                if o.domain_verdict == DomainVerdict::Fail {
                    record_outcome_fail(
                        &mut res,
                        has_conflict,
                        self.receipt_svc.as_ref(),
                        GateStatus::Failed,
                        REASON_REQUIRED_CASE_FAILED,
                        id,
                        "verifier domain verdict failed",
                        false,
                    );
                } else {
                    record_outcome_fail(
                        &mut res,
                        has_conflict,
                        self.receipt_svc.as_ref(),
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        id,
                        "verifier domain verdict not pass",
                        false,
                    );
                }
                continue;
            }

            // Verified isolation tier & properties (R07, R46).
            let mut props_ok =
                !pol.hard_floors.require_verified_tier2 || o.actual_isolation_props.verified_tier2();
            if pol.hard_floors.min_isolation_tier >= IsolationTier::Tier3 as i32 {
                props_ok = props_ok && o.actual_isolation_props.verified_tier3();
            }
            let isolation_ok =
                (o.actual_isolation_tier as i32) >= pol.hard_floors.min_isolation_tier && props_ok;
            if !isolation_ok {
                if is_local_advisory {
                    res.advisory_findings
                        .push(diag(REASON_UNVERIFIED_ISOLATION, id, "", false));
                } else {
                    record_outcome_fail(
                        &mut res,
                        has_conflict,
                        self.receipt_svc.as_ref(),
                        GateStatus::Inconclusive,
                        REASON_UNVERIFIED_ISOLATION,
                        id,
                        "verified isolation floor not satisfied",
                        false,
                    );
                    continue;
                }
            }

            // Subject-kind-specific checks (R32, R33, R36, R45, P0-03, P0-04, Freeze-Review §2B).
            match o.subject_kind {
                SubjectKind::Design => {
                    if o.design.is_none() {
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            id,
                            "design outcome missing design payload",
                            true,
                        );
                        continue;
                    }
                    design_profiles.insert(o.profile.as_str());
                    design_verifiers.insert(o.verifier_id.as_str());
                    if !o.manifest_digest.is_empty() {
                        design_set.insert(o.manifest_digest.clone());
                    } else if !o.run_id.is_empty() {
                        design_set.insert(o.run_id.clone());
                    }
                }
                SubjectKind::Implementation => {
                    let Some(imp) = o.implementation.as_ref() else {
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            id,
                            "implementation outcome missing implementation payload",
                            true,
                        );
                        continue;
                    };
                    if imp.producing_commit != input.candidate_commit {
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::Failed,
                            REASON_OBSERVABLE_INPUTS_MISMATCH,
                            id,
                            "producing_commit does not match candidate_commit",
                            false,
                        );
                        continue;
                    }
                    if !cand_tree.is_empty() && imp.candidate_tree != cand_tree {
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::Failed,
                            REASON_OBSERVABLE_INPUTS_MISMATCH,
                            id,
                            "candidate_tree does not match source manifest tree_oid",
                            false,
                        );
                        continue;
                    }
                    if manifest_digest.is_empty()
                        || o.manifest_digest != manifest_digest
                        || imp.source_manifest.digest.is_empty()
                        || imp.source_manifest.digest != manifest_digest
                    {
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::Failed,
                            REASON_OBSERVABLE_INPUTS_MISMATCH,
                            id,
                            "manifest_digest or source_manifest.digest mismatch",
                            false,
                        );
                        continue;
                    }
                    // R33 & P0-R1: pre-declared expected_scope must be non-empty (after trimming)
                    // and complete in BOTH directions: Observed ⊆ ExpectedScope AND ExpectedScope ⊆ Observed!
                    let expected_scope = imp.expected_scope.as_deref().unwrap_or(&[]);
                    if expected_scope.is_empty() {
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::Inconclusive,
                            REASON_INCOMPLETE_EXECUTION,
                            id,
                            "missing pre-declared expected_scope",
                            false,
                        );
                        continue;
                    }
                    let mut scope_set = HashSet::with_capacity(expected_scope.len());
                    let mut ordered_scope = Vec::with_capacity(expected_scope.len());
                    for sc in expected_scope {
                        let trimmed = sc.trim();
                        if !trimmed.is_empty() && scope_set.insert(trimmed) {
                            ordered_scope.push(trimmed);
                        }
                    }
                    if scope_set.is_empty() {
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::Inconclusive,
                            REASON_INCOMPLETE_EXECUTION,
                            id,
                            "empty whitespace-only expected_scope",
                            false,
                        );
                        continue;
                    }
                    let observed_cases = imp.observed_cases.as_deref().unwrap_or(&[]);
                    let mut observed_ids = HashSet::with_capacity(observed_cases.len());
                    let mut observed_pkgs = HashSet::new();
                    let mut scope_uncovered = false;
                    for oc in observed_cases {
                        observed_ids.insert(oc.id.as_str());
                        if !oc.package.is_empty() {
                            observed_pkgs.insert(oc.package.as_str());
                        }
                        if !scope_set.contains(oc.id.as_str())
                            && (oc.package.is_empty() || !scope_set.contains(oc.package.as_str()))
                        {
                            record_outcome_fail(
                                &mut res,
                                has_conflict,
                                self.receipt_svc.as_ref(),
                                GateStatus::Inconclusive,
                                REASON_INCOMPLETE_EXECUTION,
                                &oc.id,
                                "observed case not covered by expected_scope",
                                false,
                            );
                            scope_uncovered = true;
                            break;
                        }
                    }
                    if scope_uncovered {
                        continue;
                    }
                    // Enforce ExpectedScope ⊆ Observed (P0-R1).
                    let mut scope_missing = false;
                    for sc in ordered_scope {
                        if observed_ids.contains(sc) || observed_pkgs.contains(sc) {
                            continue;
                        }
                        if !input.platform.is_empty()
                            && let Some(rule) = pol
                                .pre_declared_platform_map
                                .as_ref()
                                .and_then(|m| m.get(sc))
                            && !rule.applies_to(&input.platform)
                        {
                            continue;
                        }
                        if input.authorized_retires.contains_key(sc) {
                            continue;
                        }
                        record_outcome_fail(
                            &mut res,
                            has_conflict,
                            self.receipt_svc.as_ref(),
                            GateStatus::Inconclusive,
                            REASON_INCOMPLETE_EXECUTION,
                            sc,
                            "pre-declared expected_scope entry missing from observed_cases",
                            false,
                        );
                        scope_missing = true;
                        break;
                    }
                    if scope_missing {
                        continue;
                    }
                    // R32: every CaseClaimLink must be satisfied with a non-empty event_id.
                    let mut claim_failed = false;
                    for link in imp.case_claim_links.as_deref().unwrap_or(&[]) {
                        if !link.satisfied || link.event_id.trim().is_empty() {
                            let link_id = if !link.claim_id.is_empty() {
                                link.claim_id.as_str()
                            } else {
                                link.case_id.as_str()
                            };
                            record_outcome_fail(
                                &mut res,
                                has_conflict,
                                self.receipt_svc.as_ref(),
                                GateStatus::Failed,
                                REASON_REQUIRED_CASE_FAILED,
                                link_id,
                                "unsatisfied or unlinked case_claim_link",
                                false,
                            );
                            claim_failed = true;
                            break;
                        }
                    }
                    if claim_failed {
                        continue;
                    }
                    // P0-03 & P1-R2: Check hard_floors via check_assurance_downgrade.
                    if !is_local_advisory {
                        let obs_floor = observed_assurance_from_outcome(o);
                        let dd = self.pol_engine.check_assurance_downgrade(
                            &pol.hard_floors,
                            &obs_floor,
                            &pol.hard_floors,
                        );
                        if !dd.is_empty() {
                            for d in dd {
                                record_outcome_fail(
                                    &mut res,
                                    has_conflict,
                                    self.receipt_svc.as_ref(),
                                    GateStatus::Failed,
                                    &d.reason_code,
                                    id,
                                    &format!("assurance dimension violation: {}", d.path),
                                    false,
                                );
                            }
                            continue;
                        }
                    }
                    // Check per-case authoritative contradiction across runs (R44).
                    let mut conflict_found = false;
                    for oc in observed_cases {
                        if let Some(&prev) = seen_case_status.get(oc.id.as_str())
                            && is_contradictory_case_status(prev, oc.status)
                        {
                            fail_conflict(
                                &mut res,
                                &mut has_conflict,
                                &oc.id,
                                "conflicting authoritative case verdicts",
                            );
                            conflict_found = true;
                            break;
                        }
                        seen_case_status.insert(oc.id.as_str(), oc.status);
                        res.case_outcomes.insert(oc.id.as_str(), o);
                    }
                    if conflict_found {
                        continue;
                    }
                    if !observed_cases.is_empty() {
                        valid_impl_with_cases = true;
                    }
                    covered_impl_profiles.insert(o.profile.as_str());
                    covered_impl_verifiers.insert(o.verifier_id.as_str());
                    res.observed_by_candidate_only = false;
                    res.observed_cases.extend_from_slice(observed_cases);
                    if !o.manifest_digest.is_empty() {
                        impl_set.insert(o.manifest_digest.clone());
                    } else if !o.run_id.is_empty() {
                        impl_set.insert(o.run_id.clone());
                    }
                }
            }

            if !o.group.is_empty() {
                group_set.insert(o.group.clone());
            }
            if !o.run_id.is_empty() {
                run_set.insert(o.run_id.clone());
            }
        }

        // Required profiles must be covered by valid IMPLEMENTATION outcomes (R36).
        for prof in pol.required_profiles.as_deref().unwrap_or(&[]) {
            if !covered_impl_profiles.contains(prof.as_str()) {
                if design_profiles.contains(prof.as_str()) {
                    record_outcome_fail(
                        &mut res,
                        has_conflict,
                        self.receipt_svc.as_ref(),
                        GateStatus::PolicyViolation,
                        REASON_SUBJECT_KIND_MISMATCH,
                        prof,
                        "design outcome cannot satisfy implementation profile",
                        true,
                    );
                } else {
                    record_outcome_fail(
                        &mut res,
                        has_conflict,
                        self.receipt_svc.as_ref(),
                        GateStatus::Inconclusive,
                        REASON_INCOMPLETE_EXECUTION,
                        prof,
                        "missing required implementation profile",
                        false,
                    );
                }
            }
        }

        // Required verifiers must be covered by valid IMPLEMENTATION outcomes (R36).
        for ver in pol.required_verifiers.as_deref().unwrap_or(&[]) {
            if !covered_impl_verifiers.contains(ver.as_str()) {
                if design_verifiers.contains(ver.as_str()) {
                    record_outcome_fail(
                        &mut res,
                        has_conflict,
                        self.receipt_svc.as_ref(),
                        GateStatus::PolicyViolation,
                        REASON_SUBJECT_KIND_MISMATCH,
                        ver,
                        "design outcome cannot satisfy implementation verifier",
                        true,
                    );
                } else {
                    record_outcome_fail(
                        &mut res,
                        has_conflict,
                        self.receipt_svc.as_ref(),
                        GateStatus::Inconclusive,
                        REASON_MISSING_INDEPENDENT_OBSERVER,
                        ver,
                        "missing required verifier",
                        false,
                    );
                }
            }
        }

        // P0-06: Zero-outcome / zero-test suite can NEVER pass as eligible.
        if !valid_impl_with_cases && res.passed {
            record_outcome_fail(
                &mut res,
                has_conflict,
                self.receipt_svc.as_ref(),
                GateStatus::Failed,
                REASON_ZERO_TEST_SUITE,
                "outcomes",
                "at least one valid implementation outcome with observed cases is required",
                false,
            );
        }

        res.sealed_group_ids = group_set.into_iter().collect();
        res.sealed_run_ids = run_set.into_iter().collect();
        res.design_digests = design_set.into_iter().collect();
        res.impl_digests = impl_set.into_iter().collect();
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn build_blocked(
        &self,
        input: &GateInput,
        status: GateStatus,
        reason: &str,
        retryable: bool,
        diff_res: Option<DiffClassificationResult>,
        inv_res: Option<InventoryReconcileResult>,
        expected_spec: &str,
        actual_spec: &str,
        existing_digests: Vec<String>,
        open_obs: Vec<OpenObligation>,
        open_decs: Vec<OpenDecision>,
        findings: Vec<DiagnosticFinding>,
    ) -> GateOutput {
        let safe_reason = safe_reason_code(reason);
        let hidden = status == GateStatus::PolicyViolation;
        let sanitized: Vec<DiagnosticFinding> = findings
            .iter()
            .map(|f| self.receipt_svc.sanitize_peer_finding(f, hidden))
            .collect();

        let cand_tree = input
            .source_manifest
            .as_ref()
            .map(|m| m.tree_oid.clone())
            .unwrap_or_default();
        let active_policy_digest = input
            .policy
            .as_ref()
            .map(|p| p.digest.clone())
            .unwrap_or_default();

        let ts = input
            .now
            .to_utc()
            .to_rfc3339_opts(SecondsFormat::AutoSi, true);
        let eval_id_raw = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            input.project_id,
            input.target_ref,
            input.base_commit,
            input.candidate_commit,
            status,
            safe_reason,
            ts
        );
        let sum = Sha256::digest(eval_id_raw.as_bytes());
        let eval_id = format!("eval-{}", hex::encode(&sum[..12]));

        let open_count = open_obs.len() + open_decs.len();
        let case_id = sanitized
            .first()
            .map(|f| f.case_id.clone())
            .unwrap_or_default();

        let eval = GateEvaluation {
            schema_version: SCHEMA_VERSION_GATE_EVALUATION.to_string(),
            eval_id,
            project_id: input.project_id.clone(),
            target_ref: input.target_ref.clone(),
            base_commit: input.base_commit.clone(),
            candidate_commit: input.candidate_commit.clone(),
            candidate_tree: cand_tree,
            view: input.view.clone(),
            status,
            reason_code: safe_reason.to_string(),
            retryable,
            active_policy_digest,
            expected_spec_digest: expected_spec.to_string(),
            actual_spec_digest: actual_spec.to_string(),
            existing_outcome_digests: opt_vec(existing_digests),
            open_obligations: opt_vec(open_obs),
            open_decisions: opt_vec(open_decs),
            findings: opt_vec(sanitized.clone()),
            audit_record_digest: String::new(),
            evaluated_at: input.now,
        };

        let summary = CLISummary {
            scope: input.scope.clone(),
            mode: input.mode,
            status,
            reason: safe_reason.to_string(),
            case_id,
            retryable,
            base_commit: input.base_commit.clone(),
            candidate_commit: input.candidate_commit.clone(),
            selected_packages: None,
            full_scope: None,
            open_count,
            findings: opt_vec(sanitized.clone()),
            receipt_hash: String::new(),
        };

        GateOutput {
            status,
            exit_code: status.exit_code().as_i32(),
            reason_code: safe_reason.to_string(),
            retryable,
            receipt: None,
            evaluation: Some(eval),
            diff_class: diff_res,
            inventory_result: inv_res,
            findings: sanitized,
            cli_summary: summary,
        }
    }
}

struct OutcomeValidationResult<'a> {
    passed: bool,
    status: GateStatus,
    reason_code: &'static str,
    open_obligations: Vec<OpenObligation>,
    findings: Vec<DiagnosticFinding>,
    advisory_findings: Vec<DiagnosticFinding>,
    observed_cases: Vec<ObservedCase>,
    case_outcomes: HashMap<&'a str, &'a VerifierOutcome>,
    observed_by_candidate_only: bool,
    sealed_group_ids: Vec<String>,
    sealed_run_ids: Vec<String>,
    design_digests: Vec<String>,
    impl_digests: Vec<String>,
}

/// Implements R04 / P1-01: if ONLY `spec_paths_touched` changed and handoff already
/// approved the spec change, no separate detached `Waiver` is needed.
pub(crate) fn needs_control_waiver(
    diff_res: &DiffClassificationResult,
    spec_approved: bool,
) -> bool {
    if diff_res
        .control_paths_touched
        .as_deref()
        .is_some_and(|v| !v.is_empty())
    {
        return true;
    }
    if !spec_approved {
        return true;
    }
    for r in diff_res.review_reasons.as_deref().unwrap_or(&[]) {
        if r.reason_code != REASON_SPEC_UNAPPROVED_EDIT && r.reason_code != REASON_ASSIGNMENT_PENDING {
            return true;
        }
    }
    false
}

/// Verifies that every touched control path is explicitly covered by `allowed`.
/// Empty `allowed` with non-empty `touched` returns `false`, and wildcard `"*"`
/// is strictly prohibited (P0-05). Comparisons are case-insensitive.
pub(crate) fn covers_controls(allowed: &[String], touched: &[String]) -> bool {
    if touched.is_empty() {
        return true;
    }
    if allowed.is_empty() {
        return false;
    }
    let set: HashSet<String> = allowed
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|norm| !matches!(norm.as_str(), "" | "*" | "all" | "any" | "generic"))
        .collect();
    touched
        .iter()
        .all(|t| set.contains(&t.trim().to_ascii_lowercase()))
}

/// Delegates directly to `oath_runner::oracle::qualify_oracle` and preserves
/// `GateStatus::Inconclusive` vs `GateStatus::Failed` (P1-10).
pub(crate) fn validate_oracles(
    controls: &[OracleControl],
) -> (GateStatus, Vec<OpenObligation>, Vec<DiagnosticFinding>) {
    let mut obs = Vec::new();
    let mut findings = Vec::new();
    let mut overall = GateStatus::Eligible;
    for oc in controls {
        if let Err(err) = qualify_oracle(oc) {
            let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_ORACLE_NOT_QUALIFIED);
            obs.push(OpenObligation {
                id: oc.oracle_id.clone(),
                kind: "oracle".to_string(),
                reason_code: rc.to_string(),
                detail: err.to_string(),
            });
            findings.push(diag(rc, &oc.oracle_id, "", false));
            if overall == GateStatus::Eligible || status_priority(st) > status_priority(overall) {
                overall = st;
            }
        }
    }
    (overall, obs, findings)
}

fn observed_assurance_from_outcome(o: &VerifierOutcome) -> AssuranceDimensions {
    let checkers = if !o.checker_id.trim().is_empty() {
        Some(vec![o.checker_id.clone()])
    } else {
        None
    };
    // P1-R2: Populate coverage_mode, toolchain_constraint, and proof_format strictly from
    // the outcome's own attested fields — NEVER echo target commitment fields!
    let mut coverage_mode = o.coverage_mode.trim().to_string();
    if coverage_mode.is_empty()
        && o.complete
        && o.implementation
            .as_ref()
            .and_then(|i| i.expected_scope.as_deref())
            .is_some_and(|s| !s.is_empty())
        && o.evidence_kind == "go_test_json"
    {
        coverage_mode = "enumerated".to_string();
    }
    let impl_raw_ok = o.implementation.as_ref().is_none_or(|i| {
        !i.source_manifest.digest.is_empty() && !i.tested_object_digest.is_empty()
    });
    AssuranceDimensions {
        min_isolation_tier: o.actual_isolation_tier as i32,
        require_verified_tier2: o.actual_isolation_props.verified_tier2(),
        oracle_independence: o.oracle_independence.clone(),
        evidence_kind: o.evidence_kind.clone(),
        coverage_mode,
        min_bound: o.bounds,
        replay_required: o.replay_status == "replayed",
        allowed_assumptions: o.observed_assumptions.clone(),
        allowed_axioms: o.observed_axioms.clone(),
        qualified_checkers: checkers,
        toolchain_constraint: o.toolchain_constraint.trim().to_string(),
        proof_format: o.proof_format.trim().to_string(),
        provenance_required: !o.verifier_binary_digest.is_empty()
            && !o.checker_digest.is_empty()
            && !o.invocation_digest.is_empty()
            && !o.environment_digest.is_empty(),
        freshness_required: !o.salt.is_empty()
            && !o.observable_inputs_digest.is_empty()
            && !o.dependency_manifest_digest.is_empty(),
        raw_digests_required: !o.manifest_digest.is_empty() && impl_raw_ok,
    }
}

pub(crate) fn is_contradictory_case_status(a: CaseOutcomeStatus, b: CaseOutcomeStatus) -> bool {
    let contradicts_pass = |s: CaseOutcomeStatus| {
        matches!(
            s,
            CaseOutcomeStatus::Fail
                | CaseOutcomeStatus::BuildFail
                | CaseOutcomeStatus::Xpass
                | CaseOutcomeStatus::Skip
                | CaseOutcomeStatus::Xfail
        )
    };
    (a == CaseOutcomeStatus::Pass && contradicts_pass(b))
        || (b == CaseOutcomeStatus::Pass && contradicts_pass(a))
}

fn classify_inventory_failure(
    inv: &InventoryReconcileResult,
) -> (
    GateStatus,
    &'static str,
    Vec<OpenObligation>,
    Vec<DiagnosticFinding>,
) {
    let mut obs = Vec::new();
    let mut findings = Vec::new();
    let mut status = GateStatus::Failed;
    let mut reason: Option<&'static str> = None;

    let mut set_primary = |s: GateStatus, r: &'static str| {
        if reason.is_none() {
            status = s;
            reason = Some(r);
        }
    };

    for d in &inv.downgrade_reasons {
        set_primary(GateStatus::Failed, REASON_ASSURANCE_DOWNGRADE);
        let rc = safe_reason_code(&d.reason_code);
        obs.push(OpenObligation {
            id: d.case_id.clone(),
            kind: "assurance".to_string(),
            reason_code: rc.to_string(),
            detail: String::new(),
        });
        findings.push(diag(rc, &d.case_id, &d.path, false));
    }
    for id in &inv.duplicate_cases {
        set_primary(GateStatus::Failed, REASON_DUPLICATE_TERMINAL_EVENT);
        obs.push(OpenObligation {
            id: id.clone(),
            kind: "case".to_string(),
            reason_code: REASON_DUPLICATE_TERMINAL_EVENT.to_string(),
            detail: String::new(),
        });
        findings.push(diag(REASON_DUPLICATE_TERMINAL_EVENT, id, "", false));
    }
    for id in &inv.incomplete_cases {
        set_primary(GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION);
        obs.push(OpenObligation {
            id: id.clone(),
            kind: "case".to_string(),
            reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
            detail: String::new(),
        });
        findings.push(diag(REASON_INCOMPLETE_EXECUTION, id, "", false));
    }
    for id in &inv.failed_cases {
        set_primary(GateStatus::Failed, REASON_REQUIRED_CASE_FAILED);
        obs.push(OpenObligation {
            id: id.clone(),
            kind: "case".to_string(),
            reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
            detail: String::new(),
        });
        findings.push(diag(REASON_REQUIRED_CASE_FAILED, id, "", false));
    }
    for id in &inv.skipped_cases {
        set_primary(GateStatus::Failed, REASON_REQUIRED_CASE_SKIPPED);
        obs.push(OpenObligation {
            id: id.clone(),
            kind: "case".to_string(),
            reason_code: REASON_REQUIRED_CASE_SKIPPED.to_string(),
            detail: String::new(),
        });
        findings.push(diag(REASON_REQUIRED_CASE_SKIPPED, id, "", false));
    }
    for id in &inv.missing_cases {
        set_primary(GateStatus::Failed, REASON_REQUIRED_CASE_MISSING);
        obs.push(OpenObligation {
            id: id.clone(),
            kind: "case".to_string(),
            reason_code: REASON_REQUIRED_CASE_MISSING.to_string(),
            detail: String::new(),
        });
        findings.push(diag(REASON_REQUIRED_CASE_MISSING, id, "", false));
    }
    for id in &inv.unclassified_cases {
        set_primary(GateStatus::Failed, REASON_UNCLASSIFIED_CASE);
        obs.push(OpenObligation {
            id: id.clone(),
            kind: "case".to_string(),
            reason_code: REASON_UNCLASSIFIED_CASE.to_string(),
            detail: String::new(),
        });
        findings.push(diag(REASON_UNCLASSIFIED_CASE, id, "", false));
    }
    let primary = reason.unwrap_or_else(|| {
        findings.push(diag(REASON_REQUIRED_CASE_MISSING, "", "", false));
        REASON_REQUIRED_CASE_MISSING
    });
    (status, primary, obs, findings)
}

fn collect_outcome_digests(outcomes: &[Option<VerifierOutcome>]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for o in outcomes.iter().flatten() {
        if !o.manifest_digest.is_empty() {
            set.insert(o.manifest_digest.clone());
        } else if !o.run_id.is_empty() {
            set.insert(o.run_id.clone());
        }
    }
    set.into_iter().collect()
}

fn collect_required_signers(input: &GateInput) -> Vec<String> {
    // Prefer configured required signers from protected view V (P1-24).
    if !input.configured_required_signers.is_empty() {
        let set: BTreeSet<String> = input
            .configured_required_signers
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        return set.into_iter().collect();
    }
    let set: BTreeSet<String> = input
        .verified_signers
        .values()
        .filter(|s| !s.principal.is_empty() && !s.revoked)
        .map(|s| s.principal.clone())
        .collect();
    set.into_iter().collect()
}

fn sorted_copy(input: &[String]) -> Vec<String> {
    let mut out = input.to_vec();
    out.sort();
    out
}

fn opt_vec<T>(v: Vec<T>) -> Option<Vec<T>> {
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

fn diag(reason_code: &str, case_id: &str, path: &str, retryable: bool) -> DiagnosticFinding {
    DiagnosticFinding {
        reason_code: reason_code.to_string(),
        case_id: case_id.to_string(),
        path: path.to_string(),
        retryable,
        counterexample: String::new(),
    }
}

fn status_priority(s: GateStatus) -> u8 {
    match s {
        GateStatus::PolicyViolation => 5,
        GateStatus::Stale => 4,
        GateStatus::Failed => 3,
        GateStatus::Inconclusive => 2,
        GateStatus::ReviewRequired => 1,
        GateStatus::Eligible | GateStatus::Landed => 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn record_outcome_fail(
    res: &mut OutcomeValidationResult<'_>,
    has_conflict: bool,
    receipt_svc: &dyn ReceiptService,
    status: GateStatus,
    reason: &str,
    id: &str,
    detail: &str,
    hide: bool,
) {
    let reason = safe_reason_code(reason);
    let mut f = diag(reason, id, "", false);
    if hide || status == GateStatus::PolicyViolation {
        f = receipt_svc.sanitize_peer_finding(&f, true);
    }
    res.findings.push(f);
    res.open_obligations.push(OpenObligation {
        id: id.to_string(),
        kind: "outcome".to_string(),
        reason_code: reason.to_string(),
        detail: detail.to_string(),
    });
    // Never let Failed overwrite an authoritative conflict (P1-24);
    // only PolicyViolation supersedes conflict for disclosure.
    if has_conflict && status != GateStatus::PolicyViolation {
        return;
    }
    if res.passed || status_priority(status) > status_priority(res.status) {
        res.passed = false;
        res.status = status;
        res.reason_code = reason;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use oath_core::types::{
        CaseClaimLink, Counter, DesignOutcomePayload, ImplOutcomePayload, IsolationProperties,
        NullableError, REASON_SPEC_TRACKED_DETACHED_CLASH, REASON_WAIVER_EXPIRED,
        SCHEMA_VERSION_POLICY, SCHEMA_VERSION_SOURCE_MANIFEST, SCHEMA_VERSION_WAIVER,
    };

    #[derive(Default)]
    struct StubPolicyEngine {
        diff_res: Option<DiffClassificationResult>,
        diff_err: bool,
        inv_res: Option<InventoryReconcileResult>,
        inv_err: Option<OathError>,
    }

    impl PolicyEngine for StubPolicyEngine {
        fn classify_diff(
            &self,
            _pol: Option<&Policy>,
            _diff: &[GitDiffEntry],
            _manifest: Option<&SourceManifest>,
        ) -> Result<DiffClassificationResult, OathError> {
            if self.diff_err {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    "boom",
                    false,
                ));
            }
            if let Some(ref dr) = self.diff_res {
                return Ok(dr.clone());
            }
            Ok(DiffClassificationResult {
                class: ChangeClass::Ordinary,
                diff_digest: "sha256:diff".to_string(),
                touched_zones: None,
                spec_paths_touched: None,
                control_paths_touched: None,
                prohibited_findings: None,
                review_reasons: None,
                platform_collisions: None,
                escaping_symlinks: None,
            })
        }

        fn reconcile_inventory(
            &self,
            input: &InventoryReconcileInput,
        ) -> Result<InventoryReconcileResult, OathError> {
            if let Some(ref err) = self.inv_err {
                return Err(match err {
                    OathError::Gate {
                        status,
                        reason_code,
                        message,
                        retryable,
                    } => OathError::gate(*status, reason_code, message.clone(), *retryable),
                    _ => OathError::gate(GateStatus::Inconclusive, REASON_INFRA_FAULT, "err", false),
                });
            }
            if let Some(ref ir) = self.inv_res {
                return Ok(ir.clone());
            }
            Ok(InventoryReconcileResult {
                expected_inventory: input.accepted_inventory.clone(),
                next_inventory: input.accepted_inventory.clone(),
                passed: true,
                ..Default::default()
            })
        }

        fn check_assurance_downgrade(
            &self,
            _committed: &AssuranceDimensions,
            _observed: &AssuranceDimensions,
            _hard_floor: &AssuranceDimensions,
        ) -> Vec<DiagnosticFinding> {
            Vec::new()
        }
    }

    struct StubReceiptService;

    impl ReceiptService for StubReceiptService {
        #[allow(clippy::too_many_arguments)]
    fn validate_waiver(
            &self,
            w: &Waiver,
            _pol: &Policy,
            base: &str,
            cand: &str,
            _tree: &str,
            _diff: &str,
            now: DateTime<Utc>,
        ) -> Result<(), OathError> {
            if w.base_commit != base || w.candidate_commit != cand {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_WAIVER_INVALID,
                    "scope mismatch",
                    false,
                ));
            }
            if let Some(exp) = w.expires_at
                && now >= exp
            {
                return Err(OathError::gate(
                    GateStatus::Failed,
                    REASON_WAIVER_EXPIRED,
                    "expired",
                    false,
                ));
            }
            Ok(())
        }

        fn sanitize_peer_finding(&self, f: &DiagnosticFinding, hidden: bool) -> DiagnosticFinding {
            DiagnosticFinding {
                reason_code: safe_reason_code(&f.reason_code).to_string(),
                case_id: if hidden { String::new() } else { f.case_id.clone() },
                path: if hidden { String::new() } else { f.path.clone() },
                retryable: f.retryable,
                counterexample: String::new(),
            }
        }
    }

    fn tier2_props() -> IsolationProperties {
        IsolationProperties {
            ephemeral_sandbox: true,
            read_only_inputs: true,
            private_writable_outputs: true,
            clean_home_tmp: true,
            network_denied: true,
            resource_limits_enforced: true,
            external_supervisor: true,
            held_out_controller: false,
        }
    }

    fn empty_policy() -> Policy {
        serde_json::from_str("{}").unwrap()
    }

    fn valid_gate_input() -> GateInput {
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let mut verified_signers = HashMap::new();
        verified_signers.insert(
            "run-1".to_string(),
            SignerIdentity {
                principal: "ci@oath".to_string(),
                role: "verifier".to_string(),
                ..Default::default()
            },
        );
        GateInput {
            mode: DeploymentMode::Enforced,
            scope: "gate".to_string(),
            project_id: "proj-oath".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: "commitB".to_string(),
            candidate_commit: "commitC".to_string(),
            live_head_commit: String::new(),
            view: AuthoritativeView {
                mode: "git_only".to_string(),
                base_commit: "commitB".to_string(),
                view_digest: "view-1".to_string(),
                ..Default::default()
            },
            live_view_digest: String::new(),
            policy: Some(Policy {
                schema_version: SCHEMA_VERSION_POLICY.to_string(),
                project_id: "proj-oath".to_string(),
                target_ref: "refs/heads/main".to_string(),
                mode: DeploymentMode::Enforced.as_str().to_string(),
                trust_epoch: Counter(1),
                salt: "salt-v1".to_string(),
                digest: "sha256:pol1".to_string(),
                required_profiles: Some(vec!["go".to_string()]),
                required_verifiers: Some(vec!["ci-verifier".to_string()]),
                hard_floors: AssuranceDimensions {
                    min_isolation_tier: IsolationTier::Tier2 as i32,
                    require_verified_tier2: true,
                    ..Default::default()
                },
                ..empty_policy()
            }),
            proposed_policy: None,
            proposed_policy_digest: String::new(),
            parent_spec_digest: "sha256:spec1".to_string(),
            candidate_spec_digest: "sha256:spec1".to_string(),
            detached_spec_digest: String::new(),
            expected_observable_digest: String::new(),
            source_manifest: Some(SourceManifest {
                schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
                commit_oid: "commitC".to_string(),
                tree_oid: "treeC".to_string(),
                entries: Vec::new(),
                digest: "sha256:manifestC".to_string(),
            }),
            diff: Vec::new(),
            assignment_snapshot: AssignmentSnapshot {
                snapshot_id: "snap-1".to_string(),
                authoritative_lookup: true,
                authoritative_absent: true,
                assignments: None,
            },
            accepted_inventory: Inventory::default(),
            signed_requirements: Inventory::default(),
            authorized_renames: BTreeMap::new(),
            authorized_retires: BTreeMap::new(),
            approved_additions: Vec::new(),
            oracle_controls: Vec::new(),
            verifier_outcomes: vec![Some(VerifierOutcome {
                schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
                project_id: "proj-oath".to_string(),
                subject_kind: SubjectKind::Implementation,
                manifest_digest: "sha256:manifestC".to_string(),
                purpose: String::new(),
                group: "grp-1".to_string(),
                obligation_revision: String::new(),
                dependency_manifest_digest: "sha256:manifestC".to_string(),
                policy_digest: "sha256:pol1".to_string(),
                spec_identity: "sha256:spec1".to_string(),
                trust_epoch: Counter(1),
                salt: "salt-v1".to_string(),
                observable_inputs_digest: "sha256:obs-1".to_string(),
                run_id: "run-1".to_string(),
                shard_id: String::new(),
                verifier_id: "ci-verifier".to_string(),
                verifier_binary_digest: "a".repeat(64),
                checker_id: "gotest".to_string(),
                checker_digest: "b".repeat(64),
                invocation_digest: "c".repeat(64),
                environment_digest: "d".repeat(64),
                platform: "linux/amd64".to_string(),
                profile: "go".to_string(),
                actual_isolation_tier: IsolationTier::Tier2,
                actual_isolation_props: tier2_props(),
                trust_domain: String::new(),
                evidence_kind: "go_test_json".to_string(),
                coverage_mode: String::new(),
                toolchain_constraint: String::new(),
                proof_format: String::new(),
                oracle_independence: "protected_blackbox".to_string(),
                independent_observer: true,
                complete: true,
                bounds: Counter(1),
                seed: String::new(),
                replay_status: "not_applicable".to_string(),
                observed_assumptions: None,
                permitted_assumptions: None,
                observed_axioms: None,
                permitted_axioms: None,
                domain_verdict: DomainVerdict::Pass,
                execution_error: NullableError::null(),
                design: None,
                implementation: Some(ImplOutcomePayload {
                    producing_commit: "commitC".to_string(),
                    candidate_tree: "treeC".to_string(),
                    source_manifest: SourceManifest {
                        schema_version: String::new(),
                        commit_oid: String::new(),
                        tree_oid: "treeC".to_string(),
                        entries: Vec::new(),
                        digest: "sha256:manifestC".to_string(),
                    },
                    tested_object_digest: "sha256:manifestC".to_string(),
                    build_provenance_digest: String::new(),
                    effective_config_digest: "sha256:pol1".to_string(),
                    observable_git_inputs: None,
                    expected_scope: Some(vec!["pkg/TestFoo".to_string()]),
                    observed_cases: Some(vec![ObservedCase {
                        id: "pkg/TestFoo".to_string(),
                        package: "pkg".to_string(),
                        test: "TestFoo".to_string(),
                        leaf: "TestFoo".to_string(),
                        purpose: "unit".to_string(),
                        status: CaseOutcomeStatus::Pass,
                        duration_ms: Counter(0),
                        terminal_count: Counter(1),
                        platform: "linux/amd64".to_string(),
                        independent: true,
                        event_id: String::new(),
                        diagnostic: String::new(),
                    }]),
                    case_claim_links: None,
                }),
            })],
            verified_signers,
            configured_required_signers: Vec::new(),
            waivers: Vec::new(),
            verified_waiver_signers: HashMap::new(),
            consumed_waiver_ids: HashSet::new(),
            platform: "linux/amd64".to_string(),
            cross_job_import_used: false,
            cross_job_provenance_ok: false,
            selective_reuse_used: false,
            selective_reuse_proven: false,
            now,
        }
    }

    #[test]
    fn test_evaluate_happy_path_emits_admission_receipt_only() {
        let ev = Evaluator::with_services(
            Arc::new(StubPolicyEngine::default()),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );
        let out = ev.evaluate(&valid_gate_input());
        assert_eq!(out.status, GateStatus::Eligible);
        assert_eq!(out.exit_code, 0);
        assert!(out.receipt.is_some() && out.evaluation.is_none());
        let rec = out.receipt.unwrap();
        assert_eq!(rec.schema_version, SCHEMA_VERSION_ADMISSION);
        assert_eq!(rec.status, GateStatus::Eligible);
        assert_eq!(rec.expected_spec_digest, "sha256:spec1");
        assert_eq!(rec.actual_spec_digest, "sha256:spec1");
    }

    #[test]
    fn test_evaluate_staleness_and_preflight_policy_violation() {
        let ev = Evaluator::with_services(
            Arc::new(StubPolicyEngine::default()),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );
        let mut input = valid_gate_input();
        input.live_head_commit = "commitB-new".to_string();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Stale);
        assert_eq!(out.reason_code, REASON_HEAD_ADVANCED);
        assert!(out.receipt.is_none() && out.evaluation.is_some());

        let mut input = valid_gate_input();
        input.live_view_digest = "view-2".to_string();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Stale);
        assert_eq!(out.reason_code, REASON_ASSIGNMENT_ADVANCED);

        let ev_viol = Evaluator::with_services(
            Arc::new(StubPolicyEngine {
                diff_res: Some(DiffClassificationResult {
                    class: ChangeClass::PolicyViolation,
                    diff_digest: String::new(),
                    touched_zones: None,
                    spec_paths_touched: None,
                    control_paths_touched: None,
                    prohibited_findings: Some(vec![diag(
                        "SECRET_INTERNAL_CODE",
                        "hidden-1",
                        "/secret/hidden/path",
                        false,
                    )]),
                    review_reasons: None,
                    platform_collisions: None,
                    escaping_symlinks: None,
                }),
                ..Default::default()
            }),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );
        let out = ev_viol.evaluate(&valid_gate_input());
        assert_eq!(out.status, GateStatus::PolicyViolation);
        assert_eq!(out.exit_code, 5);
        assert!(out.receipt.is_none() && out.evaluation.is_some());
        assert_eq!(out.reason_code, REASON_POLICY_VIOLATION);
        assert!(out.findings[0].path.is_empty());
        assert!(out.findings[0].case_id.is_empty());
    }

    #[test]
    fn test_evaluate_unsupported_features_and_handoff() {
        let ev = Evaluator::with_services(
            Arc::new(StubPolicyEngine::default()),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );

        let mut input = valid_gate_input();
        input.cross_job_import_used = true;
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::PolicyViolation);
        assert_eq!(out.reason_code, REASON_CROSS_JOB_IMPORT_UNSUPPORTED);

        let mut input = valid_gate_input();
        input.selective_reuse_used = true;
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Inconclusive);
        assert_eq!(out.reason_code, REASON_INCOMPLETE_EXECUTION);

        let mut input = valid_gate_input();
        input.detached_spec_digest = "sha256:spec-other".to_string();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::PolicyViolation);
        assert_eq!(out.reason_code, REASON_SPEC_TRACKED_DETACHED_CLASH);
    }

    #[test]
    fn test_evaluate_control_change_and_waivers() {
        let pol_eng = Arc::new(StubPolicyEngine {
            diff_res: Some(DiffClassificationResult {
                class: ChangeClass::ReviewRequired,
                diff_digest: "sha256:diff1".to_string(),
                touched_zones: None,
                spec_paths_touched: None,
                control_paths_touched: Some(vec!["go.mod".to_string()]),
                prohibited_findings: None,
                review_reasons: Some(vec![OpenDecision {
                    id: "go-mod".to_string(),
                    kind: "exception".to_string(),
                    summary: String::new(),
                    scope: String::new(),
                    reason_code: REASON_CONTROL_CHANGE_UNAPPROVED.to_string(),
                }]),
                platform_collisions: None,
                escaping_symlinks: None,
            }),
            ..Default::default()
        });
        let ev = Evaluator::with_services(
            pol_eng,
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );

        let input = valid_gate_input();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::ReviewRequired);
        assert_eq!(out.exit_code, 3);
        assert!(out.receipt.is_none() && out.evaluation.is_some());
        let digests = out.evaluation.unwrap().existing_outcome_digests.unwrap();
        assert_eq!(digests, vec!["sha256:manifestC".to_string()]);

        let mut input = valid_gate_input();
        let exp = input.now + chrono::Duration::hours(1);
        input.waivers = vec![Some(Waiver {
            schema_version: SCHEMA_VERSION_WAIVER.to_string(),
            waiver_id: "w-1".to_string(),
            project_id: "proj-oath".to_string(),
            target_ref: "refs/heads/main".to_string(),
            base_commit: "commitB".to_string(),
            candidate_commit: "commitC".to_string(),
            tree_digest: "treeC".to_string(),
            diff_digest: "sha256:diff1".to_string(),
            old_policy_digest: "sha256:pol1".to_string(),
            new_policy_digest: "sha256:pol1".to_string(),
            old_spec_digest: "sha256:spec1".to_string(),
            new_spec_digest: "sha256:spec1".to_string(),
            affected_cases: None,
            affected_controls: Some(vec!["go.mod".to_string()]),
            permitted_change: "bump_go_version".to_string(),
            reason: "approved upgrade".to_string(),
            signer_id: "maint@oath".to_string(),
            signer_role: "maintainer".to_string(),
            personal_proof_ref: String::new(),
            quorum_signers: Some(vec!["maint@oath".to_string()]),
            expires_at: Some(exp),
            one_use: false,
            distinct_from_meaning: false,
        })];
        input.verified_waiver_signers.insert(
            "w-1".to_string(),
            vec![SignerIdentity {
                principal: "maint@oath".to_string(),
                role: "maintainer".to_string(),
                ..Default::default()
            }],
        );
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::ReviewRequired);
        assert_eq!(out.reason_code, REASON_WAIVER_INVALID);

        input.waivers[0].as_mut().unwrap().distinct_from_meaning = true;
        input.consumed_waiver_ids.insert("w-1".to_string());
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::ReviewRequired);
        assert_eq!(out.reason_code, REASON_WAIVER_ALREADY_CONSUMED);

        input.consumed_waiver_ids.clear();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Eligible);
        assert_eq!(out.receipt.unwrap().waiver_refs.unwrap().len(), 1);
    }

    #[test]
    fn test_evaluate_verifier_outcome_checks() {
        let ev = Evaluator::with_services(
            Arc::new(StubPolicyEngine::default()),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );

        let mut input = valid_gate_input();
        let o = input.verifier_outcomes[0].as_mut().unwrap();
        o.subject_kind = SubjectKind::Design;
        o.implementation = None;
        o.design = Some(DesignOutcomePayload {
            statement_id: "stmt-1".to_string(),
            ..Default::default()
        });
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::PolicyViolation);
        assert_eq!(out.reason_code, REASON_SUBJECT_KIND_MISMATCH);

        let mut input = valid_gate_input();
        input.verifier_outcomes[0].as_mut().unwrap().execution_error = NullableError::absent();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::PolicyViolation);
        assert_eq!(out.reason_code, REASON_MISSING_EXECUTION_ERROR_FIELD);

        let mut input = valid_gate_input();
        input.verifier_outcomes[0].as_mut().unwrap().salt = "old-salt".to_string();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Failed);
        assert_eq!(out.reason_code, REASON_SALT_MISMATCH);

        let mut input = valid_gate_input();
        input.verifier_outcomes[0]
            .as_mut()
            .unwrap()
            .implementation
            .as_mut()
            .unwrap()
            .producing_commit = "other-commit".to_string();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Failed);
        assert_eq!(out.reason_code, REASON_OBSERVABLE_INPUTS_MISMATCH);

        let mut input = valid_gate_input();
        input.verified_signers.insert(
            "run-1".to_string(),
            SignerIdentity {
                principal: "agent@oath".to_string(),
                role: "agent".to_string(),
                ..Default::default()
            },
        );
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::PolicyViolation);
        assert_eq!(out.reason_code, REASON_INVALID_SIGNATURE_OR_SCHEMA);

        let mut input = valid_gate_input();
        let o = input.verifier_outcomes[0].as_mut().unwrap();
        o.actual_isolation_tier = IsolationTier::Tier1;
        o.actual_isolation_props = IsolationProperties::default();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Inconclusive);
        assert_eq!(out.reason_code, REASON_UNVERIFIED_ISOLATION);
        input.mode = DeploymentMode::Local;
        input.scope = "check".to_string();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Eligible);
        assert_eq!(out.cli_summary.mode, DeploymentMode::Local);
        assert!(!out.findings.is_empty());
        assert!(out.receipt.is_none());

        let mut input = valid_gate_input();
        let mut dup = input.verifier_outcomes[0].clone().unwrap();
        dup.run_id = "run-2".to_string();
        dup.domain_verdict = DomainVerdict::Fail;
        input.verifier_outcomes.push(Some(dup));
        input.verified_signers.insert(
            "run-2".to_string(),
            SignerIdentity {
                principal: "ci2@oath".to_string(),
                role: "verifier".to_string(),
                ..Default::default()
            },
        );
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Inconclusive);
        assert_eq!(out.reason_code, REASON_AUTHORITATIVE_CONFLICT);
        input.verifier_outcomes.swap(0, 1);
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Inconclusive);
        assert_eq!(out.reason_code, REASON_AUTHORITATIVE_CONFLICT);

        let mut input = valid_gate_input();
        input.policy.as_mut().unwrap().hard_floors.min_isolation_tier = IsolationTier::Tier3 as i32;
        let o = input.verifier_outcomes[0].as_mut().unwrap();
        o.actual_isolation_tier = IsolationTier::Tier3;
        o.actual_isolation_props = tier2_props();
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Inconclusive);
        assert_eq!(out.reason_code, REASON_UNVERIFIED_ISOLATION);
        input.verifier_outcomes[0]
            .as_mut()
            .unwrap()
            .actual_isolation_props
            .held_out_controller = true;
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Eligible);

        let mut input = valid_gate_input();
        input.oracle_controls = vec![OracleControl {
            oracle_id: "orc-1".to_string(),
            good_witness_passed: true,
            bad_variant_passed: true,
            ..Default::default()
        }];
        let out = ev.evaluate(&input);
        assert_eq!(out.status, GateStatus::Failed);
        assert_eq!(out.reason_code, REASON_ORACLE_NOT_QUALIFIED);

        let ev_inv = Evaluator::with_services(
            Arc::new(StubPolicyEngine {
                inv_res: Some(InventoryReconcileResult {
                    missing_cases: vec!["pkg/TestMissing".to_string()],
                    passed: false,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );
        let out = ev_inv.evaluate(&valid_gate_input());
        assert_eq!(out.status, GateStatus::Failed);
        assert_eq!(out.reason_code, REASON_REQUIRED_CASE_MISSING);
        assert!(out.receipt.is_none() && out.evaluation.is_some());
    }

    #[test]
    fn test_evaluate_uses_error_wrapping_safely() {
        let ev = Evaluator::with_services(
            Arc::new(StubPolicyEngine {
                diff_err: true,
                ..Default::default()
            }),
            Arc::new(StubReceiptService),
            None,
        );
        let out = ev.evaluate(&valid_gate_input());
        assert_eq!(out.status, GateStatus::Inconclusive);
        assert_eq!(out.reason_code, REASON_INFRA_FAULT);
    }

    #[test]
    fn test_evaluate_security_hardening_regressions() {
        let ev = Evaluator::with_services(
            Arc::new(DefaultPolicyEngine),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );

        let mut input = valid_gate_input();
        {
            let hf = &mut input.policy.as_mut().unwrap().hard_floors;
            hf.oracle_independence = "protected_blackbox".to_string();
            hf.evidence_kind = "go_test_json".to_string();
            hf.min_bound = Counter(10);
            hf.replay_required = true;
            hf.allowed_axioms = Some(vec!["propext".to_string()]);
            hf.allowed_assumptions = Some(vec!["safe_a".to_string()]);
            hf.qualified_checkers = Some(vec!["pinned-go".to_string()]);
        }
        input.oracle_controls = vec![OracleControl {
            oracle_id: "orc-1".to_string(),
            good_witness_passed: true,
            bad_variant_passed: false,
            bad_variant_fail_reason: "wrong_answer".to_string(),
            expected_fail_reason: "wrong_answer".to_string(),
            premises_satisfiable: true,
            ..Default::default()
        }];
        {
            let o = input.verifier_outcomes[0].as_mut().unwrap();
            o.oracle_independence = "candidate_self".to_string();
            o.bounds = Counter(0);
            o.replay_status = "unreplayed".to_string();
            o.observed_axioms = Some(vec!["sorryAx".to_string()]);
            o.observed_assumptions = Some(vec!["magic".to_string()]);
            o.checker_id = "rogue-checker".to_string();
        }
        let out = ev.evaluate(&input);
        assert_ne!(out.status, GateStatus::Eligible);
        assert!(out.receipt.is_none());

        type GateMutation = (&'static str, fn(&mut GateInput));
        let mutations: Vec<GateMutation> = vec![
            ("empty_policy_digest", |g| g.policy.as_mut().unwrap().digest.clear()),
            ("wrong_manifest", |g| g.verifier_outcomes[0].as_mut().unwrap().manifest_digest = "sha256:wrong".to_string()),
            ("empty_src_manifest", |g| g.verifier_outcomes[0].as_mut().unwrap().implementation.as_mut().unwrap().source_manifest.digest.clear()),
            ("wrong_obs_digest", |g| g.expected_observable_digest = "sha256:expected-obs".to_string()),
            ("wrong_spec_identity", |g| g.verifier_outcomes[0].as_mut().unwrap().spec_identity = "sha256:old-spec".to_string()),
            ("wrong_platform", |g| g.verifier_outcomes[0].as_mut().unwrap().platform = "windows/arm64".to_string()),
            ("empty_expected_scope", |g| g.verifier_outcomes[0].as_mut().unwrap().implementation.as_mut().unwrap().expected_scope = None),
            ("unsatisfied_claim", |g| {
                g.verifier_outcomes[0].as_mut().unwrap().implementation.as_mut().unwrap().case_claim_links = Some(vec![CaseClaimLink {
                    case_id: "pkg/TestFoo".to_string(),
                    claim_id: "C1".to_string(),
                    event_id: "ev-1".to_string(),
                    satisfied: false,
                }]);
            }),
        ];
        for (name, mutate) in mutations {
            let mut g = valid_gate_input();
            mutate(&mut g);
            let res = ev.evaluate(&g);
            assert_ne!(res.status, GateStatus::Eligible, "P0-04 ({name})");
            assert!(res.receipt.is_none(), "P0-04 ({name})");
        }

        assert!(!covers_controls(&[], &["go.mod".to_string()]));
        assert!(!covers_controls(&["*".to_string()], &["go.mod".to_string()]));
        assert!(covers_controls(&["GO.MOD".to_string()], &["go.mod".to_string()]));

        let mut g_zero = valid_gate_input();
        g_zero.verifier_outcomes.clear();
        let res_zero = ev.evaluate(&g_zero);
        assert_ne!(res_zero.status, GateStatus::Eligible);
        assert!(res_zero.receipt.is_none());

        let mut g_floor = valid_gate_input();
        let mut weak = g_floor.policy.clone().unwrap();
        weak.hard_floors.min_isolation_tier = IsolationTier::Tier0 as i32;
        weak.hard_floors.require_verified_tier2 = false;
        g_floor.proposed_policy = Some(weak);
        g_floor.proposed_policy_digest = "sha256:weak".to_string();
        let res_floor = ev.evaluate(&g_floor);
        assert_eq!(res_floor.status, GateStatus::PolicyViolation);
        assert_eq!(res_floor.reason_code, REASON_HARD_FLOOR_VIOLATION);

        let mut g_orc = valid_gate_input();
        g_orc.policy.as_mut().unwrap().hard_floors.oracle_independence = "protected_blackbox".to_string();
        g_orc.verifier_outcomes[0].as_mut().unwrap().oracle_independence = "protected_blackbox".to_string();
        let res_orc = ev.evaluate(&g_orc);
        assert_eq!(res_orc.status, GateStatus::Inconclusive);
        assert_eq!(res_orc.reason_code, REASON_ORACLE_NOT_QUALIFIED);

        let (st, obs, _) = validate_oracles(&[OracleControl {
            oracle_id: "orc-crash".to_string(),
            good_witness_error: "boom".to_string(),
            premises_satisfiable: true,
            ..Default::default()
        }]);
        assert!(!obs.is_empty());
        assert_eq!(st, GateStatus::Inconclusive);

        let (st, obs, _) = validate_oracles(&[OracleControl {
            oracle_id: "orc-empty".to_string(),
            good_witness_passed: true,
            bad_variant_passed: false,
            expected_fail_reason: String::new(),
            premises_satisfiable: true,
            ..Default::default()
        }]);
        assert!(!obs.is_empty());
        assert_eq!(st, GateStatus::Failed);

        assert!(!needs_control_waiver(
            &DiffClassificationResult {
                class: ChangeClass::ReviewRequired,
                diff_digest: String::new(),
                touched_zones: None,
                spec_paths_touched: Some(vec![".oath/spec-chain/s.md".to_string()]),
                control_paths_touched: None,
                prohibited_findings: None,
                review_reasons: Some(vec![OpenDecision {
                    id: String::new(),
                    kind: String::new(),
                    summary: String::new(),
                    scope: String::new(),
                    reason_code: REASON_SPEC_UNAPPROVED_EDIT.to_string(),
                }]),
                platform_collisions: None,
                escaping_symlinks: None,
            },
            true
        ));

        let ev_inv_err = Evaluator::with_services(
            Arc::new(StubPolicyEngine {
                inv_err: Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ASSURANCE_DOWNGRADE,
                    "bad rename",
                    false,
                )),
                ..Default::default()
            }),
            Arc::new(StubReceiptService),
            Some(Resolver::new(None)),
        );
        let res_inv_err = ev_inv_err.evaluate(&valid_gate_input());
        assert_eq!(res_inv_err.status, GateStatus::PolicyViolation);
        assert_eq!(res_inv_err.reason_code, REASON_ASSURANCE_DOWNGRADE);

        let mut g_conf = valid_gate_input();
        g_conf.configured_required_signers = vec!["configured@oath".to_string()];
        let mut fail_out = g_conf.verifier_outcomes[0].clone().unwrap();
        fail_out.run_id = "run-2".to_string();
        fail_out.group = "grp-2".to_string();
        fail_out.domain_verdict = DomainVerdict::Fail;
        g_conf.verified_signers.insert(
            "run-2".to_string(),
            SignerIdentity {
                principal: "ci2@oath".to_string(),
                role: "verifier".to_string(),
                ..Default::default()
            },
        );
        let mut conflict_out = g_conf.verifier_outcomes[0].clone().unwrap();
        conflict_out.run_id = "run-3".to_string();
        conflict_out.group = "grp-1".to_string();
        conflict_out.domain_verdict = DomainVerdict::Fail;
        g_conf.verified_signers.insert(
            "run-3".to_string(),
            SignerIdentity {
                principal: "ci3@oath".to_string(),
                role: "verifier".to_string(),
                ..Default::default()
            },
        );
        g_conf.verifier_outcomes.push(Some(conflict_out));
        g_conf.verifier_outcomes.push(Some(fail_out));
        let res_conf = ev.evaluate(&g_conf);
        assert_eq!(res_conf.status, GateStatus::Inconclusive);
        assert_eq!(res_conf.reason_code, REASON_AUTHORITATIVE_CONFLICT);
        assert!(is_contradictory_case_status(CaseOutcomeStatus::Pass, CaseOutcomeStatus::Skip));
        assert!(is_contradictory_case_status(CaseOutcomeStatus::Pass, CaseOutcomeStatus::Xfail));

        let mut g_req = valid_gate_input();
        g_req.accepted_inventory = Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "go".to_string(),
            platform: "linux/amd64".to_string(),
            cases: vec![InventoryCase {
                id: "pkg/TestFoo".to_string(),
                suite: "pkg".to_string(),
                leaf: "TestFoo".to_string(),
                purpose: "unit".to_string(),
                profile: "go".to_string(),
                commitment: AssuranceDimensions {
                    min_isolation_tier: IsolationTier::Tier2 as i32,
                    require_verified_tier2: true,
                    ..Default::default()
                },
                ..Default::default()
            }],
        };
        g_req.configured_required_signers = vec!["maint@oath".to_string(), "ver@oath".to_string()];
        let res_req = ev.evaluate(&g_req);
        assert_eq!(res_req.status, GateStatus::Eligible);
        let req_signers = res_req.receipt.unwrap().required_signers.unwrap();
        assert_eq!(req_signers, vec!["maint@oath".to_string(), "ver@oath".to_string()]);
    }
}
