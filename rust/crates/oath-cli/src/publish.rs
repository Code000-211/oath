//! Port of `cmd/oath/publish.go`: enforced B2 admission receipt verification,
//! 2-phase one-use waiver reservation, durable write-once binding, and atomic
//! publication (local conditional update-ref, hardened `git push --atomic`, or
//! GitHub GraphQL `updateRefs`).

use crate::flags::FlagSet;
use crate::gate::load_assignments;
use crate::helpers::{
    default_platform, emit_json, gate_err_details, git_err_to_oath, is_lower_hex_oid,
    is_zero_hex_oid, load_allowed_signers, load_dsse_envelope_file, load_protected_policy,
    log_diag, read_file_bounded, short_hex, verify_admission_receipt_envelope,
    DEFAULT_TARGET_REF, MAX_INPUT_FILE_BYTES,
};
use base64::Engine as _;
use git_core::{run_hardened_git, GitSession, Oid};
use oath_core::enrollment::{
    compute_authoritative_view_digest, verify_and_bind_regression_pointer_for_policy,
    EnvelopeVerifier,
};
use oath_core::jcs::canonical_json_and_sha256;
use oath_core::{
    safe_reason_code, AssignmentSnapshot, AuthoritativeView, DSSEEnvelope, DeploymentMode,
    ExitCode, GateStatus, InTotoStatement, OathError, ReceiptBindingKey, SignerIdentity,
    DSSE_PAYLOAD_TYPE_IN_TOTO, REASON_ASSIGNMENT_ADVANCED,
    REASON_ASSIGNMENT_MISSING, REASON_BASELINE_UNAVAILABLE, REASON_HEAD_ADVANCED,
    REASON_INFRA_FAULT, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OBSERVABLE_INPUTS_MISMATCH,
    REASON_OK, REASON_POLICY_VIOLATION, REASON_RECEIPT_ALREADY_BOUND, REASON_SPEC_MISMATCH,
    REASON_WAIVER_EXPIRED,
};
use oath_evidence::{decode_strict_json, verify_envelope_quorum};
use oath_publish::{
    AtomicPushPublisher, AtomicPushRequest, BindingStore, GitHubClient,
    TransitionAssignmentOptions, UpdateRefsRequest,
};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
struct PublishSummary {
    scope: &'static str,
    mode: DeploymentMode,
    status: GateStatus,
    reason: String,
    retryable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    target_ref: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    base_commit: String,
    #[serde(rename = "candidate_commit", skip_serializing_if = "String::is_empty")]
    candidate: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    receipt_digest: String,
    binding_created: bool,
    landed: bool,
    atomic_push: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    remote: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    ledger_ref: String,
}

impl PublishSummary {
    fn base(atomic_push: bool) -> Self {
        Self {
            scope: "publish",
            mode: DeploymentMode::Enforced,
            status: GateStatus::Inconclusive,
            reason: String::new(),
            retryable: false,
            target_ref: String::new(),
            base_commit: String::new(),
            candidate: String::new(),
            receipt_digest: String::new(),
            binding_created: false,
            landed: false,
            atomic_push,
            remote: String::new(),
            ledger_ref: String::new(),
        }
    }
}

pub(crate) struct EvidenceEnvelopeVerifier;

impl EnvelopeVerifier for EvidenceEnvelopeVerifier {
    fn verify_envelope_quorum(
        &self,
        env: &DSSEEnvelope,
        namespace: &str,
        allowed: &[SignerIdentity],
        allowed_roles: &[&str],
        min_quorum: usize,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(InTotoStatement, Vec<SignerIdentity>), OathError> {
        verify_envelope_quorum(env, namespace, allowed, allowed_roles, min_quorum, now)
    }
}

fn sha256_canonical<T: Serialize>(value: &T) -> Result<String, OathError> {
    canonical_json_and_sha256(value).map(|(_, hex)| hex)
}

pub fn cmd_publish<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> i32 {
    let parsed = match FlagSet::new("publish")
        .bool_flag("json", false)
        .bool_flag("quiet", false)
        .string_flag("repo", ".")
        .string_flag("ref", "")
        .string_flag("receipt", "")
        .string_flag("binding-store", "")
        .string_flag("remote", "")
        .bool_flag("atomic-push", false)
        .string_flag("ledger-ref", "")
        .string_flag("ledger-prev", "")
        .string_flag("ledger-next", "")
        .u64_flag("trust-epoch", 0)
        .string_flag("regression-pointer", "")
        .bool_flag("allow-file-protocol", false)
        .bool_flag("github-update-refs", false)
        .string_flag("github-owner", "")
        .string_flag("github-repo", "")
        .string_flag("github-api-url", "")
        .string_flag("github-graphql-url", "")
        .string_flag("github-token-env", "GITHUB_TOKEN")
        .int_flag("github-pr", 0)
        .string_flag("assignments", "")
        .parse(args)
    {
        Ok(p) => p,
        Err(err) => {
            if err != "help" {
                let _ = writeln!(stderr, "oath: {err}");
            }
            return ExitCode::Incomplete.as_i32();
        }
    };

    let json_out = parsed.get_bool("json");
    let quiet = parsed.get_bool("quiet");
    let atomic_push = parsed.get_bool("atomic-push");
    let gh_update_refs = parsed.get_bool("github-update-refs");

    if !parsed.positional.is_empty() {
        log_diag(
            stderr,
            quiet,
            &format!("unexpected positional arguments: {:?}", parsed.positional),
        );
        let mut sum = PublishSummary::base(atomic_push);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    let trust_epoch_set = parsed.is_set("trust-epoch");
    let trust_epoch_flag = parsed.get_u64("trust-epoch");
    let receipt_path = parsed.get_string("receipt");
    let binding_store_path = parsed.get_string("binding-store");
    let repo_dir = parsed.get_string("repo");
    let ref_flag = parsed.get_string("ref");
    let remote_flag = parsed.get_string("remote");
    let ledger_ref = parsed.get_string("ledger-ref");
    let ledger_prev = parsed.get_string("ledger-prev");
    let ledger_next = parsed.get_string("ledger-next");
    let regression_ptr_path = parsed.get_string("regression-pointer");
    let allow_file_proto = parsed.get_bool("allow-file-protocol");
    let gh_owner = parsed.get_string("github-owner");
    let gh_repo = parsed.get_string("github-repo");
    let gh_api_url = parsed.get_string("github-api-url");
    let gh_graphql_url = parsed.get_string("github-graphql-url");
    let gh_token_env = parsed.get_string("github-token-env");
    let gh_pr = parsed.get_int("github-pr");
    let assignments_path = parsed.get_string("assignments");

    if receipt_path.trim().is_empty() {
        log_diag(stderr, quiet, "--receipt is required");
        let mut sum = PublishSummary::base(atomic_push);
        sum.status = GateStatus::Inconclusive;
        sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    // P0-11: Durable --binding-store is unconditionally required (never run in memory).
    if binding_store_path.trim().is_empty() {
        log_diag(
            stderr,
            quiet,
            "--binding-store is required for durable write-once binding and waiver replay protection",
        );
        let mut sum = PublishSummary::base(atomic_push);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    // P0-11: Strictly decode --receipt as a DSSEEnvelope (never accept raw unsigned AdmissionReceipt JSON).
    let raw_receipt = match read_file_bounded(receipt_path, MAX_INPUT_FILE_BYTES) {
        Ok(b) => b,
        Err(e) => {
            log_diag(stderr, quiet, &format!("read --receipt {receipt_path:?}: {e}"));
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let env: DSSEEnvelope = match decode_strict_json(&raw_receipt) {
        Ok(e) => e,
        Err(err) => {
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(stderr, quiet, &format!("receipt must be a DSSE-signed envelope: {err}"));
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    if env.payload_type != DSSE_PAYLOAD_TYPE_IN_TOTO || env.signatures.is_empty() {
        log_diag(
            stderr,
            quiet,
            &format!(
                "receipt envelope must have payloadType {DSSE_PAYLOAD_TYPE_IN_TOTO:?} and at least one signature"
            ),
        );
        let mut sum = PublishSummary::base(atomic_push);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    // Determine targetRef before opening trust anchors; never trust payload fields prior to verification.
    let mut target_ref = ref_flag.trim().to_string();
    if target_ref.is_empty() {
        target_ref = peek_receipt_target_ref(&env);
    }
    if target_ref.is_empty() {
        target_ref = DEFAULT_TARGET_REF.to_string();
    }

    // P0-11: Enforce refs/heads/* + full git check-ref-format validity on BOTH targetRef
    // and ledgerRef BEFORE loading/binding anything so invalid refs never burn a binding slot.
    if !target_ref.starts_with("refs/heads/") || !git_core::is_valid_git_ref_name(&target_ref) {
        log_diag(
            stderr,
            quiet,
            &format!("target ref {target_ref:?} must be a valid refs/heads/* branch name"),
        );
        let mut sum = PublishSummary::base(atomic_push);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        sum.target_ref = target_ref;
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    let clean_ledger_ref = ledger_ref.trim().to_string();
    let clean_ledger_prev = ledger_prev.trim().to_string();
    let clean_ledger_next = ledger_next.trim().to_string();
    if !clean_ledger_ref.is_empty() {
        if !clean_ledger_ref.starts_with("refs/heads/")
            || !git_core::is_valid_git_ref_name(&clean_ledger_ref)
        {
            log_diag(
                stderr,
                quiet,
                &format!("--ledger-ref {clean_ledger_ref:?} must be a valid refs/heads/* branch name"),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_POLICY_VIOLATION.to_string();
            sum.target_ref = target_ref;
            sum.ledger_ref = clean_ledger_ref;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
        // NEW-P2-01: Validate ledger ref semantic constraints before creating any binding or consuming waivers.
        if clean_ledger_ref == target_ref {
            log_diag(
                stderr,
                quiet,
                &format!("--ledger-ref {clean_ledger_ref:?} must be distinct from target ref {target_ref:?}"),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_POLICY_VIOLATION.to_string();
            sum.target_ref = target_ref;
            sum.ledger_ref = clean_ledger_ref;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
        if !is_lower_hex_oid(&clean_ledger_next) || is_zero_hex_oid(&clean_ledger_next) {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "--ledger-next {clean_ledger_next:?} must be a non-zero 40/64-hex commit OID when --ledger-ref is set"
                ),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_POLICY_VIOLATION.to_string();
            sum.target_ref = target_ref;
            sum.ledger_ref = clean_ledger_ref;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
        if !clean_ledger_prev.is_empty()
            && (!is_lower_hex_oid(&clean_ledger_prev) || clean_ledger_prev == clean_ledger_next)
        {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "--ledger-prev {clean_ledger_prev:?} must be a valid 40/64-hex OID distinct from --ledger-next"
                ),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_POLICY_VIOLATION.to_string();
            sum.target_ref = target_ref;
            sum.ledger_ref = clean_ledger_ref;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    } else if !clean_ledger_prev.is_empty() || !clean_ledger_next.is_empty() {
        log_diag(stderr, quiet, "--ledger-prev/--ledger-next require --ledger-ref");
        let mut sum = PublishSummary::base(atomic_push);
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        sum.target_ref = target_ref;
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    let now = chrono::Utc::now();
    let _ = default_platform;

    let session = match GitSession::open(repo_dir) {
        Ok(s) => s,
        Err(err) => {
            log_diag(stderr, quiet, &format!("open repo: {err}"));
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_INFRA_FAULT.to_string();
            sum.retryable = true;
            sum.target_ref = target_ref;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    // Resolve protected base B from the live targetRef (never from untrusted receipt JSON).
    let protected_base_oid_obj = match session.resolve_rev_cli(&target_ref) {
        Ok(oid) => oid,
        Err(err) => {
            log_diag(
                stderr,
                quiet,
                &format!("resolve protected target ref {target_ref:?}: {err}"),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_BASELINE_UNAVAILABLE.to_string();
            sum.target_ref = target_ref;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let protected_base_oid = protected_base_oid_obj.to_hex_string();

    // P0-11: Load policy, allowed_signers, and revocations strictly from protected base B.
    let (pol, _) = match load_protected_policy(
        &session,
        &protected_base_oid,
        "",
        DeploymentMode::Enforced,
    ) {
        Ok(p) => p,
        Err(err) => {
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_BASELINE_UNAVAILABLE,
            );
            log_diag(
                stderr,
                quiet,
                &format!("load protected policy from {protected_base_oid}: {err}"),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.target_ref = target_ref;
            sum.base_commit = protected_base_oid;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    let allowed_signers = match load_allowed_signers(
        Some(&session),
        &protected_base_oid,
        "",
        DeploymentMode::Enforced,
    ) {
        Ok(s) => s,
        Err(err) => {
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(
                stderr,
                quiet,
                &format!("load protected allowed_signers from {protected_base_oid}: {err}"),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.target_ref = target_ref;
            sum.base_commit = protected_base_oid;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    // P0-11: Cryptographically verify DSSE AdmissionReceipt envelope under oath-admission-v1
    // against protected base B's allowed_signers + revocations with strict role allowlist.
    let (rec, _) = match verify_admission_receipt_envelope(&env, &allowed_signers) {
        Ok(r) => r,
        Err(err) => {
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(
                stderr,
                quiet,
                &format!("verify admission receipt envelope: {err}"),
            );
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.target_ref = target_ref;
            sum.base_commit = protected_base_oid;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    let receipt_digest = match sha256_canonical(&rec) {
        Ok(d) => d,
        Err(err) => {
            let (st, rc, retry) = gate_err_details(
                &err,
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
            );
            log_diag(stderr, quiet, &format!("hash canonical receipt: {err}"));
            let mut sum = PublishSummary::base(atomic_push);
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            sum.target_ref = target_ref;
            sum.base_commit = protected_base_oid;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    let mut sum = PublishSummary {
        scope: "publish",
        mode: DeploymentMode::Enforced,
        status: GateStatus::Inconclusive,
        reason: String::new(),
        retryable: false,
        target_ref: target_ref.clone(),
        base_commit: rec.base_commit.clone(),
        candidate: rec.candidate_commit.clone(),
        receipt_digest: receipt_digest.clone(),
        binding_created: false,
        landed: false,
        atomic_push,
        remote: remote_flag.trim().to_string(),
        ledger_ref: clean_ledger_ref.clone(),
    };

    // Enforce project_id, target_ref, and active trust_epoch from protected base B's policy.
    if rec.project_id != pol.project_id {
        log_diag(
            stderr,
            quiet,
            &format!(
                "receipt project_id {:?} != protected policy project_id {:?}",
                rec.project_id, pol.project_id
            ),
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_OBSERVABLE_INPUTS_MISMATCH.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if rec.target_ref != target_ref {
        log_diag(
            stderr,
            quiet,
            &format!(
                "receipt target_ref {:?} does not match {target_ref:?}",
                rec.target_ref
            ),
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_OBSERVABLE_INPUTS_MISMATCH.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if !pol.target_ref.is_empty() && target_ref != pol.target_ref {
        log_diag(
            stderr,
            quiet,
            &format!(
                "target_ref {target_ref:?} does not match protected policy target_ref {:?}",
                pol.target_ref
            ),
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    let active_epoch = pol.trust_epoch;
    if trust_epoch_set && trust_epoch_flag != active_epoch.0 {
        log_diag(
            stderr,
            quiet,
            &format!(
                "--trust-epoch {trust_epoch_flag} does not match active policy trust_epoch {}",
                active_epoch.0
            ),
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if rec.trust_epoch != active_epoch {
        log_diag(
            stderr,
            quiet,
            &format!(
                "trust epoch mismatch (active={}, receipt={})",
                active_epoch.0, rec.trust_epoch.0
            ),
        );
        sum.status = GateStatus::Stale;
        sum.reason = REASON_ASSIGNMENT_ADVANCED.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if let Some(exp) = rec.expires_at
        && now >= exp
    {
        log_diag(stderr, quiet, "admission receipt has expired");
        sum.status = GateStatus::Failed;
        sum.reason = REASON_WAIVER_EXPIRED.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    // Recompute live AuthoritativeView from protected base B (and optional verified regression pointer).
    let mut live_view = AuthoritativeView {
        mode: "git_only".to_string(),
        base_commit: protected_base_oid.clone(),
        ..AuthoritativeView::default()
    };
    if !regression_ptr_path.trim().is_empty() {
        let ptr_env = match load_dsse_envelope_file(regression_ptr_path) {
            Ok(e) => e,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(stderr, quiet, &format!("load --regression-pointer: {err}"));
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        let verifier = EvidenceEnvelopeVerifier;
        let bound = match verify_and_bind_regression_pointer_for_policy(
            Some(&ptr_env),
            &verifier,
            &allowed_signers,
            &live_view,
            Some(&pol),
            Some(now),
        ) {
            Ok(b) => b,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                );
                log_diag(stderr, quiet, &format!("verify --regression-pointer: {err}"));
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        live_view = bound.view;
    } else {
        match compute_authoritative_view_digest(&live_view) {
            Ok(vd) => live_view.view_digest = vd,
            Err(err) => {
                log_diag(
                    stderr,
                    quiet,
                    &format!("compute authoritative view digest: {err}"),
                );
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_INFRA_FAULT.to_string();
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
        }
    }

    // Verify live head B, live ViewDigest, candidate tree, and exact sole parent [B] BEFORE binding.
    if protected_base_oid != rec.base_commit {
        log_diag(
            stderr,
            quiet,
            &format!(
                "target ref head {protected_base_oid} advanced past receipt base {}",
                rec.base_commit
            ),
        );
        sum.status = GateStatus::Stale;
        sum.reason = REASON_HEAD_ADVANCED.to_string();
        sum.retryable = true;
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if live_view.view_digest.is_empty() || rec.view.view_digest != live_view.view_digest {
        log_diag(
            stderr,
            quiet,
            &format!(
                "live authoritative view_digest {} != receipt view_digest {}",
                live_view.view_digest, rec.view.view_digest
            ),
        );
        sum.status = GateStatus::Stale;
        sum.reason = REASON_ASSIGNMENT_ADVANCED.to_string();
        sum.retryable = true;
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    let cand_oid_obj = match Oid::from_hex(&rec.candidate_commit) {
        Ok(o) => o,
        Err(err) => {
            let oerr = OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("invalid candidate OID {:?}: {err}", rec.candidate_commit),
                false,
            );
            let (st, rc, retry) =
                gate_err_details(&oerr, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            log_diag(stderr, quiet, &format!("read candidate commit tree: {err}"));
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let cand_snap = match session.open_commit(cand_oid_obj) {
        Ok(s) => s,
        Err(err) => {
            let oerr = git_err_to_oath(err);
            let (st, rc, retry) =
                gate_err_details(&oerr, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            log_diag(stderr, quiet, &format!("read candidate commit tree: {oerr}"));
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };
    let actual_tree = cand_snap.tree_oid.to_hex_string();
    if actual_tree != rec.candidate_tree {
        log_diag(
            stderr,
            quiet,
            &format!(
                "candidate commit tree {actual_tree} != receipt candidate_tree {}",
                rec.candidate_tree
            ),
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_OBSERVABLE_INPUTS_MISMATCH.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    if !is_zero_hex_oid(&rec.base_commit) {
        let parents = match session.commit_parents(cand_oid_obj) {
            Ok(p) => p,
            Err(err) => {
                let oerr = git_err_to_oath(err);
                let (st, rc, retry) =
                    gate_err_details(&oerr, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(
                    stderr,
                    quiet,
                    &format!("read candidate commit parents: {oerr}"),
                );
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
        let parent_hexes: Vec<String> = parents.iter().map(|p| p.to_hex_string()).collect();
        if parent_hexes.len() != 1 || parent_hexes[0] != rec.base_commit {
            log_diag(
                stderr,
                quiet,
                &format!(
                    "candidate {} must have exact sole parent {}, got {parent_hexes:?}",
                    rec.candidate_commit, rec.base_commit
                ),
            );
            sum.status = GateStatus::PolicyViolation;
            sum.reason = REASON_SPEC_MISMATCH.to_string();
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    }

    if atomic_push && gh_update_refs {
        log_diag(
            stderr,
            quiet,
            "cannot combine --atomic-push and --github-update-refs",
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if atomic_push && (sum.remote.is_empty() || sum.remote.starts_with('-')) {
        log_diag(
            stderr,
            quiet,
            "--atomic-push requires a valid non-empty --remote",
        );
        sum.status = GateStatus::Inconclusive;
        sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if gh_update_refs && (gh_owner.trim().is_empty() || gh_repo.trim().is_empty()) {
        log_diag(
            stderr,
            quiet,
            "--github-update-refs requires --github-owner and --github-repo",
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    // R42: Optional live review-assignment re-verification BEFORE binding or publishing.
    if !assignments_path.trim().is_empty() && gh_pr > 0 {
        log_diag(
            stderr,
            quiet,
            "cannot combine --assignments and --github-pr (P2-2)",
        );
        sum.status = GateStatus::PolicyViolation;
        sum.reason = REASON_POLICY_VIOLATION.to_string();
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }
    if !assignments_path.trim().is_empty() || gh_pr > 0 {
        let live_snap: AssignmentSnapshot = if !assignments_path.trim().is_empty() {
            match load_assignments(assignments_path) {
                Ok((s, _)) => s,
                Err(err) => {
                    let (st, rc, retry) = gate_err_details(
                        &err,
                        GateStatus::Inconclusive,
                        REASON_ASSIGNMENT_MISSING,
                    );
                    log_diag(
                        stderr,
                        quiet,
                        &format!("re-verify --assignments {assignments_path:?}: {err}"),
                    );
                    sum.status = st;
                    sum.reason = rc;
                    sum.retryable = retry;
                    return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
                }
            }
        } else {
            let mut gh_client = GitHubClient::new(gh_owner.trim(), gh_repo.trim())
                .with_token(std::env::var(gh_token_env.trim()).unwrap_or_default());
            if !gh_api_url.trim().is_empty() {
                gh_client = gh_client.with_base_url(gh_api_url.trim());
            }
            let opts = TransitionAssignmentOptions {
                project_id: rec.project_id.clone(),
                parent_spec_digest: rec.expected_spec_digest.clone(),
            };
            let (fetched, fetch_err) = gh_client.fetch_pull_request_assignments_for_transition(
                gh_pr as u64,
                &target_ref,
                &rec.base_commit,
                &rec.candidate_commit,
                &allowed_signers,
                &opts,
            );
            if let Some(err) = fetch_err {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::Inconclusive,
                    REASON_ASSIGNMENT_MISSING,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("re-verify GitHub PR #{gh_pr} assignments: {err}"),
                );
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
            fetched
        };

        let live_digest = sha256_canonical(&live_snap);
        let rec_snap_digest = sha256_canonical(&rec.assignment_snapshot);
        let (Ok(ld), Ok(rd)) = (live_digest, rec_snap_digest) else {
            log_diag(
                stderr,
                quiet,
                "canonicalize assignment snapshot for R42 comparison failed",
            );
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_INFRA_FAULT.to_string();
            sum.retryable = true;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        };
        if !live_snap.authoritative_lookup || ld != rd {
            log_diag(
                stderr,
                quiet,
                "live assignment snapshot changed since admission receipt (R42)",
            );
            sum.status = GateStatus::Stale;
            sum.reason = REASON_ASSIGNMENT_ADVANCED.to_string();
            sum.retryable = true;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    }

    let store = match BindingStore::open(binding_store_path) {
        Ok(s) => s,
        Err(err) => {
            log_diag(
                stderr,
                quiet,
                &format!("open binding store {binding_store_path:?}: {err}"),
            );
            sum.status = GateStatus::Inconclusive;
            sum.reason = REASON_INFRA_FAULT.to_string();
            sum.retryable = true;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    };

    // Phase 1 of unified 2-phase one-use waiver lifecycle (R47, R50, P1-12).
    let key = ReceiptBindingKey {
        project_id: rec.project_id.clone(),
        target_ref: target_ref.clone(),
        base_commit: rec.base_commit.clone(),
        candidate_commit: rec.candidate_commit.clone(),
    };
    let waiver_refs: &[String] = rec.waiver_refs.as_deref().unwrap_or(&[]);
    let (_, created) =
        match store.reserve_binding_and_waivers(&key, &rec, &receipt_digest, waiver_refs) {
            Ok(res) => res,
            Err(err) => {
                let (st, rc, retry) = gate_err_details(
                    &err,
                    GateStatus::PolicyViolation,
                    REASON_RECEIPT_ALREADY_BOUND,
                );
                log_diag(
                    stderr,
                    quiet,
                    &format!("reserve binding and waivers: {err}"),
                );
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
        };
    sum.binding_created = created;

    if gh_update_refs {
        let mut gh_client = GitHubClient::new(gh_owner.trim(), gh_repo.trim())
            .with_token(std::env::var(gh_token_env.trim()).unwrap_or_default());
        if !gh_api_url.trim().is_empty() {
            gh_client = gh_client.with_base_url(gh_api_url.trim());
        }
        if !gh_graphql_url.trim().is_empty() {
            gh_client.graphql_url = gh_graphql_url.trim().to_string();
        }
        let upd_res = gh_client.publish_update_refs(&UpdateRefsRequest {
            repository_node_id: String::new(),
            target_ref: target_ref.clone(),
            base_oid: rec.base_commit.clone(),
            cand_oid: rec.candidate_commit.clone(),
            ledger_ref: clean_ledger_ref.clone(),
            ledger_prev_oid: clean_ledger_prev.clone(),
            ledger_next_oid: clean_ledger_next.clone(),
            client_mutation_id: String::new(),
        });
        match upd_res {
            Ok(res) if res.verified_exact => {}
            Ok(_) => {
                log_diag(stderr, quiet, "github updateRefs did not verify exact OID");
                sum.status = GateStatus::Inconclusive;
                sum.reason = REASON_INFRA_FAULT.to_string();
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
            Err(err) => {
                let (st, rc, retry) =
                    gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                log_diag(stderr, quiet, &format!("github updateRefs failed: {err}"));
                sum.status = st;
                sum.reason = rc;
                sum.retryable = retry;
                return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
            }
        }
    } else if atomic_push {
        let pusher = AtomicPushPublisher::new(
            session.repo_root(),
            is_local_git_remote(
                &session.identity().canonical_git_dir,
                &sum.remote,
                allow_file_proto,
            ),
        );
        if let Err(err) = pusher.push_atomic(&AtomicPushRequest {
            remote: sum.remote.clone(),
            target_ref: target_ref.clone(),
            base_oid: rec.base_commit.clone(),
            cand_oid: rec.candidate_commit.clone(),
            ledger_ref: clean_ledger_ref.clone(),
            ledger_prev_oid: clean_ledger_prev.clone(),
            ledger_next_oid: clean_ledger_next.clone(),
        }) {
            // Leave in-flight reservation intact on ambiguous push failure until reconciliation
            // proves remote state (preventing concurrent waiver replay across processes).
            let (st, rc, retry) =
                gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            log_diag(stderr, quiet, &format!("atomic push failed: {err}"));
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    } else {
        let expected_old = if is_zero_hex_oid(&rec.base_commit) {
            None
        } else {
            Some(protected_base_oid_obj)
        };
        if let Err(err) = session.conditional_update_ref(&target_ref, cand_oid_obj, expected_old) {
            let oerr = git_err_to_oath(err);
            if let Ok(post_head_oid) = session.resolve_rev_cli(&target_ref) {
                let post_head = post_head_oid.to_hex_string();
                if post_head == rec.candidate_commit {
                    if let Err(c_err) =
                        store.commit_waivers_consumed(&key, &receipt_digest, waiver_refs)
                    {
                        log_diag(
                            stderr,
                            quiet,
                            &format!(
                                "transition landed but failed to persist waiver consumption: {c_err}"
                            ),
                        );
                        sum.status = GateStatus::Inconclusive;
                        sum.reason = REASON_INFRA_FAULT.to_string();
                        sum.landed = true;
                        sum.retryable = true;
                        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
                    }
                    sum.status = GateStatus::Landed;
                    sum.reason = REASON_OK.to_string();
                    sum.landed = true;
                    return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
                }
                if post_head == rec.base_commit {
                    // Proven NOT landed (ref remained at base B): safe to release in-flight reservation.
                    let _ = store.release_waiver_reservations(&key, &receipt_digest, waiver_refs);
                    let (st, rc, retry) =
                        gate_err_details(&oerr, GateStatus::Inconclusive, REASON_INFRA_FAULT);
                    log_diag(
                        stderr,
                        quiet,
                        &format!("conditional ref update failed while ref remained at base: {oerr}"),
                    );
                    sum.status = st;
                    sum.reason = rc;
                    sum.retryable = retry;
                    return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
                }
                if let Ok(is_anc) = session.is_ancestor(cand_oid_obj, post_head_oid) {
                    if is_anc {
                        if let Err(c_err) =
                            store.commit_waivers_consumed(&key, &receipt_digest, waiver_refs)
                        {
                            log_diag(
                                stderr,
                                quiet,
                                &format!(
                                    "transition landed (ancestor of head) but failed to persist waiver consumption: {c_err}"
                                ),
                            );
                            sum.status = GateStatus::Inconclusive;
                            sum.reason = REASON_INFRA_FAULT.to_string();
                            sum.landed = true;
                            sum.retryable = true;
                            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
                        }
                        sum.status = GateStatus::Landed;
                        sum.reason = REASON_OK.to_string();
                        sum.landed = true;
                        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
                    }
                    // Proven NOT landed on local ref (moved to unrelated commit): release reservation cleanly (P1-3).
                    let _ = store.release_waiver_reservations(&key, &receipt_digest, waiver_refs);
                    sum.status = GateStatus::Stale;
                    sum.reason = REASON_HEAD_ADVANCED.to_string();
                    sum.retryable = true;
                    log_diag(
                        stderr,
                        quiet,
                        "target ref moved during conditional update; run crash reconciliation",
                    );
                    return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
                }
                // is_ancestor error: ambiguous — preserve in-flight waiver reservation until reconciliation!
            }
            let (st, rc, retry) =
                gate_err_details(&oerr, GateStatus::Inconclusive, REASON_INFRA_FAULT);
            log_diag(
                stderr,
                quiet,
                &format!("conditional ref update outcome ambiguous; run crash reconciliation: {oerr}"),
            );
            sum.status = st;
            sum.reason = rc;
            sum.retryable = retry;
            return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
        }
    }

    // Phase 2a: Durably commit reserved waivers as consumed strictly after confirmed publication (R47).
    if let Err(err) = store.commit_waivers_consumed(&key, &receipt_digest, waiver_refs) {
        let (st, rc, retry) = gate_err_details(&err, GateStatus::Inconclusive, REASON_INFRA_FAULT);
        log_diag(
            stderr,
            quiet,
            &format!("commit consumed waivers after publish: {err}"),
        );
        sum.status = st;
        sum.reason = rc;
        sum.retryable = retry;
        return emit_publish_result(json_out, quiet, stdout, stderr, &sum);
    }

    sum.status = GateStatus::Landed;
    sum.reason = REASON_OK.to_string();
    sum.landed = true;
    emit_publish_result(json_out, quiet, stdout, stderr, &sum)
}

/// Extracts only `target_ref` from an unverified envelope payload so `oath publish`
/// can locate the protected target branch when `--ref` is omitted.
/// No field extracted here is trusted until signature verification succeeds against `B`.
fn peek_receipt_target_ref(env: &DSSEEnvelope) -> String {
    if env.payload.is_empty() {
        return String::new();
    }
    let Ok(payload_bytes) = base64::engine::general_purpose::STANDARD.decode(&env.payload) else {
        return String::new();
    };
    #[derive(Deserialize)]
    struct PeekStmt {
        #[serde(default)]
        predicate: PeekPred,
    }
    #[derive(Default, Deserialize)]
    struct PeekPred {
        #[serde(default)]
        target_ref: String,
    }
    let Ok(stmt) = serde_json::from_slice::<PeekStmt>(&payload_bytes) else {
        return String::new();
    };
    stmt.predicate.target_ref.trim().to_string()
}

fn is_local_git_remote(git_dir: &Path, remote: &str, allow_file_proto: bool) -> bool {
    if allow_file_proto || remote.starts_with("file://") {
        return true;
    }
    if remote.contains("://") {
        return false;
    }
    if Path::new(remote).exists() {
        return true;
    }
    // P1-12: Resolve named Git remotes via hardened `git remote get-url`.
    if let Some(remote_url) = resolve_git_remote_url(git_dir, remote) {
        if remote_url.starts_with("file://") {
            return true;
        }
        if !remote_url.contains("://") && Path::new(&remote_url).exists() {
            return true;
        }
    }
    false
}

fn resolve_git_remote_url(git_dir: &Path, remote: &str) -> Option<String> {
    if remote.is_empty()
        || remote.starts_with('-')
        || remote.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r'))
    {
        return None;
    }
    let out = run_hardened_git(git_dir, None, false, &["remote", "get-url", "--", remote]).ok()?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if url.is_empty() {
        None
    } else {
        Some(url)
    }
}

fn emit_publish_result<W1: Write, W2: Write>(
    json_out: bool,
    quiet: bool,
    stdout: &mut W1,
    stderr: &mut W2,
    sum: &PublishSummary,
) -> i32 {
    if json_out {
        let mut s = sum.clone();
        s.reason = safe_reason_code(&s.reason).to_string();
        if let Err(err) = emit_json(stdout, &s) {
            log_diag(stderr, quiet, &format!("encode JSON output: {err}"));
            return ExitCode::Incomplete.as_i32();
        }
    } else if !quiet {
        let mut line = format!(
            "publish: status={} reason={} target={} landed={}",
            sum.status, sum.reason, sum.target_ref, sum.landed
        );
        if sum.receipt_digest.len() >= 12 {
            line.push_str(&format!(" receipt={}", short_hex(&sum.receipt_digest, 12)));
        }
        let _ = writeln!(stdout, "{line}");
    }
    sum.status.exit_code().as_i32()
}
