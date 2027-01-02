//! R29 SMT UNSAT proof replay verification, independent pure-Rust SMT-LIB 2.7
//! concrete-model SAT evaluator, and bounded verification enforcement.

pub mod sexp;

pub use sexp::{big_int_val, bool_val, int_val, Value, ValueKind};

use oath_core::jcs::sha256_hex;
use oath_core::{
    Counter, DomainVerdict, GateStatus, OathError, REASON_ASSURANCE_DOWNGRADE,
    REASON_INCOMPLETE_EXECUTION, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK,
    REASON_ORACLE_NOT_QUALIFIED, REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED,
};
use serde::{Deserialize, Serialize};
use sexp::{canonicalize_model, parse_smt_lib_expr, EvalContext};
use std::collections::{BTreeMap, BTreeSet};

// Supported SMT solvers, proof formats, and independent proof checkers.
pub const SOLVER_CVC5: &str = "cvc5";
pub const SOLVER_VERIT: &str = "veriT";
pub const SOLVER_Z3: &str = "z3";
pub const SOLVER_VERUS: &str = "verus";
pub const SOLVER_BITWUZLA: &str = "bitwuzla";

pub const PROOF_FORMAT_ALETHE: &str = "alethe";
pub const PROOF_FORMAT_CPC: &str = "cpc";
pub const PROOF_FORMAT_NONE: &str = "none";

pub const CHECKER_CARCARA: &str = "carcara";
pub const CHECKER_ETHOS: &str = "ethos";

/// Verus-specific transitive broadcasts and unproved assumptions (R29).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerusAudit {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broadcast_lemmas: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_bodies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admits: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_external_bodies: Vec<String>,
}

/// Sorted Verus audit findings and unapproved assumptions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerusSummary {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broadcast_lemmas: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_bodies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admits: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unapproved_external_bodies: Vec<String>,
    pub blocked: bool,
}

/// Binds exact formula/query/proof/solver/checker/transcript digests and checker
/// outputs for R29 UNSAT verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UNSATProofEvidence {
    pub solver: String,
    pub solver_status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub solver_version: String,
    pub solver_digest: String,
    #[serde(default)]
    pub safe_mode_only: bool,
    pub proof_format: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proof_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proof_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checker: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checker_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checker_digest: String,
    #[serde(default)]
    pub checker_exit_code: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checker_output: String,
    #[serde(default)]
    pub hole_count: i64,
    #[serde(default)]
    pub trust_step_count: i64,
    #[serde(default)]
    pub allow_trust_steps: bool,
    #[serde(default)]
    pub qualified_independent_proof_path: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub original_formula_bytes: Vec<u8>,
    pub original_formula_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconstructed_formula_bytes: Vec<u8>,
    pub reconstructed_formula_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_bytes: Vec<u8>,
    pub query_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transcript_bytes: Vec<u8>,
    pub transcript_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verus: Option<VerusAudit>,
}

/// Replay classification and verdict returned by [`verify_unsat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SMTResult {
    pub replay_status: String, // "replayed" or "unreplayed"
    pub domain_verdict: DomainVerdict,
    pub reason_code: String,
    pub solver: String,
    pub proof_format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub checker: String,
    pub hole_count: i64,
    pub trust_step_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verus_summary: Option<VerusSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Result of independent concrete-model SAT evaluation.
/// `substitutes_for_unsat` is always `false` per R29.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SATResult {
    pub replay_status: String,
    pub domain_verdict: DomainVerdict,
    pub reason_code: String,
    pub premises_checked: usize,
    pub formula_result: bool,
    pub substitutes_for_unsat: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unbound_vars: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_premises: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Exact metadata for a bounded model/solver check (R29).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedEvidence {
    pub scope: String,
    pub unwind_bound: Counter,
    pub actual_bound: Counter,
    pub seed: String,
    pub resource_limits: String,
    pub platform: String,
    pub image_digest: String,
    pub solver_status: String,
    #[serde(default)]
    pub proof_rejected: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub complete: bool,
}

/// Validates UNSAT proof evidence under strict R29 rules.
///
/// Returns the structured [`SMTResult`] alongside an optional [`OathError`] when
/// verification rejects the evidence.
pub fn verify_unsat(ev: &UNSATProofEvidence) -> (SMTResult, Option<OathError>) {
    let mut solver = ev.solver.trim().to_ascii_lowercase();
    if solver == "verit" {
        solver = SOLVER_VERIT.to_string();
    }
    let format = ev.proof_format.trim().to_ascii_lowercase();
    let checker = ev.checker.trim().to_ascii_lowercase();
    let status = ev.solver_status.trim().to_ascii_lowercase();

    let mut res = SMTResult {
        replay_status: "unreplayed".to_string(),
        domain_verdict: DomainVerdict::Fail,
        reason_code: REASON_POLICY_VIOLATION.to_string(),
        solver: solver.clone(),
        proof_format: format.clone(),
        checker: checker.clone(),
        hole_count: ev.hole_count,
        trust_step_count: ev.trust_step_count,
        verus_summary: None,
        errors: Vec::new(),
    };

    macro_rules! fail {
        ($status:expr, $reason:expr, $msg:expr) => {{
            let msg: String = $msg.into();
            res.errors.push(msg.clone());
            return (res, Some(OathError::gate($status, $reason, msg, false)));
        }};
    }

    // 1. Validate mandatory SHA-256 bindings and optional raw byte integrity.
    let bindings = [
        (
            "original_formula_digest",
            ev.original_formula_digest.as_str(),
            ev.original_formula_bytes.as_slice(),
            true,
        ),
        (
            "reconstructed_formula_digest",
            ev.reconstructed_formula_digest.as_str(),
            ev.reconstructed_formula_bytes.as_slice(),
            true,
        ),
        (
            "query_digest",
            ev.query_digest.as_str(),
            ev.query_bytes.as_slice(),
            true,
        ),
        ("solver_digest", ev.solver_digest.as_str(), &[], true),
        (
            "transcript_digest",
            ev.transcript_digest.as_str(),
            ev.transcript_bytes.as_slice(),
            true,
        ),
    ];
    for (name, digest, bytes, req) in bindings {
        if let Err(err) = verify_digest_binding(name, digest, bytes, req) {
            fail!(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                err
            );
        }
    }
    if (!ev.proof_digest.is_empty() || !ev.proof_bytes.is_empty())
        && let Err(err) =
            verify_digest_binding("proof_digest", &ev.proof_digest, &ev.proof_bytes, true)
    {
        fail!(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            err
        );
    }
    if !ev.checker_digest.is_empty()
        && let Err(err) = verify_digest_binding("checker_digest", &ev.checker_digest, &[], true)
    {
        fail!(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            err
        );
    }

    // 2. Audit Verus transitive broadcasts & assumptions whenever present.
    if ev.verus.is_some() || solver == SOLVER_VERUS {
        let default_va = VerusAudit::default();
        let va = ev.verus.as_ref().unwrap_or(&default_va);
        let summary = audit_verus(va);
        let blocked = summary.blocked;
        let msg = if blocked {
            Some(format!(
                "verus audit blocked: unapproved assumes={:?} admits={:?} external_bodies={:?}",
                summary.assumes, summary.admits, summary.unapproved_external_bodies
            ))
        } else {
            None
        };
        res.verus_summary = Some(summary);
        if let Some(m) = msg {
            fail!(GateStatus::PolicyViolation, REASON_POLICY_VIOLATION, m);
        }
    }

    // 3. Reject --safe-mode offered as a substitute for proof completeness.
    if ev.safe_mode_only {
        fail!(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "--safe-mode does not substitute for complete independent proof replay"
        );
    }

    // 4. Verify solver returned UNSAT.
    match status.as_str() {
        "unsat" => {}
        "timeout" => {
            res.domain_verdict = DomainVerdict::Timeout;
            res.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
            fail!(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "solver timed out; cannot accept UNSAT proof"
            );
        }
        "unknown" => {
            res.domain_verdict = DomainVerdict::Unknown;
            res.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
            fail!(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                "solver returned unknown; cannot accept UNSAT proof"
            );
        }
        _ => {
            fail!(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_FAILED,
                format!("solver status {:?} is not unsat", ev.solver_status)
            );
        }
    }

    // 5. Reject wrong solver names (allowlist).
    if !matches!(
        solver.as_str(),
        SOLVER_CVC5 | SOLVER_VERIT | SOLVER_Z3 | SOLVER_VERUS | SOLVER_BITWUZLA
    ) {
        fail!(
            GateStatus::PolicyViolation,
            REASON_ORACLE_NOT_QUALIFIED,
            format!("unsupported SMT solver {:?}", ev.solver)
        );
    }

    // 6. Z3 / Verus / Bitwuzla are NEVER promoted to "replayed" by an unauthenticated boolean flag.
    if matches!(
        solver.as_str(),
        SOLVER_Z3 | SOLVER_VERUS | SOLVER_BITWUZLA
    ) {
        if (format == PROOF_FORMAT_CPC && checker == CHECKER_CARCARA)
            || (format == PROOF_FORMAT_ALETHE && checker == CHECKER_ETHOS)
        {
            fail!(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("mismatched proof checker {checker:?} for proof format {format:?}")
            );
        }
        if ev.checker_exit_code != 0 {
            fail!(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_FAILED,
                format!(
                    "proof checker {:?} exited with status {}",
                    ev.checker, ev.checker_exit_code
                )
            );
        }
        if ev.hole_count < 0 {
            fail!(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "hole_count must be non-negative"
            );
        }
        if ev.hole_count > 0 {
            fail!(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "proof contains {} hole(s); strict zero-hole proof required",
                    ev.hole_count
                )
            );
        }
        if ev.trust_step_count < 0 {
            fail!(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "trust_step_count must be non-negative"
            );
        }
        if ev.trust_step_count > 0 && !ev.allow_trust_steps {
            fail!(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "proof contains {} trust step(s); unpermitted under strict completeness",
                    ev.trust_step_count
                )
            );
        }
        if !checker.is_empty() || !ev.checker_output.trim().is_empty() || !ev.checker_digest.is_empty()
        {
            match checker.as_str() {
                CHECKER_CARCARA => {
                    if !is_carcara_strict_valid(&ev.checker_output) {
                        fail!(
                            GateStatus::PolicyViolation,
                            REASON_POLICY_VIOLATION,
                            format!(
                                "carcara did not confirm strict hole-free completeness (output={:?})",
                                ev.checker_output
                            )
                        );
                    }
                }
                CHECKER_ETHOS => {
                    if !is_ethos_correct(&ev.checker_output) {
                        fail!(
                            GateStatus::PolicyViolation,
                            REASON_POLICY_VIOLATION,
                            format!(
                                "ethos output must be exact single-line \"correct\" (rejected output={:?}, exit={})",
                                ev.checker_output, ev.checker_exit_code
                            )
                        );
                    }
                }
                _ => {
                    if !ev.checker_output.trim().is_empty() || !checker.is_empty() {
                        fail!(
                            GateStatus::PolicyViolation,
                            REASON_POLICY_VIOLATION,
                            format!(
                                "unsupported or missing proof checker {:?} for supplied checker output",
                                ev.checker
                            )
                        );
                    }
                }
            }
        }
        if ev.qualified_independent_proof_path {
            fail!(
                GateStatus::PolicyViolation,
                REASON_ORACLE_NOT_QUALIFIED,
                format!(
                    "solver {:?} cannot earn replayed status via unauthenticated qualified_independent_proof_path flag",
                    ev.solver
                )
            );
        }
        res.replay_status = "unreplayed".to_string();
        res.domain_verdict = DomainVerdict::Pass;
        res.reason_code = REASON_OK.to_string();
        return (res, None);
    }

    // 7. Strict proof format + checker pairing allowlist for replayed proofs.
    match format.as_str() {
        PROOF_FORMAT_ALETHE => {
            if checker != CHECKER_CARCARA {
                fail!(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "alethe proof requires checker {:?}, got {:?}",
                        CHECKER_CARCARA, ev.checker
                    )
                );
            }
            if solver != SOLVER_CVC5 && solver != SOLVER_VERIT {
                fail!(
                    GateStatus::PolicyViolation,
                    REASON_ORACLE_NOT_QUALIFIED,
                    format!("solver {:?} is not qualified for alethe proof replay", ev.solver)
                );
            }
            if let Err(err) = verify_common_proof_inputs(ev) {
                res.errors.push(err.to_string());
                return (res, Some(err));
            }
            if !is_carcara_strict_valid(&ev.checker_output) {
                fail!(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "carcara did not confirm strict hole-free completeness (output={:?})",
                        ev.checker_output
                    )
                );
            }
        }
        PROOF_FORMAT_CPC => {
            if checker != CHECKER_ETHOS {
                fail!(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "cpc proof requires checker {:?}, got {:?}",
                        CHECKER_ETHOS, ev.checker
                    )
                );
            }
            if solver != SOLVER_CVC5 {
                fail!(
                    GateStatus::PolicyViolation,
                    REASON_ORACLE_NOT_QUALIFIED,
                    format!("solver {:?} is not qualified for cpc proof replay", ev.solver)
                );
            }
            if let Err(err) = verify_common_proof_inputs(ev) {
                res.errors.push(err.to_string());
                return (res, Some(err));
            }
            if !is_ethos_correct(&ev.checker_output) {
                fail!(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "ethos output must be exact single-line \"correct\" (rejected output={:?}, exit={})",
                        ev.checker_output, ev.checker_exit_code
                    )
                );
            }
        }
        _ => {
            fail!(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "unsupported or missing proof format {:?} for independent replay",
                    ev.proof_format
                )
            );
        }
    }

    // Only complete zero-hole, zero-trust-step UNSAT proofs earn "replayed" (R29).
    if ev.trust_step_count > 0 {
        res.replay_status = "unreplayed".to_string();
    } else {
        res.replay_status = "replayed".to_string();
    }
    res.domain_verdict = DomainVerdict::Pass;
    res.reason_code = REASON_OK.to_string();
    (res, None)
}

/// Independently parses and evaluates an SMT-LIB 2.7 formula and all premises
/// concretely under `model`.
///
/// Strictly rejects `solver_status == "unknown"` (even when `get-model` returns
/// a candidate model) per SMT-LIB 2.7 and R29.
pub fn evaluate_sat_model(
    formula: &str,
    model: &BTreeMap<String, Value>,
    premises: &[String],
    solver_status: &str,
) -> (SATResult, Option<OathError>) {
    let status = solver_status.trim().to_ascii_lowercase();
    let mut res = SATResult {
        replay_status: "unreplayed".to_string(),
        domain_verdict: DomainVerdict::Fail,
        reason_code: REASON_POLICY_VIOLATION.to_string(),
        premises_checked: 0,
        formula_result: false,
        substitutes_for_unsat: false,
        unbound_vars: Vec::new(),
        failed_premises: Vec::new(),
        errors: Vec::new(),
    };

    if status == "unknown" {
        res.domain_verdict = DomainVerdict::Unknown;
        res.reason_code = REASON_INCOMPLETE_EXECUTION.to_string();
        let msg = "rejecting solver status \"unknown\" with get-model per SMT-LIB 2.7 (R29)";
        res.errors.push(msg.to_string());
        return (
            res,
            Some(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                msg,
                false,
            )),
        );
    }
    if status != "sat" {
        let msg = format!(
            "SAT concrete-model evaluation requires solver status \"sat\", got {solver_status:?}"
        );
        res.errors.push(msg.clone());
        return (
            res,
            Some(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_REQUIRED_CASE_FAILED,
                msg,
                false,
            )),
        );
    }
    if formula.trim().is_empty() {
        let msg = "formula must not be empty";
        res.errors.push(msg.to_string());
        return (
            res,
            Some(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )),
        );
    }
    let canon_model = match canonicalize_model(model) {
        Ok(m) => m,
        Err(err) => {
            let msg = format!("invalid model: {err}");
            res.errors.push(msg.clone());
            return (
                res,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    msg,
                    false,
                )),
            );
        }
    };

    let mut ec = EvalContext::new(canon_model);

    // Evaluate every premise concretely.
    for (i, prem) in premises.iter().enumerate() {
        let expr = match parse_smt_lib_expr(prem) {
            Ok(e) => e,
            Err(err) => {
                let msg = format!("premise[{i}] parse error: {err}");
                res.errors.push(msg.clone());
                res.unbound_vars = ec.unbound_list();
                return (
                    res,
                    Some(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        msg,
                        false,
                    )),
                );
            }
        };
        let ok = match ec.eval_bool(&expr) {
            Ok(v) => v,
            Err(err) => {
                let msg = format!("premise[{i}] evaluation error: {err}");
                res.errors.push(msg.clone());
                res.unbound_vars = ec.unbound_list();
                return (
                    res,
                    Some(OathError::gate(
                        GateStatus::Failed,
                        REASON_REQUIRED_CASE_FAILED,
                        msg,
                        false,
                    )),
                );
            }
        };
        res.premises_checked += 1;
        if !ok {
            res.failed_premises.push(i);
            res.errors
                .push(format!("premise[{i}] evaluated to false under model"));
        }
    }

    // Evaluate target formula concretely.
    let target_expr = match parse_smt_lib_expr(formula) {
        Ok(e) => e,
        Err(err) => {
            let msg = format!("formula parse error: {err}");
            res.errors.push(msg.clone());
            res.unbound_vars = ec.unbound_list();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    msg,
                    false,
                )),
            );
        }
    };
    let formula_ok = match ec.eval_bool(&target_expr) {
        Ok(v) => v,
        Err(err) => {
            let msg = format!("formula evaluation error: {err}");
            res.errors.push(msg.clone());
            res.unbound_vars = ec.unbound_list();
            return (
                res,
                Some(OathError::gate(
                    GateStatus::Failed,
                    REASON_REQUIRED_CASE_FAILED,
                    msg,
                    false,
                )),
            );
        }
    };

    res.unbound_vars = ec.unbound_list();
    res.formula_result = formula_ok;

    if !res.unbound_vars.is_empty() {
        let msg = format!("model missing unbound variables: {:?}", res.unbound_vars);
        res.errors.push(msg.clone());
        return (
            res,
            Some(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_FAILED,
                msg,
                false,
            )),
        );
    }
    if !res.failed_premises.is_empty() {
        let msg = format!("model falsified premises: {:?}", res.failed_premises);
        return (
            res,
            Some(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_FAILED,
                msg,
                false,
            )),
        );
    }
    if !formula_ok {
        let msg = "formula evaluated to false under concrete model";
        res.errors.push(msg.to_string());
        return (
            res,
            Some(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_FAILED,
                msg,
                false,
            )),
        );
    }

    res.replay_status = "replayed".to_string();
    res.domain_verdict = DomainVerdict::Pass;
    res.reason_code = REASON_OK.to_string();
    (res, None)
}

/// Verifies bounded-check scope, provenance metadata, completion, and bound
/// sufficiency (R29).
pub fn verify_bounded(ev: &BoundedEvidence, min_required_bound: Counter) -> Result<(), OathError> {
    if ev.scope.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "bounded verification scope is required",
            false,
        ));
    }
    if ev.seed.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "bounded verification seed is required",
            false,
        ));
    }
    if ev.resource_limits.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "bounded verification resource_limits is required",
            false,
        ));
    }
    if ev.platform.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "bounded verification platform is required",
            false,
        ));
    }
    if !is_lower_hex_64(&ev.image_digest) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "bounded verification image_digest must be a 64-hex sha256 digest",
            false,
        ));
    }
    if ev.timed_out {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            "bounded verification timed out",
            false,
        ));
    }
    if ev.proof_rejected {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_REQUIRED_CASE_FAILED,
            "bounded verification proof was rejected",
            false,
        ));
    }
    if !ev.complete {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            "bounded verification did not complete",
            false,
        ));
    }

    let status = ev.solver_status.trim().to_ascii_lowercase();
    match status.as_str() {
        "unsat" | "pass" | "verified" => {}
        "unknown" | "timeout" => {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INCOMPLETE_EXECUTION,
                format!("bounded verification returned {:?}", ev.solver_status),
                false,
            ));
        }
        _ => {
            return Err(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_FAILED,
                format!("bounded verification status {:?} rejected", ev.solver_status),
                false,
            ));
        }
    }

    if min_required_bound.0 == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "min_required_bound must be > 0",
            false,
        ));
    }
    if ev.actual_bound.0 == 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            "actual_bound must be > 0",
            false,
        ));
    }
    if ev.unwind_bound.0 == 0 || ev.unwind_bound < min_required_bound {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            format!(
                "insufficient unwind_bound: {} < required {}",
                ev.unwind_bound.0, min_required_bound.0
            ),
            false,
        ));
    }
    if ev.actual_bound < min_required_bound {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSURANCE_DOWNGRADE,
            format!(
                "insufficient bound: actual {} < required {}",
                ev.actual_bound.0, min_required_bound.0
            ),
            false,
        ));
    }
    if ev.actual_bound > ev.unwind_bound {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "actual_bound {} exceeds unwind_bound {}",
                ev.actual_bound.0, ev.unwind_bound.0
            ),
            false,
        ));
    }
    Ok(())
}

fn verify_common_proof_inputs(ev: &UNSATProofEvidence) -> Result<(), OathError> {
    if ev.proof_bytes.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INCOMPLETE_EXECUTION,
            "proof bytes must not be empty",
            false,
        ));
    }
    if !is_lower_hex_64(&ev.proof_digest) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "proof_digest must be a 64-hex sha256 digest",
            false,
        ));
    }
    if !is_lower_hex_64(&ev.checker_digest) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "checker_digest must be a 64-hex sha256 digest",
            false,
        ));
    }
    if ev.checker_exit_code != 0 {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_REQUIRED_CASE_FAILED,
            format!(
                "proof checker {:?} exited with status {}",
                ev.checker, ev.checker_exit_code
            ),
            false,
        ));
    }
    if ev.hole_count < 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "hole_count must be non-negative",
            false,
        ));
    }
    if ev.hole_count > 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "proof contains {} hole(s); strict zero-hole replay required",
                ev.hole_count
            ),
            false,
        ));
    }
    if ev.trust_step_count < 0 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "trust_step_count must be non-negative",
            false,
        ));
    }
    if ev.trust_step_count > 0 && !ev.allow_trust_steps {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "proof contains {} trust step(s); unpermitted under strict completeness",
                ev.trust_step_count
            ),
            false,
        ));
    }
    Ok(())
}

fn is_carcara_strict_valid(output: &str) -> bool {
    let trimmed = output.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    const BAD_TOKENS: &[&str] = &[
        "hole",
        "holey",
        "incomplete",
        "invalid",
        "error",
        "unsound",
        "unknown",
        "timeout",
        "fail",
        "trust",
        "warning",
        "sorry",
        "assume",
        "partial",
    ];
    if BAD_TOKENS.iter().any(|tok| trimmed.contains(tok)) {
        return false;
    }
    let last = trimmed.lines().next_back().unwrap_or("").trim();
    matches!(last, "valid" | "ok" | "correct" | "verified")
}

fn is_ethos_correct(output: &str) -> bool {
    output.trim().eq_ignore_ascii_case("correct")
}

fn audit_verus(va: &VerusAudit) -> VerusSummary {
    let approved: BTreeSet<String> = va
        .approved_external_bodies
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let broadcasts = sorted_unique(&va.broadcast_lemmas);
    let ext_bodies = sorted_unique(&va.external_bodies);
    let assumes = sorted_unique(&va.assumes);
    let admits = sorted_unique(&va.admits);

    let unapproved_ext: Vec<String> = ext_bodies
        .iter()
        .filter(|e| !approved.contains(*e))
        .cloned()
        .collect();
    let blocked = !assumes.is_empty() || !admits.is_empty() || !unapproved_ext.is_empty();

    VerusSummary {
        broadcast_lemmas: broadcasts,
        external_bodies: ext_bodies,
        assumes,
        admits,
        unapproved_external_bodies: unapproved_ext,
        blocked,
    }
}

fn verify_digest_binding(
    name: &str,
    digest: &str,
    data: &[u8],
    required: bool,
) -> Result<(), String> {
    if digest.is_empty() {
        if required {
            return Err(format!("missing required {name}"));
        }
        return Ok(());
    }
    if !is_lower_hex_64(digest) {
        return Err(format!("{name} must be a 64-hex sha256 digest"));
    }
    if !data.is_empty() {
        let actual = sha256_hex(data);
        if actual != digest {
            return Err(format!(
                "{name} bytes sha256 {actual} does not match declared digest {digest}"
            ));
        }
    }
    Ok(())
}

fn sorted_unique(items: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = items
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    set.into_iter().collect()
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigInt;

    fn base_unsat(solver: &str, format: &str, checker: &str, output: &str) -> UNSATProofEvidence {
        let orig = b"(assert (and p (not p)))".to_vec();
        let recon = b"(assert (and p (not p)))".to_vec();
        let query = b"(check-sat)".to_vec();
        let proof = b"(step t1 (cl) :rule false)".to_vec();
        let transcript = format!("unsat\n{output}\n").into_bytes();
        UNSATProofEvidence {
            solver: solver.to_string(),
            solver_status: "unsat".to_string(),
            solver_version: "1.5.0".to_string(),
            solver_digest: sha256_hex(solver.as_bytes()),
            safe_mode_only: false,
            proof_format: format.to_string(),
            proof_digest: sha256_hex(&proof),
            proof_bytes: proof,
            checker: checker.to_string(),
            checker_version: "1.0.0".to_string(),
            checker_digest: sha256_hex(checker.as_bytes()),
            checker_exit_code: 0,
            checker_output: output.to_string(),
            hole_count: 0,
            trust_step_count: 0,
            allow_trust_steps: false,
            qualified_independent_proof_path: false,
            original_formula_digest: sha256_hex(&orig),
            original_formula_bytes: orig,
            reconstructed_formula_digest: sha256_hex(&recon),
            reconstructed_formula_bytes: recon,
            query_digest: sha256_hex(&query),
            query_bytes: query,
            transcript_digest: sha256_hex(&transcript),
            transcript_bytes: transcript,
            verus: None,
        }
    }

    #[test]
    fn verify_unsat_alethe_carcara() {
        for solver in [SOLVER_CVC5, SOLVER_VERIT] {
            let ev = base_unsat(solver, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
            let (res, err) = verify_unsat(&ev);
            assert!(err.is_none(), "{solver} alethe+carcara failed: {err:?}");
            assert_eq!(res.replay_status, "replayed");
            assert_eq!(res.domain_verdict, DomainVerdict::Pass);
        }

        // Case-insensitive "verit" normalization.
        let ev = base_unsat("verit", PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
        let (res, err) = verify_unsat(&ev);
        assert!(err.is_none());
        assert_eq!(res.solver, SOLVER_VERIT);
        assert_eq!(res.replay_status, "replayed");

        // Reject holes.
        let mut with_hole = base_unsat(SOLVER_CVC5, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
        with_hole.hole_count = 1;
        let (res, err) = verify_unsat(&with_hole);
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");

        // Reject trust steps when disallowed.
        let mut with_trust = base_unsat(SOLVER_CVC5, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
        with_trust.trust_step_count = 2;
        let (res, err) = verify_unsat(&with_trust);
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");

        // Even when allow_trust_steps is permitted, trust steps MUST NEVER earn "replayed" (R29).
        with_trust.allow_trust_steps = true;
        let (res, err) = verify_unsat(&with_trust);
        assert!(err.is_none());
        assert_eq!(res.replay_status, "unreplayed");
    }

    #[test]
    fn verify_unsat_cpc_ethos() {
        let ok = base_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, "correct");
        let (res, err) = verify_unsat(&ok);
        assert!(err.is_none());
        assert_eq!(res.replay_status, "replayed");

        // "incomplete" with exit code 0 MUST BE STRICTLY REJECTED (R29).
        let mut incomplete = base_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, "incomplete");
        incomplete.checker_exit_code = 0;
        let (res, err) = verify_unsat(&incomplete);
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");

        // --safe-mode offered as substitute for proof completeness MUST be rejected.
        let mut safe = base_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, "correct");
        safe.safe_mode_only = true;
        let (res, err) = verify_unsat(&safe);
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");
    }

    #[test]
    fn verify_unsat_rejects_wrong_checker_pairing() {
        let cpc_carcara = base_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_CARCARA, "valid");
        let (res, err) = verify_unsat(&cpc_carcara);
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");

        let alethe_ethos = base_unsat(SOLVER_CVC5, PROOF_FORMAT_ALETHE, CHECKER_ETHOS, "correct");
        let (res, err) = verify_unsat(&alethe_ethos);
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");
    }

    #[test]
    fn verify_unsat_z3_verus_bitwuzla_unreplayed() {
        for solver in [SOLVER_Z3, SOLVER_BITWUZLA] {
            let mut ev = base_unsat(solver, PROOF_FORMAT_NONE, "", "");
            ev.proof_bytes.clear();
            ev.proof_digest.clear();
            ev.checker_digest.clear();
            let (res, err) = verify_unsat(&ev);
            assert!(err.is_none(), "{solver} error: {err:?}");
            assert_eq!(res.replay_status, "unreplayed");
        }

        // Verus clean with broadcasts recorded -> unreplayed.
        let mut verus_clean = base_unsat(SOLVER_VERUS, PROOF_FORMAT_NONE, "", "");
        verus_clean.proof_bytes.clear();
        verus_clean.proof_digest.clear();
        verus_clean.checker_digest.clear();
        verus_clean.verus = Some(VerusAudit {
            broadcast_lemmas: vec!["lemma_b".into(), "lemma_a".into()],
            external_bodies: vec!["trusted_crypto_ffi".into()],
            approved_external_bodies: vec!["trusted_crypto_ffi".into()],
            ..Default::default()
        });
        let (res, err) = verify_unsat(&verus_clean);
        assert!(err.is_none());
        assert_eq!(res.replay_status, "unreplayed");
        let vs = res.verus_summary.expect("verus summary");
        assert_eq!(vs.broadcast_lemmas, vec!["lemma_a", "lemma_b"]);
        assert!(!vs.blocked);

        // Verus with unapproved assume / admit / external_body -> blocked.
        for audit in [
            VerusAudit {
                assumes: vec!["fn_foo::assume_1".into()],
                ..Default::default()
            },
            VerusAudit {
                admits: vec!["lemma_bar::admit".into()],
                ..Default::default()
            },
            VerusAudit {
                external_bodies: vec!["evil_ext".into()],
                ..Default::default()
            },
        ] {
            let mut ev = base_unsat(SOLVER_VERUS, PROOF_FORMAT_NONE, "", "");
            ev.proof_bytes.clear();
            ev.proof_digest.clear();
            ev.checker_digest.clear();
            ev.verus = Some(audit);
            let (res, err) = verify_unsat(&ev);
            assert!(err.is_some());
            assert_ne!(res.replay_status, "replayed");
            assert!(res.verus_summary.unwrap().blocked);
        }
    }

    #[test]
    fn verify_unsat_digest_tampering_rejected() {
        let mut ev = base_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, "correct");
        ev.original_formula_bytes = b"(assert false) ; tampered".to_vec();
        assert!(verify_unsat(&ev).1.is_some());

        let mut ev = base_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, "correct");
        ev.proof_bytes = b"(tampered proof)".to_vec();
        assert!(verify_unsat(&ev).1.is_some());
    }

    #[test]
    fn verify_unsat_p0_21_hardening() {
        for solver in [SOLVER_Z3, SOLVER_VERUS, SOLVER_BITWUZLA] {
            let mut ev = base_unsat(solver, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, "valid");
            ev.qualified_independent_proof_path = true;
            let (res, err) = verify_unsat(&ev);
            assert!(err.is_some(), "{solver} flag must be rejected");
            assert_ne!(res.replay_status, "replayed");
        }

        // Unreplayed solver must fail closed if checker failed.
        let mut ev = base_unsat(SOLVER_Z3, PROOF_FORMAT_NONE, "", "");
        ev.proof_bytes.clear();
        ev.proof_digest.clear();
        ev.checker_digest.clear();
        ev.checker_exit_code = 2;
        assert!(verify_unsat(&ev).1.is_some());

        let mut ev = base_unsat(SOLVER_Z3, PROOF_FORMAT_NONE, "", "");
        ev.proof_bytes.clear();
        ev.proof_digest.clear();
        ev.checker_digest.clear();
        ev.hole_count = 1;
        assert!(verify_unsat(&ev).1.is_some());

        let mut ev = base_unsat(SOLVER_Z3, PROOF_FORMAT_NONE, "", "");
        ev.proof_bytes.clear();
        ev.proof_digest.clear();
        ev.checker_digest.clear();
        ev.trust_step_count = 1;
        assert!(verify_unsat(&ev).1.is_some());

        let mut ev = base_unsat(SOLVER_Z3, PROOF_FORMAT_NONE, CHECKER_CARCARA, "invalid");
        ev.proof_bytes.clear();
        ev.proof_digest.clear();
        ev.checker_digest.clear();
        assert!(verify_unsat(&ev).1.is_some());

        let mut ev = base_unsat(SOLVER_Z3, PROOF_FORMAT_NONE, CHECKER_ETHOS, "incomplete");
        ev.proof_bytes.clear();
        ev.proof_digest.clear();
        ev.checker_digest.clear();
        assert!(verify_unsat(&ev).1.is_some());

        let mut ev = base_unsat(SOLVER_Z3, PROOF_FORMAT_NONE, "", "invalid");
        ev.proof_bytes.clear();
        ev.proof_digest.clear();
        ev.checker_digest.clear();
        assert!(verify_unsat(&ev).1.is_some());

        for bad_ethos in ["warning\ncorrect", "trust\ncorrect", "ok\ncorrect", "correct\nextra"] {
            let ev = base_unsat(SOLVER_CVC5, PROOF_FORMAT_CPC, CHECKER_ETHOS, bad_ethos);
            let (res, err) = verify_unsat(&ev);
            assert!(err.is_some(), "ethos {bad_ethos:?} should fail");
            assert_ne!(res.replay_status, "replayed");
        }
        for bad_carcara in [
            "trust\nvalid",
            "warning\nvalid",
            "sorry\nvalid",
            "assume\nvalid",
            "partial\nvalid",
            "holey\nvalid",
        ] {
            let ev = base_unsat(SOLVER_CVC5, PROOF_FORMAT_ALETHE, CHECKER_CARCARA, bad_carcara);
            let (res, err) = verify_unsat(&ev);
            assert!(err.is_some(), "carcara {bad_carcara:?} should fail");
            assert_ne!(res.replay_status, "replayed");
        }
    }

    #[test]
    fn evaluate_sat_model_bool_and_qflia() {
        let big_a: BigInt = "100000000000000000000000000000".parse().unwrap();
        let big_b: BigInt = "100000000000000000000000000001".parse().unwrap();
        let mut model = BTreeMap::new();
        model.insert("p".into(), bool_val(true));
        model.insert("q".into(), bool_val(false));
        model.insert("x".into(), int_val(-7));
        model.insert("y".into(), int_val(3));
        model.insert("z".into(), int_val(5));
        model.insert("bigA".into(), big_int_val(big_a));
        model.insert("bigB".into(), big_int_val(big_b));

        let premises = vec![
            "; SMT-LIB 2.7 Euclidean div/mod: -7 = 3 * (-3) + 2\n(= (div x y) (- 3))".to_string(),
            "(= (mod x y) 2)".to_string(),
            "(= (abs x) 7)".to_string(),
            "(distinct x y z)".to_string(),
            "(<= x y z)".to_string(),
            "(< bigA bigB)".to_string(),
        ];
        let formula = r#"(let ((s (+ (* 2 y) z)))
            (and
                (= s 11)
                (xor p q)
                (=> p (not q) (not false))
                (= (ite (or q (= x (- 7))) (+ s 1) 0) 12)
                (= (- 10 3 2) 5)))"#;

        let (res, err) = evaluate_sat_model(formula, &model, &premises, "sat");
        assert!(err.is_none(), "evaluate_sat_model failed: {err:?}");
        assert_eq!(res.replay_status, "replayed");
        assert_eq!(res.domain_verdict, DomainVerdict::Pass);
        assert!(res.formula_result);
        assert!(!res.substitutes_for_unsat);
        assert_eq!(res.premises_checked, premises.len());
    }

    #[test]
    fn evaluate_sat_model_euclidean_negative_divisor() {
        let mut model = BTreeMap::new();
        model.insert("a".into(), int_val(-7));
        model.insert("b".into(), int_val(-3));
        let (res, err) =
            evaluate_sat_model("(and (= (div a b) 3) (= (mod a b) 2))", &model, &[], "sat");
        assert!(err.is_none());
        assert_eq!(res.replay_status, "replayed");
    }

    #[test]
    fn evaluate_sat_model_rejects_unknown_unbound_and_falsified() {
        let mut model = BTreeMap::new();
        model.insert("p".into(), bool_val(true));
        model.insert("x".into(), int_val(1));

        let (res, err) = evaluate_sat_model("p", &model, &[], "unknown");
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");
        assert_eq!(res.domain_verdict, DomainVerdict::Unknown);

        // Unbound var inside short-circuited AND.
        let (res, err) = evaluate_sat_model("(and false missing_var)", &model, &[], "sat");
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");
        assert_eq!(res.unbound_vars, vec!["missing_var"]);

        // Falsified premise.
        let (res, err) = evaluate_sat_model("p", &model, &["(> x 10)".to_string()], "sat");
        assert!(err.is_some());
        assert_eq!(res.failed_premises, vec![0]);

        // False formula.
        let (res, err) = evaluate_sat_model("(not p)", &model, &[], "sat");
        assert!(err.is_some());
        assert!(!res.formula_result);

        // Division by zero.
        assert!(evaluate_sat_model("(= (div x 0) 0)", &model, &[], "sat").1.is_some());

        // Right-associative implication.
        let (res, err) = evaluate_sat_model("(=> true true false)", &BTreeMap::new(), &[], "sat");
        assert!(err.is_some());
        assert_ne!(res.replay_status, "replayed");
    }

    #[test]
    fn evaluate_sat_model_p0_22_soundness() {
        let empty = BTreeMap::new();
        let (res, err) = evaluate_sat_model("(= (ite true 5 (div 1 0)) 5)", &empty, &[], "sat");
        assert!(err.is_none());
        assert_eq!(res.replay_status, "replayed");

        for expr in [
            "(ite true true (+ true false))",
            "(ite true true (forall ((x Int)) (= x x)))",
            "(= (ite true 1 (+ 1)) 1)",
            "(= (ite true 1 missing_var) 1)",
        ] {
            let (res, err) = evaluate_sat_model(expr, &empty, &[], "sat");
            assert!(err.is_some(), "expr {expr:?} should fail");
            assert_ne!(res.replay_status, "replayed");
        }

        // Quoted symbol canonicalization.
        let mut mx = BTreeMap::new();
        mx.insert("x".into(), int_val(1));
        assert!(evaluate_sat_model("(let ((|x| 5)) (= x 5))", &mx, &[], "sat").1.is_none());

        let mut mqx = BTreeMap::new();
        mqx.insert("|x|".into(), int_val(1));
        assert!(evaluate_sat_model("(let ((x 5)) (= |x| 5))", &mqx, &[], "sat").1.is_none());

        let mut conflict = BTreeMap::new();
        conflict.insert("x".into(), int_val(1));
        conflict.insert("|x|".into(), int_val(2));
        assert!(evaluate_sat_model("(= x 1)", &conflict, &[], "sat").1.is_some());

        assert!(evaluate_sat_model("(let ((x 1) (|x| 2)) (= x 1))", &empty, &[], "sat").1.is_some());

        for expr in [
            "(let ((true false)) true)",
            "(let ((false true)) false)",
            "(let ((+ 1)) true)",
            "(let ((1 2)) (= 1 2))",
        ] {
            assert!(evaluate_sat_model(expr, &empty, &[], "sat").1.is_some(), "{expr:?} should fail");
        }
    }

    #[test]
    fn evaluate_sat_model_p2_04_arity_and_strings() {
        let empty = BTreeMap::new();
        assert!(evaluate_sat_model("(and true)", &empty, &[], "sat").1.is_some());
        assert!(evaluate_sat_model("(or false)", &empty, &[], "sat").1.is_some());

        let toks = sexp::tokenize_smt_lib(r#"(= "(not p)" "a""b")"#).unwrap();
        assert_eq!(toks.len(), 5);
        assert!(sexp::tokenize_smt_lib(r#"(= "unterminated"#).is_err());
    }

    #[test]
    fn verify_bounded_checks() {
        let base = BoundedEvidence {
            scope: "protocol/handoff".to_string(),
            unwind_bound: Counter(16),
            actual_bound: Counter(16),
            seed: "seed-42".to_string(),
            resource_limits: "cpu=4,mem=8GiB,timeout=60s".to_string(),
            platform: "linux/amd64".to_string(),
            image_digest: sha256_hex(b"cbmc-image"),
            solver_status: "unsat".to_string(),
            proof_rejected: false,
            timed_out: false,
            complete: true,
        };
        assert!(verify_bounded(&base, Counter(16)).is_ok());

        let mut short = base.clone();
        short.actual_bound = Counter(8);
        let err = verify_bounded(&short, Counter(16)).unwrap_err();
        assert!(matches!(
            err,
            OathError::Gate {
                reason_code: REASON_ASSURANCE_DOWNGRADE,
                ..
            }
        ));

        let mut short_unwind = base.clone();
        short_unwind.unwind_bound = Counter(4);
        assert!(verify_bounded(&short_unwind, Counter(16)).is_err());

        let mut timed_out = base.clone();
        timed_out.timed_out = true;
        assert!(verify_bounded(&timed_out, Counter(16)).is_err());

        let mut unk = base.clone();
        unk.solver_status = "unknown".to_string();
        assert!(verify_bounded(&unk, Counter(16)).is_err());

        let mut rej = base.clone();
        rej.proof_rejected = true;
        assert!(verify_bounded(&rej, Counter(16)).is_err());

        // P1-10
        assert!(verify_bounded(&base, Counter(0)).is_err());
        let mut zero_actual = base.clone();
        zero_actual.actual_bound = Counter(0);
        assert!(verify_bounded(&zero_actual, Counter(0)).is_err());
        let mut zero_unwind = base.clone();
        zero_unwind.unwind_bound = Counter(0);
        assert!(verify_bounded(&zero_unwind, Counter(16)).is_err());
        let mut exceeds = base;
        exceeds.actual_bound = Counter(32);
        exceeds.unwind_bound = Counter(16);
        assert!(verify_bounded(&exceeds, Counter(16)).is_err());
    }
}
