//! Mandatory oracle positive/negative control qualification (R02, R03, R18, R24).

use oath_core::types::{
    GateStatus, OathError, OracleControl, REASON_INCOMPLETE_EXECUTION,
    REASON_ORACLE_NOT_QUALIFIED, REASON_OK,
};

/// Validates positive and negative controls for mandatory oracle qualification
/// per R02, R03, R18, and R24.
///
/// Returns `Ok((GateStatus::Eligible, REASON_OK))` iff good witness passed, bad variant
/// failed with exact `expected_fail_reason`, premises are satisfiable (or `empty_domain_approved`),
/// and held-out secrecy is uncompromised.
pub fn qualify_oracle(ctrl: &OracleControl) -> Result<(GateStatus, &'static str), OathError> {
    if ctrl.oracle_id.is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ORACLE_NOT_QUALIFIED,
            "oracle ID is required",
            false,
        ));
    }

    // R03: exposed examples cannot count as held-out secrecy.
    if ctrl.is_held_out && ctrl.exposed_to_agent {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "oracle {:?} is marked held-out but was exposed to agent",
                ctrl.oracle_id
            ),
            false,
        ));
    }

    // R03: unsatisfiable premises require explicit empty_domain_approved rationale.
    if !ctrl.premises_satisfiable && !ctrl.empty_domain_approved {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "oracle {:?} has unsatisfiable premises without empty-domain approval",
                ctrl.oracle_id
            ),
            false,
        ));
    }

    // Crashes / execution errors keep the prior criterion active (inconclusive).
    if !ctrl.good_witness_error.is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            format!(
                "oracle {:?} good witness errored: {}",
                ctrl.oracle_id, ctrl.good_witness_error
            ),
            false,
        ));
    }
    if !ctrl.bad_variant_error.is_empty() {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_INCOMPLETE_EXECUTION,
            format!(
                "oracle {:?} bad variant errored: {}",
                ctrl.oracle_id, ctrl.bad_variant_error
            ),
            false,
        ));
    }

    // Both passing rejects the criterion (non-discriminating oracle).
    if ctrl.good_witness_passed && ctrl.bad_variant_passed {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "oracle {:?} accepted both good witness and bad variant",
                ctrl.oracle_id
            ),
            false,
        ));
    }

    // Both failing returns inconclusive (keeps prior criterion active).
    if !ctrl.good_witness_passed && !ctrl.bad_variant_passed {
        return Err(OathError::gate(
            GateStatus::Inconclusive,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "oracle {:?} rejected both good witness and bad variant",
                ctrl.oracle_id
            ),
            false,
        ));
    }

    // Inverted oracle: good witness failed while bad variant passed.
    if !ctrl.good_witness_passed && ctrl.bad_variant_passed {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "oracle {:?} inverted: good witness failed while bad variant passed",
                ctrl.oracle_id
            ),
            false,
        ));
    }

    // Good witness passed and bad variant failed: require exact matching expected_fail_reason.
    if ctrl.expected_fail_reason.is_empty() {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "oracle {:?} lacks expected failure reason for negative control",
                ctrl.oracle_id
            ),
            false,
        ));
    }
    if ctrl.bad_variant_fail_reason != ctrl.expected_fail_reason {
        return Err(OathError::gate(
            GateStatus::Failed,
            REASON_ORACLE_NOT_QUALIFIED,
            format!(
                "oracle {:?} bad variant failed for {:?}, expected {:?}",
                ctrl.oracle_id, ctrl.bad_variant_fail_reason, ctrl.expected_fail_reason
            ),
            false,
        ));
    }

    Ok((GateStatus::Eligible, REASON_OK))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_and_reason(res: Result<(GateStatus, &'static str), OathError>) -> (GateStatus, &'static str) {
        match res {
            Ok(v) => v,
            Err(OathError::Gate { status, reason_code, .. }) => (status, reason_code),
            Err(e) => panic!("unexpected non-gate error: {e}"),
        }
    }

    #[test]
    fn test_qualify_oracle_all_cases() {
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "sort-check".into(),
            good_witness_passed: true,
            bad_variant_passed: false,
            bad_variant_fail_reason: "lost_duplicate".into(),
            expected_fail_reason: "lost_duplicate".into(),
            premises_satisfiable: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Eligible, REASON_OK));

        // Both passing -> failed.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "weak".into(),
            good_witness_passed: true,
            bad_variant_passed: true,
            premises_satisfiable: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Failed, REASON_ORACLE_NOT_QUALIFIED));

        // Both failing -> inconclusive.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "broken".into(),
            good_witness_passed: false,
            bad_variant_passed: false,
            premises_satisfiable: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Inconclusive, REASON_ORACLE_NOT_QUALIFIED));

        // Crash -> inconclusive.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "crash".into(),
            good_witness_passed: true,
            bad_variant_error: "exit status 2".into(),
            premises_satisfiable: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION));

        // Inverted -> failed.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "inverted".into(),
            good_witness_passed: false,
            bad_variant_passed: true,
            premises_satisfiable: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Failed, REASON_ORACLE_NOT_QUALIFIED));

        // Wrong fail reason -> failed.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "wrong-reason".into(),
            good_witness_passed: true,
            bad_variant_passed: false,
            bad_variant_fail_reason: "panic".into(),
            expected_fail_reason: "lost_duplicate".into(),
            premises_satisfiable: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Failed, REASON_ORACLE_NOT_QUALIFIED));

        // Unsatisfiable premises without approval -> failed.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "vacuous".into(),
            good_witness_passed: true,
            bad_variant_passed: false,
            bad_variant_fail_reason: "bad".into(),
            expected_fail_reason: "bad".into(),
            premises_satisfiable: false,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Failed, REASON_ORACLE_NOT_QUALIFIED));

        // Unsatisfiable with empty_domain_approved -> eligible.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "approved-empty".into(),
            good_witness_passed: true,
            bad_variant_passed: false,
            bad_variant_fail_reason: "bad".into(),
            expected_fail_reason: "bad".into(),
            premises_satisfiable: false,
            empty_domain_approved: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Eligible, REASON_OK));

        // Held-out exposed to agent -> failed.
        let (st, rc) = status_and_reason(qualify_oracle(&OracleControl {
            oracle_id: "leaked".into(),
            good_witness_passed: true,
            bad_variant_passed: false,
            bad_variant_fail_reason: "bad".into(),
            expected_fail_reason: "bad".into(),
            premises_satisfiable: true,
            is_held_out: true,
            exposed_to_agent: true,
            ..Default::default()
        }));
        assert_eq!((st, rc), (GateStatus::Failed, REASON_ORACLE_NOT_QUALIFIED));
    }
}
