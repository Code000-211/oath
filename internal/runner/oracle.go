package runner

import (
	"fmt"

	"github.com/Code000-211/oath/pkg/oath"
)

// QualifyOracle validates positive and negative controls for mandatory oracle qualification
// per R02, R03, R18, and R24.
//
// Returns:
//   - (StatusEligible, ReasonOK, nil) iff good witness passed, bad variant failed with exact ExpectedFailReason,
//     premises are satisfiable (or EmptyDomainApproved), and held-out secrecy is uncompromised.
//   - (StatusFailed, ReasonOracleNotQualified, err) for both passing, inverted oracle, mismatched fail reason,
//     unsatisfiable unapproved premises, or exposed held-out oracle.
//   - (StatusInconclusive, ReasonIncompleteExecution|ReasonOracleNotQualified, err) for crashes/errors or both failing,
//     preserving the prior active criterion.
func QualifyOracle(ctrl oath.OracleControl) (oath.GateStatus, string, error) {
	if ctrl.OracleID == "" {
		err := oath.NewGateError(oath.StatusInconclusive, oath.ReasonOracleNotQualified, "oracle ID is required", false, nil)
		return oath.StatusInconclusive, oath.ReasonOracleNotQualified, err
	}

	// R03: exposed examples cannot count as held-out secrecy.
	if ctrl.IsHeldOut && ctrl.ExposedToAgent {
		err := oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonOracleNotQualified,
			fmt.Sprintf("oracle %q is marked held-out but was exposed to agent", ctrl.OracleID),
			false,
			nil,
		)
		return oath.StatusFailed, oath.ReasonOracleNotQualified, err
	}

	// R03: unsatisfiable premises require explicit EmptyDomainApproved rationale.
	if !ctrl.PremisesSatisfiable && !ctrl.EmptyDomainApproved {
		err := oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonOracleNotQualified,
			fmt.Sprintf("oracle %q has unsatisfiable premises without empty-domain approval", ctrl.OracleID),
			false,
			nil,
		)
		return oath.StatusFailed, oath.ReasonOracleNotQualified, err
	}

	// Crashes / execution errors keep the prior criterion active (inconclusive).
	if ctrl.GoodWitnessError != "" {
		err := oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			fmt.Sprintf("oracle %q good witness errored: %s", ctrl.OracleID, ctrl.GoodWitnessError),
			false,
			nil,
		)
		return oath.StatusInconclusive, oath.ReasonIncompleteExecution, err
	}
	if ctrl.BadVariantError != "" {
		err := oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			fmt.Sprintf("oracle %q bad variant errored: %s", ctrl.OracleID, ctrl.BadVariantError),
			false,
			nil,
		)
		return oath.StatusInconclusive, oath.ReasonIncompleteExecution, err
	}

	// Both passing rejects the criterion (non-discriminating oracle).
	if ctrl.GoodWitnessPassed && ctrl.BadVariantPassed {
		err := oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonOracleNotQualified,
			fmt.Sprintf("oracle %q accepted both good witness and bad variant", ctrl.OracleID),
			false,
			nil,
		)
		return oath.StatusFailed, oath.ReasonOracleNotQualified, err
	}

	// Both failing returns inconclusive (keeps prior criterion active).
	if !ctrl.GoodWitnessPassed && !ctrl.BadVariantPassed {
		err := oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonOracleNotQualified,
			fmt.Sprintf("oracle %q rejected both good witness and bad variant", ctrl.OracleID),
			false,
			nil,
		)
		return oath.StatusInconclusive, oath.ReasonOracleNotQualified, err
	}

	// Inverted oracle: good witness failed while bad variant passed.
	if !ctrl.GoodWitnessPassed && ctrl.BadVariantPassed {
		err := oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonOracleNotQualified,
			fmt.Sprintf("oracle %q inverted: good witness failed while bad variant passed", ctrl.OracleID),
			false,
			nil,
		)
		return oath.StatusFailed, oath.ReasonOracleNotQualified, err
	}

	// Good witness passed and bad variant failed: require exact matching ExpectedFailReason.
	if ctrl.ExpectedFailReason == "" {
		err := oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonOracleNotQualified,
			fmt.Sprintf("oracle %q lacks expected failure reason for negative control", ctrl.OracleID),
			false,
			nil,
		)
		return oath.StatusFailed, oath.ReasonOracleNotQualified, err
	}
	if ctrl.BadVariantFailReason != ctrl.ExpectedFailReason {
		err := oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonOracleNotQualified,
			fmt.Sprintf("oracle %q bad variant failed for %q, expected %q", ctrl.OracleID, ctrl.BadVariantFailReason, ctrl.ExpectedFailReason),
			false,
			nil,
		)
		return oath.StatusFailed, oath.ReasonOracleNotQualified, err
	}

	return oath.StatusEligible, oath.ReasonOK, nil
}
