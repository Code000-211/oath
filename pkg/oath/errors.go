package oath

import "fmt"

// Allowlisted public reason codes (§1, §5, R52).
// Policy violations and hidden checks MUST emit only codes from this allowlist.
const (
	ReasonOK                         = "ok"
	ReasonRequiredCaseMissing        = "required_case_missing"
	ReasonRequiredCaseFailed         = "required_case_failed"
	ReasonRequiredCaseSkipped        = "required_case_skipped"
	ReasonDuplicateTerminalEvent     = "duplicate_terminal_event"
	ReasonIncompleteExecution        = "incomplete_execution"
	ReasonZeroTestSuite              = "zero_test_suite"
	ReasonBuildFailed                = "build_failed"
	ReasonAssuranceDowngrade         = "assurance_downgrade"
	ReasonHardFloorViolation         = "hard_floor_violation"
	ReasonUnclassifiedCase           = "unclassified_case"
	ReasonControlChangeUnapproved    = "control_change_unapproved"
	ReasonProhibitedControlMutation  = "prohibited_control_mutation"
	ReasonEscapingSymlinkOrCollision = "escaping_symlink_or_collision"
	ReasonZoneAmbiguous              = "zone_ambiguous"
	ReasonMissingIndependentObserver = "missing_independent_observer"
	ReasonUnverifiedIsolation        = "unverified_isolation"
	ReasonInvalidSignatureOrSchema   = "invalid_signature_or_schema"
	ReasonDuplicateJSONKey           = "duplicate_json_key"
	ReasonMissingExecutionErrorField = "missing_execution_error_field"
	ReasonSaltMismatch               = "salt_mismatch"
	ReasonObservableInputsMismatch   = "observable_inputs_mismatch"
	ReasonSubjectKindMismatch        = "subject_kind_mismatch"
	ReasonSpecMismatch               = "spec_mismatch"
	ReasonSpecUnapprovedEdit         = "spec_unapproved_edit"
	ReasonSpecTrackedDetachedClash   = "spec_tracked_detached_conflict"
	ReasonAssignmentMissing          = "assignment_missing"
	ReasonAssignmentPending          = "assignment_pending"
	ReasonAssignmentInvalid          = "assignment_invalid"
	ReasonMultiAssignmentUnsupported = "multi_assignment_unsupported"
	ReasonCrossJobImportUnsupported  = "cross_job_import_unsupported"
	ReasonBaselineUnavailable        = "baseline_unavailable"
	ReasonMigrationUnsupported       = "migration_unsupported"
	ReasonOracleNotQualified         = "oracle_not_qualified"
	ReasonHeadAdvanced               = "head_advanced"
	ReasonSpecAdvanced               = "spec_advanced"
	ReasonAssignmentAdvanced         = "assignment_advanced"
	ReasonReceiptAlreadyBound        = "receipt_already_bound"
	ReasonAuthoritativeConflict      = "authoritative_conflict"
	ReasonWaiverInvalid              = "waiver_invalid"
	ReasonWaiverAlreadyConsumed      = "waiver_already_consumed"
	ReasonWaiverExpired              = "waiver_expired"
	ReasonWriterNotQualified         = "writer_not_qualified"
	ReasonCompetingWritePath         = "competing_write_path"
	ReasonInfraFault                 = "infra_fault"
	ReasonStreamTruncated            = "stream_truncated"
	ReasonCacheIsolationViolation    = "cache_isolation_violation"
	ReasonPolicyViolation            = "policy_violation"
)

// AllowlistedReasonCodes validates whether a reason code is safe for public/peer disclosure.
var AllowlistedReasonCodes = map[string]bool{
	ReasonOK:                         true,
	ReasonRequiredCaseMissing:        true,
	ReasonRequiredCaseFailed:         true,
	ReasonRequiredCaseSkipped:        true,
	ReasonDuplicateTerminalEvent:     true,
	ReasonIncompleteExecution:        true,
	ReasonZeroTestSuite:              true,
	ReasonBuildFailed:                true,
	ReasonAssuranceDowngrade:         true,
	ReasonHardFloorViolation:         true,
	ReasonUnclassifiedCase:           true,
	ReasonControlChangeUnapproved:    true,
	ReasonProhibitedControlMutation:  true,
	ReasonEscapingSymlinkOrCollision: true,
	ReasonZoneAmbiguous:              true,
	ReasonMissingIndependentObserver: true,
	ReasonUnverifiedIsolation:        true,
	ReasonInvalidSignatureOrSchema:   true,
	ReasonDuplicateJSONKey:           true,
	ReasonMissingExecutionErrorField: true,
	ReasonSaltMismatch:               true,
	ReasonObservableInputsMismatch:   true,
	ReasonSubjectKindMismatch:        true,
	ReasonSpecMismatch:               true,
	ReasonSpecUnapprovedEdit:         true,
	ReasonSpecTrackedDetachedClash:   true,
	ReasonAssignmentMissing:          true,
	ReasonAssignmentPending:          true,
	ReasonAssignmentInvalid:          true,
	ReasonMultiAssignmentUnsupported: true,
	ReasonCrossJobImportUnsupported:  true,
	ReasonBaselineUnavailable:        true,
	ReasonMigrationUnsupported:       true,
	ReasonOracleNotQualified:         true,
	ReasonHeadAdvanced:               true,
	ReasonSpecAdvanced:               true,
	ReasonAssignmentAdvanced:         true,
	ReasonReceiptAlreadyBound:        true,
	ReasonAuthoritativeConflict:      true,
	ReasonWaiverInvalid:              true,
	ReasonWaiverAlreadyConsumed:      true,
	ReasonWaiverExpired:              true,
	ReasonWriterNotQualified:         true,
	ReasonCompetingWritePath:         true,
	ReasonInfraFault:                 true,
	ReasonStreamTruncated:            true,
	ReasonCacheIsolationViolation:    true,
	ReasonPolicyViolation:            true,
}

// SafeReasonCode returns code if allowlisted, otherwise ReasonPolicyViolation.
func SafeReasonCode(code string) string {
	if AllowlistedReasonCodes[code] {
		return code
	}
	return ReasonPolicyViolation
}

// GateError carries a structured status and allowlisted reason code.
type GateError struct {
	Status     GateStatus
	ReasonCode string
	Message    string
	Retryable  bool
	Err        error
}

func (e *GateError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s (%s): %s: %v", e.Status, e.ReasonCode, e.Message, e.Err)
	}
	return fmt.Sprintf("%s (%s): %s", e.Status, e.ReasonCode, e.Message)
}

func (e *GateError) Unwrap() error {
	return e.Err
}

// NewGateError builds a structured GateError with an allowlisted reason code.
func NewGateError(status GateStatus, reasonCode, msg string, retryable bool, err error) *GateError {
	return &GateError{
		Status:     status,
		ReasonCode: SafeReasonCode(reasonCode),
		Message:    msg,
		Retryable:  retryable,
		Err:        err,
	}
}
