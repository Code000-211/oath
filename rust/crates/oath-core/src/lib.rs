//! Pure-Rust Oath manifests, RFC 8785 JCS, policy evaluation, and diff classification.

pub mod diff;
pub mod enrollment;
pub mod inventory;
pub mod jcs;
pub mod local_eval;
pub mod manifest;
pub mod normalize;
pub mod policy;
pub mod profiles;
pub mod sanitize;
pub mod spec;
pub mod types;

pub use diff::{
    compute_diff_digest_from_entries, normalize_diff, GitDiffEntry, NormalizedDiff,
    NormalizedDiffEntry,
};
pub use enrollment::{
    compute_authoritative_view_digest, compute_bound_view_digest, compute_regression_set_digest,
    resolve_authoritative_view, validate_enrollment, verify_and_bind_regression_pointer,
    verify_and_bind_regression_pointer_for_policy, BoundRegressionSet, EnvelopeVerifier,
    RegressionCaseEntry, RegressionSetPointer, ALLOWED_REGRESSION_PUBLISHER_ROLES,
    SCHEMA_VERSION_REGRESSION_SET,
};
pub use inventory::{
    apply_authorized_renames, check_assurance_downgrade, combine_assurance,
    combine_inventory_cases, coverage_mode_rank, is_policy_weaker, oracle_meets_or_exceeds,
    reconcile_inventory,
};
pub use jcs::{
    canonical_json_and_sha256, canonicalize_json, sha256_hex,
    validate_strict_json_no_case_collisions,
};
pub use local_eval::{
    accept_locally, compute_local_acceptance_digest, compute_local_decision_digest,
    evaluate_local, validate_structural_observation, ArchitectureEdgeViolation,
    ArchitectureViolationKind, BehavioralObservation, DetectorCoverageEntry,
    LocalAcceptanceAuthority, LocalAcceptanceReceipt, LocalDecision, LocalDecisionStatus,
    LocalEvalInput, LocalSubject, ObservationOrigin, ObligationDisposition, ObligationKind,
    ObligationStatus, RequiredStructuralRule, ReviewDisposition, ReviewRequirement, ReviewState,
    StructuralMetricDelta, StructuralObservation, StructuralRuleKind,
    SCHEMA_VERSION_LOCAL_ACCEPTANCE, SCHEMA_VERSION_LOCAL_DECISION,
};
pub use manifest::{
    build_source_manifest, compute_source_manifest_canonical, compute_tree_content_canonical,
    is_lfs_pointer, BuiltManifest,
};
pub use policy::{
    classify_change, classify_diff, classify_zone, is_control_path, is_prohibited_control,
    is_spec_chain_path, load_base_policy, parse_policy, ChangeClassificationReport,
    ClassifyChangeOptions, PolicyLoadStatus, PolicyResolutionMode, POLICY_REL_PATH,
};
pub use sanitize::sanitize_peer_finding;
pub use types::*;
