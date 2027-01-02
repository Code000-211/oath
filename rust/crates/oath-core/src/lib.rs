//! Pure-Rust Oath manifests, RFC 8785 JCS, policy evaluation, and diff classification.

pub mod diff;
pub mod jcs;
pub mod manifest;
pub mod normalize;
pub mod policy;
pub mod sanitize;
pub mod types;

pub use diff::{
    compute_diff_digest_from_entries, normalize_diff, GitDiffEntry, NormalizedDiff,
    NormalizedDiffEntry,
};
pub use jcs::{
    canonical_json_and_sha256, canonicalize_json, sha256_hex,
    validate_strict_json_no_case_collisions,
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
