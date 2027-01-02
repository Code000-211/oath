//! Pure-Rust Oath manifests, RFC 8785 JCS, policy evaluation, and diff classification.

pub mod jcs;
pub mod manifest;
pub mod types;

pub use jcs::{canonical_json_and_sha256, canonicalize_json, sha256_hex};
pub use manifest::{
    build_source_manifest, compute_source_manifest_canonical, compute_tree_content_canonical,
    is_lfs_pointer, BuiltManifest,
};
pub use types::*;
