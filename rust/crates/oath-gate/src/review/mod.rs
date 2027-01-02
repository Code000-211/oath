//! Protected review assignment store, handoff resolver, and multi-assignment
//! composition rules (R04, R37-R42).

pub mod compose;
pub mod handoff;
pub mod store;

pub use compose::{
    compose_assignments, composition_rule_payload, compute_default_combined_spec_digest,
    verify_composition_rule_proof, CombinedSpecDigestFn, CompositionRule,
};
pub use handoff::{
    assignment_approval_payload, verify_assignment_approval_proof, HandoffResolution, Resolver,
};
pub use store::{is_allowed_human_role, key_string, Store, ALLOWED_HUMAN_ROLES};
