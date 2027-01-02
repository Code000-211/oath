//! Oath gate crate: Promotion Gate evaluator (B1/B2), review handoff/compose,
//! and formal verification engines.

pub mod evaluator;
pub mod formal;
pub mod review;

pub use evaluator::{
    DefaultPolicyEngine, DefaultReceiptService, Evaluator, GateInput, GateOutput, PolicyEngine,
    ReceiptService,
};
pub use review::{
    assignment_approval_payload, compose_assignments, composition_rule_payload,
    compute_default_combined_spec_digest, is_allowed_human_role, key_string,
    verify_assignment_approval_proof, verify_composition_rule_proof, CombinedSpecDigestFn,
    CompositionRule, HandoffResolution, Resolver, Store, ALLOWED_HUMAN_ROLES,
};
