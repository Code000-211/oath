//! Oath verifier crate: Tier-2 `bwrap` hermetic sandbox attestation supervisor
//! and Tier-3 held-out evaluation controller.

pub mod sandbox;
pub mod tier3;

pub use sandbox::{
    attest_rust_run, build_protected_cargo_test_args, build_protected_go_test_args,
    build_protected_nextest_args, compute_expected_invocation_digests, default_resource_limits,
    probe_tier2, probe_tier2_with_limits, AttestConfig, AttestResult, ExpectedInvocationDigests,
    ResourceLimits, RunConfig, RustAttestRequest, RustSandboxRunnerKind, Tier2Launcher,
};
pub use tier3::{
    ControllerConfig, HeldOutController, HeldOutSummary, HiddenCase, Interaction,
    InteractionResult,
};
