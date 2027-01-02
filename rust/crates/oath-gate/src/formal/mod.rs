//! Formal verification engines for Oath (R09, R28, R29, R30):
//! - [`lean`]: Lean >= 4.37.0 theorem & spec-declaration closure auditor (R28)
//! - [`smt`]: SMT-LIB 2.7 UNSAT proof replay, pure-Rust SAT evaluator, bounded checks (R29)
//! - [`sampled`]: Pre-run seed-locked sampled/property verifier with failure retention (R09)
//! - [`correspondence`]: Model-to-implementation & release binary attestation checks (R30)

pub mod correspondence;
pub mod lean;
pub mod sampled;
pub mod smt;
