//! Oath profile modules matching Go's `profiles/*` packages.
//!
//! - [`formal_design`]: obligation derivation and evidence evaluation (R05, R06, R11, R15, R16, R17).
//! - [`project_rules`]: opt-in project-specific rules, including R25 coordinated Cargo version bumps.
//! - [`micropi`]: formal workflow sessions, off-lock verification controller, and static spec-test coverage reconciliation (R53–R60).

pub mod formal_design;
pub mod micropi;
pub mod project_rules;
