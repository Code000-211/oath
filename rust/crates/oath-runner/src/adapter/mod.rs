//! Multi-language test adapters matching `internal/adapter/{gotest,nextest,junit,pytest,stdio}`
//! plus a strict local `cargotest` adapter for `cargo test --locked`.

use oath_core::types::PlatformRule;
use std::collections::BTreeMap;

pub mod cargotest;
pub mod gotest;
pub mod junit;
pub mod nextest;
pub mod pytest;
pub mod stdio;

/// Reports whether `case_id` is explicitly pre-declared inapplicable for `target_platform`
/// via `rules`. Never infers applicability from skip/ignore output text (R21).
pub fn is_case_platform_exempt(
    case_id: &str,
    target_platform: &str,
    rules: &BTreeMap<String, PlatformRule>,
) -> bool {
    if target_platform.is_empty() || rules.is_empty() {
        return false;
    }
    if let Some(rule) = rules.get(case_id) {
        return !rule.applies_to(target_platform);
    }
    false
}
