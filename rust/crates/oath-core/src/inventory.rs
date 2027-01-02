//! 3-step non-demoting inventory reconciliation (R07, R08, R21, R33),
//! independent per-dimension assurance downgrade checking, and policy weakening checks,
//! matching `internal/policy/policy.go` and `cmd/oath/helpers.go`.

use crate::types::{
    AssuranceDimensions, CaseOutcomeStatus, DiagnosticFinding, GateStatus, Inventory,
    InventoryCase, InventoryReconcileInput, InventoryReconcileResult, OathError, ObservedCase,
    PlatformRule, Policy, REASON_ASSURANCE_DOWNGRADE, REASON_HARD_FLOOR_VIOLATION,
    REASON_MISSING_INDEPENDENT_OBSERVER, REASON_POLICY_VIOLATION, REASON_ZERO_TEST_SUITE,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn diag(reason_code: &str, case_id: &str, path: &str) -> DiagnosticFinding {
    DiagnosticFinding {
        reason_code: reason_code.to_string(),
        case_id: case_id.to_string(),
        path: path.to_string(),
        retryable: false,
        counterexample: String::new(),
    }
}

/// Executes the 3-step non-demoting inventory reconciliation algorithm (R07, R08, R21, R33).
pub fn reconcile_inventory(
    input: &InventoryReconcileInput,
) -> Result<InventoryReconcileResult, OathError> {
    let mut res = InventoryReconcileResult::default();

    // Step 1: inherited = combine(accepted_inventory, signed_requirements),
    // then apply authorized renames while preserving original commitments.
    let mut inherited: BTreeMap<String, InventoryCase> = BTreeMap::new();
    for c in input
        .accepted_inventory
        .cases
        .iter()
        .chain(input.signed_requirements.cases.iter())
    {
        if let Some(existing) = inherited.get(&c.id) {
            let (combined, findings) = combine_inventory_cases(existing, c);
            inherited.insert(c.id.clone(), combined);
            res.downgrade_reasons.extend(findings);
        } else {
            inherited.insert(c.id.clone(), c.clone());
        }
    }

    let mapped_base = apply_authorized_renames(&inherited, &input.authorized_renames)?;

    // Step 2: map observed cases to stable IDs (grouping by ID to detect duplicates).
    let mut observed_by_id: BTreeMap<String, Vec<&ObservedCase>> = BTreeMap::new();
    let mut unclassified_obs = 0usize;
    for obs in &input.observed_cases {
        let id = obs.id.trim();
        if id.is_empty() || obs.id.contains('\0') {
            unclassified_obs += 1;
            res.unclassified_cases.push(obs.id.clone());
            continue;
        }
        observed_by_id.entry(obs.id.clone()).or_default().push(obs);
    }

    // Apply authorized retirements cleanly:
    // - If K is observed AND mandates_absence == true -> FAIL
    // - If K is observed AND mandates_absence == false -> K stays active with ORIGINAL commitment
    // - If K is NOT observed (and applicable on target_platform) -> provably absent, drop from retained
    let mut retained: BTreeMap<String, InventoryCase> = mapped_base.clone();
    let mut failed_set: BTreeSet<String> = BTreeSet::new();
    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    let mut skipped_set: BTreeSet<String> = BTreeSet::new();
    let mut dup_set: BTreeSet<String> = BTreeSet::new();
    let mut incomplete_set: BTreeSet<String> = BTreeSet::new();

    for (retire_id, &mandates_absence) in &input.authorized_retires {
        if observed_by_id.contains_key(retire_id) {
            if mandates_absence {
                failed_set.insert(retire_id.clone());
                res.downgrade_reasons
                    .push(diag(REASON_POLICY_VIOLATION, retire_id, ""));
            }
            continue;
        }
        if let Some(base_case) = mapped_base.get(retire_id) {
            let applicable = input.target_platform.is_empty()
                || base_case.platform_rule.applies_to(&input.target_platform);
            if applicable {
                retained.remove(retire_id);
            }
        }
    }

    // Step 3: combine retained with approved additions and hard floors.
    let mut required: BTreeMap<String, InventoryCase> = retained;
    for add in &input.approved_additions {
        if let Some(existing) = required.get(&add.id) {
            let (combined, findings) = combine_inventory_cases(existing, add);
            required.insert(add.id.clone(), combined);
            res.downgrade_reasons.extend(findings);
        } else {
            required.insert(add.id.clone(), add.clone());
        }
    }

    let mut default_profile = if !input.accepted_inventory.profile.is_empty() {
        input.accepted_inventory.profile.clone()
    } else {
        input.signed_requirements.profile.clone()
    };
    let hard_floors = input
        .policy
        .as_ref()
        .map(|p| &p.hard_floors)
        .cloned()
        .unwrap_or_default();
    let default_new_floor = input
        .policy
        .as_ref()
        .map(|p| &p.default_new_case_floor)
        .cloned()
        .unwrap_or_default();
    let pre_declared = input
        .policy
        .as_ref()
        .and_then(|p| p.pre_declared_platform_map.as_ref());
    if default_profile.is_empty()
        && let Some(pol) = &input.policy
    {
        default_profile = pol.default_profile.clone();
    }

    for (id, c) in required.iter_mut() {
        if c.platform_rule
            .required_platforms
            .as_ref()
            .is_none_or(Vec::is_empty)
            && c.platform_rule
                .excluded_platforms
                .as_ref()
                .is_none_or(Vec::is_empty)
            && let Some(rule) = pre_declared.and_then(|m| m.get(id))
        {
            c.platform_rule = rule.clone();
        }
        // Pass hard_floors as `a` so hard floors ALWAYS win on conflict (P0-10).
        let (combined, comb_findings) = combine_assurance(&hard_floors, &c.commitment);
        for mut f in comb_findings {
            f.case_id = id.clone();
            f.reason_code = REASON_HARD_FLOOR_VIOLATION.to_string();
            res.downgrade_reasons.push(f);
        }
        c.commitment = combined;
    }

    // new_cases = observed \ dom(required)
    let mut must_pass: BTreeMap<String, InventoryCase> = required.clone();
    for (id, obs_list) in &observed_by_id {
        if required.contains_key(id) {
            continue;
        }
        if input.authorized_retires.get(id) == Some(&true) {
            continue;
        }
        if input.policy.is_none() {
            res.unclassified_cases.push(id.clone());
            continue;
        }
        let obs = obs_list[0];
        let (comm, comb_findings) = combine_assurance(&hard_floors, &default_new_floor);
        for mut f in comb_findings {
            f.case_id = id.clone();
            f.reason_code = REASON_HARD_FLOOR_VIOLATION.to_string();
            res.downgrade_reasons.push(f);
        }
        let pr = pre_declared
            .and_then(|m| m.get(id))
            .cloned()
            .unwrap_or_default();
        must_pass.insert(
            id.clone(),
            InventoryCase {
                id: id.clone(),
                suite: obs.package.clone(),
                leaf: obs.leaf.clone(),
                param_id: String::new(),
                purpose: obs.purpose.clone(),
                profile: default_profile.clone(),
                platform_rule: pr,
                commitment: comm,
                claim_ids: None,
            },
        );
    }

    // Check every applicable case in must_pass executed and passed exactly once.
    for (id, c) in &must_pass {
        if !input.target_platform.is_empty() && !c.platform_rule.applies_to(&input.target_platform) {
            continue;
        }
        let Some(obs_list) = observed_by_id.get(id) else {
            missing_set.insert(id.clone());
            continue;
        };
        if obs_list.len() > 1 {
            dup_set.insert(id.clone());
            continue;
        }
        let obs = obs_list[0];
        // Require exact platform match whenever target_platform is specified (P1-07).
        if !input.target_platform.is_empty() && obs.platform != input.target_platform {
            missing_set.insert(id.clone());
            continue;
        }
        // Require matching purpose when the obligation specifies a purpose (P1-07).
        if !c.purpose.is_empty() && obs.purpose != c.purpose {
            res.downgrade_reasons
                .push(diag(REASON_ASSURANCE_DOWNGRADE, id, "purpose"));
            incomplete_set.insert(id.clone());
            continue;
        }
        // Candidate-only self-reports cannot discharge independent oracle commitments.
        if (input.observed_by_candidate || !obs.independent)
            && !c.commitment.oracle_independence.is_empty()
            && c.commitment.oracle_independence != "candidate_self"
        {
            res.downgrade_reasons
                .push(diag(REASON_MISSING_INDEPENDENT_OBSERVER, id, ""));
        }
        match obs.status {
            CaseOutcomeStatus::Pass => {
                if obs.terminal_count.0 == 0 {
                    incomplete_set.insert(id.clone());
                } else if obs.terminal_count.0 > 1 {
                    dup_set.insert(id.clone());
                }
            }
            CaseOutcomeStatus::Skip => {
                skipped_set.insert(id.clone());
            }
            CaseOutcomeStatus::Missing => {
                missing_set.insert(id.clone());
            }
            CaseOutcomeStatus::Duplicate => {
                dup_set.insert(id.clone());
            }
            CaseOutcomeStatus::Incomplete => {
                incomplete_set.insert(id.clone());
            }
            CaseOutcomeStatus::Fail
            | CaseOutcomeStatus::Xfail
            | CaseOutcomeStatus::Xpass
            | CaseOutcomeStatus::BuildFail => {
                failed_set.insert(id.clone());
            }
        }
    }

    // Zero-test suite NEVER passes reconciliation on candidate C (P0-06).
    if input.observed_cases.is_empty() {
        res.downgrade_reasons
            .push(diag(REASON_ZERO_TEST_SUITE, "", ""));
    }

    res.expected_inventory = Inventory {
        schema_version: input.accepted_inventory.schema_version.clone(),
        profile: default_profile.clone(),
        platform: input.target_platform.clone(),
        cases: required.into_values().collect(),
    };
    res.next_inventory = Inventory {
        schema_version: input.accepted_inventory.schema_version.clone(),
        profile: default_profile,
        platform: input.target_platform.clone(),
        cases: must_pass.into_values().collect(),
    };

    res.missing_cases = missing_set.into_iter().collect();
    res.failed_cases = failed_set.into_iter().collect();
    res.skipped_cases = skipped_set.into_iter().collect();
    res.duplicate_cases = dup_set.into_iter().collect();
    res.incomplete_cases = incomplete_set.into_iter().collect();
    let _ = unclassified_obs;
    res.unclassified_cases.sort();

    res.passed = res.missing_cases.is_empty()
        && res.failed_cases.is_empty()
        && res.skipped_cases.is_empty()
        && res.duplicate_cases.is_empty()
        && res.incomplete_cases.is_empty()
        && res.unclassified_cases.is_empty()
        && res.downgrade_reasons.is_empty();

    Ok(res)
}

/// Applies authorized renames while preserving original commitments and rejecting
/// empty IDs, self-renames, missing sources, rename chains, and target collisions.
pub fn apply_authorized_renames(
    inherited: &BTreeMap<String, InventoryCase>,
    renames: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, InventoryCase>, OathError> {
    if renames.is_empty() {
        return Ok(inherited.clone());
    }
    let mut targets: HashMap<&str, &str> = HashMap::with_capacity(renames.len());
    for (old_id, new_id) in renames {
        if old_id.trim().is_empty() || new_id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("invalid empty rename mapping {old_id:?} -> {new_id:?}"),
                false,
            ));
        }
        if old_id == new_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("self-rename is ambiguous: {old_id:?}"),
                false,
            ));
        }
        if !inherited.contains_key(old_id) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("rename source {old_id:?} not found in inherited inventory"),
                false,
            ));
        }
        if let Some(prev_old) = targets.insert(new_id.as_str(), old_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("rename collision: both {prev_old:?} and {old_id:?} map to {new_id:?}"),
                false,
            ));
        }
    }
    for (old_id, new_id) in renames {
        if renames.contains_key(new_id) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("ambiguous rename chain involving {old_id:?} -> {new_id:?}"),
                false,
            ));
        }
        if inherited.contains_key(new_id) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("rename collision: target {new_id:?} already exists in inherited inventory"),
                false,
            ));
        }
    }

    let mut out = BTreeMap::new();
    for (id, c) in inherited {
        let mut cloned = c.clone();
        if let Some(new_id) = renames.get(id) {
            cloned.id = new_id.clone();
            out.insert(new_id.clone(), cloned);
        } else {
            out.insert(id.clone(), cloned);
        }
    }
    Ok(out)
}

/// Checks every assurance dimension independently (R07).
/// Greater depth or coverage NEVER compensates for weaker isolation or independence.
pub fn check_assurance_downgrade(
    committed: &AssuranceDimensions,
    observed: &AssuranceDimensions,
    hard_floor: &AssuranceDimensions,
) -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();
    check_assurance_target(committed, observed, REASON_ASSURANCE_DOWNGRADE, &mut findings);
    check_assurance_target(hard_floor, observed, REASON_HARD_FLOOR_VIOLATION, &mut findings);
    findings
}

fn check_assurance_target(
    target: &AssuranceDimensions,
    observed: &AssuranceDimensions,
    reason: &str,
    findings: &mut Vec<DiagnosticFinding>,
) {
    if observed.min_isolation_tier < target.min_isolation_tier {
        findings.push(diag(reason, "", "min_isolation_tier"));
    }
    if target.require_verified_tier2 && !observed.require_verified_tier2 {
        findings.push(diag(reason, "", "require_verified_tier2"));
    }
    if !target.oracle_independence.is_empty()
        && !oracle_meets_or_exceeds(&observed.oracle_independence, &target.oracle_independence)
    {
        findings.push(diag(reason, "", "oracle_independence"));
    }
    if !target.evidence_kind.is_empty() && observed.evidence_kind != target.evidence_kind {
        findings.push(diag(reason, "", "evidence_kind"));
    }
    if !target.coverage_mode.is_empty() {
        let tr = coverage_mode_rank(&target.coverage_mode);
        let or = coverage_mode_rank(&observed.coverage_mode);
        if or < 0 || or < tr {
            findings.push(diag(reason, "", "coverage_mode"));
        }
    }
    if observed.min_bound < target.min_bound {
        findings.push(diag(reason, "", "min_bound"));
    }
    if target.replay_required && !observed.replay_required {
        findings.push(diag(reason, "", "replay_required"));
    }
    if let Some(allowed) = &target.allowed_assumptions
        && !is_subset_opt(observed.allowed_assumptions.as_deref(), allowed)
    {
        findings.push(diag(reason, "", "allowed_assumptions"));
    }
    if let Some(allowed) = &target.allowed_axioms
        && !is_subset_opt(observed.allowed_axioms.as_deref(), allowed)
    {
        findings.push(diag(reason, "", "allowed_axioms"));
    }
    if let Some(req_checkers) = &target.qualified_checkers
        && !req_checkers.is_empty()
    {
        let obs_checkers = observed.qualified_checkers.as_deref().unwrap_or(&[]);
        if obs_checkers.is_empty() || !is_subset(obs_checkers, req_checkers) {
            findings.push(diag(reason, "", "qualified_checkers"));
        }
    }
    if !target.toolchain_constraint.is_empty()
        && observed.toolchain_constraint != target.toolchain_constraint
    {
        findings.push(diag(reason, "", "toolchain_constraint"));
    }
    if !target.proof_format.is_empty() && observed.proof_format != target.proof_format {
        findings.push(diag(reason, "", "proof_format"));
    }
    if target.provenance_required && !observed.provenance_required {
        findings.push(diag(reason, "", "provenance_required"));
    }
    if target.freshness_required && !observed.freshness_required {
        findings.push(diag(reason, "", "freshness_required"));
    }
    if target.raw_digests_required && !observed.raw_digests_required {
        findings.push(diag(reason, "", "raw_digests_required"));
    }
}

fn is_valid_oracle_independence(s: &str) -> bool {
    s == "proof_replay" || oracle_test_chain_rank(s) >= 0
}

fn oracle_test_chain_rank(s: &str) -> i32 {
    match s {
        "candidate_self" => 0,
        "protected_pinned" => 1,
        "protected_blackbox" => 2,
        "held_out" => 3,
        _ => -1,
    }
}

/// Enforces the strict partial order on oracle independence (P1-21):
/// `candidate_self < protected_pinned < protected_blackbox < held_out`, while
/// `proof_replay` is incomparable with test-only oracles.
pub fn oracle_meets_or_exceeds(observed: &str, target: &str) -> bool {
    if !is_valid_oracle_independence(observed) || !is_valid_oracle_independence(target) {
        return false;
    }
    if observed == target {
        return true;
    }
    if target == "proof_replay" || observed == "proof_replay" {
        return false;
    }
    oracle_test_chain_rank(observed) >= oracle_test_chain_rank(target)
}

/// Orders coverage modes: `sampled (1) < bounded (2) < enumerated (3)`.
pub fn coverage_mode_rank(s: &str) -> i32 {
    match s {
        "sampled" => 1,
        "bounded" => 2,
        "enumerated" => 3,
        _ => -1,
    }
}

fn is_subset_opt(sub: Option<&[String]>, super_set: &[String]) -> bool {
    match sub {
        None | Some([]) => true,
        Some(items) => is_subset(items, super_set),
    }
}

fn is_subset(sub: &[String], super_set: &[String]) -> bool {
    if sub.is_empty() {
        return true;
    }
    let allowed: HashSet<&str> = super_set.iter().map(String::as_str).collect();
    sub.iter().all(|s| allowed.contains(s.as_str()))
}

fn intersect_strings(a: &[String], b: &[String]) -> Vec<String> {
    let set_b: HashSet<&str> = b.iter().map(String::as_str).collect();
    let mut out: BTreeSet<String> = BTreeSet::new();
    for s in a {
        if set_b.contains(s.as_str()) {
            out.insert(s.clone());
        }
    }
    out.into_iter().collect()
}

/// Combines two assurance dimension sets monotonically; on incomparable conflict,
/// `a` wins (so passing `hard_floors` as `a` preserves hard floors per P0-10).
pub fn combine_assurance(
    a: &AssuranceDimensions,
    b: &AssuranceDimensions,
) -> (AssuranceDimensions, Vec<DiagnosticFinding>) {
    let mut findings = Vec::new();
    let mut out = a.clone();

    if b.min_isolation_tier > out.min_isolation_tier {
        out.min_isolation_tier = b.min_isolation_tier;
    }
    out.require_verified_tier2 = a.require_verified_tier2 || b.require_verified_tier2;

    if a.oracle_independence.is_empty() {
        out.oracle_independence = b.oracle_independence.clone();
    } else if b.oracle_independence.is_empty()
        || oracle_meets_or_exceeds(&a.oracle_independence, &b.oracle_independence)
    {
        out.oracle_independence = a.oracle_independence.clone();
    } else if oracle_meets_or_exceeds(&b.oracle_independence, &a.oracle_independence) {
        out.oracle_independence = b.oracle_independence.clone();
    } else {
        findings.push(diag(REASON_ASSURANCE_DOWNGRADE, "", "oracle_independence"));
    }

    if !a.evidence_kind.is_empty()
        && !b.evidence_kind.is_empty()
        && a.evidence_kind != b.evidence_kind
    {
        findings.push(diag(REASON_ASSURANCE_DOWNGRADE, "", "evidence_kind"));
    } else if a.evidence_kind.is_empty() {
        out.evidence_kind = b.evidence_kind.clone();
    }

    if !b.coverage_mode.is_empty()
        && (a.coverage_mode.is_empty()
            || coverage_mode_rank(&b.coverage_mode) > coverage_mode_rank(&a.coverage_mode))
    {
        out.coverage_mode = b.coverage_mode.clone();
    }

    if b.min_bound > out.min_bound {
        out.min_bound = b.min_bound;
    }
    out.replay_required = a.replay_required || b.replay_required;

    out.allowed_assumptions = match (&a.allowed_assumptions, &b.allowed_assumptions) {
        (Some(sa), Some(sb)) => Some(intersect_strings(sa, sb)),
        (None, Some(sb)) => Some(sb.clone()),
        (Some(sa), None) => Some(sa.clone()),
        (None, None) => None,
    };
    out.allowed_axioms = match (&a.allowed_axioms, &b.allowed_axioms) {
        (Some(sa), Some(sb)) => Some(intersect_strings(sa, sb)),
        (None, Some(sb)) => Some(sb.clone()),
        (Some(sa), None) => Some(sa.clone()),
        (None, None) => None,
    };
    out.qualified_checkers = match (&a.qualified_checkers, &b.qualified_checkers) {
        (Some(sa), Some(sb)) if !sa.is_empty() && !sb.is_empty() => {
            let inter = intersect_strings(sa, sb);
            if inter.is_empty() {
                findings.push(diag(REASON_ASSURANCE_DOWNGRADE, "", "qualified_checkers"));
            }
            Some(inter)
        }
        (_, Some(sb)) if !sb.is_empty() => Some(sb.clone()),
        (Some(sa), _) if !sa.is_empty() => Some(sa.clone()),
        _ => None,
    };

    if !a.toolchain_constraint.is_empty()
        && !b.toolchain_constraint.is_empty()
        && a.toolchain_constraint != b.toolchain_constraint
    {
        findings.push(diag(REASON_ASSURANCE_DOWNGRADE, "", "toolchain_constraint"));
    } else if a.toolchain_constraint.is_empty() {
        out.toolchain_constraint = b.toolchain_constraint.clone();
    }

    if !a.proof_format.is_empty() && !b.proof_format.is_empty() && a.proof_format != b.proof_format
    {
        findings.push(diag(REASON_ASSURANCE_DOWNGRADE, "", "proof_format"));
    } else if a.proof_format.is_empty() {
        out.proof_format = b.proof_format.clone();
    }

    out.provenance_required = a.provenance_required || b.provenance_required;
    out.freshness_required = a.freshness_required || b.freshness_required;
    out.raw_digests_required = a.raw_digests_required || b.raw_digests_required;
    (out, findings)
}

/// Combines two inventory cases sharing the same ID without demoting commitments
/// or silently dropping platform rules/purposes (P1-07).
pub fn combine_inventory_cases(
    a: &InventoryCase,
    b: &InventoryCase,
) -> (InventoryCase, Vec<DiagnosticFinding>) {
    let (comm, mut findings) = combine_assurance(&a.commitment, &b.commitment);
    for f in &mut findings {
        f.case_id = a.id.clone();
    }
    let mut out = a.clone();
    out.commitment = comm;
    if out.suite.is_empty() {
        out.suite = b.suite.clone();
    }
    if out.leaf.is_empty() {
        out.leaf = b.leaf.clone();
    }
    if out.param_id.is_empty() {
        out.param_id = b.param_id.clone();
    }
    if out.purpose.is_empty() {
        out.purpose = b.purpose.clone();
    } else if !b.purpose.is_empty() && b.purpose != out.purpose {
        findings.push(diag(REASON_POLICY_VIOLATION, &a.id, "purpose"));
    }
    if out.profile.is_empty() {
        out.profile = b.profile.clone();
    } else if !b.profile.is_empty() && b.profile != out.profile {
        findings.push(diag(REASON_POLICY_VIOLATION, &a.id, "profile"));
    }

    let mut req_set: BTreeSet<String> = BTreeSet::new();
    for p in a
        .platform_rule
        .required_platforms
        .iter()
        .flatten()
        .chain(b.platform_rule.required_platforms.iter().flatten())
    {
        req_set.insert(p.clone());
    }
    let mut exc_set: BTreeSet<String> = BTreeSet::new();
    for p in a
        .platform_rule
        .excluded_platforms
        .iter()
        .flatten()
        .chain(b.platform_rule.excluded_platforms.iter().flatten())
    {
        exc_set.insert(p.clone());
    }
    if req_set.iter().any(|p| exc_set.contains(p)) {
        findings.push(diag(REASON_POLICY_VIOLATION, &a.id, "platform_rule"));
    }
    out.platform_rule = PlatformRule {
        required_platforms: if req_set.is_empty() {
            None
        } else {
            Some(req_set.into_iter().collect())
        },
        excluded_platforms: if exc_set.is_empty() {
            None
        } else {
            Some(exc_set.into_iter().collect())
        },
    };

    let mut claim_set: BTreeSet<String> = BTreeSet::new();
    for cid in a
        .claim_ids
        .iter()
        .flatten()
        .chain(b.claim_ids.iter().flatten())
    {
        claim_set.insert(cid.clone());
    }
    out.claim_ids = if claim_set.is_empty() {
        None
    } else {
        Some(claim_set.into_iter().collect())
    };
    (out, findings)
}

/// Reports whether `override_pol` weakens any mandatory control or floor relative
/// to `base` (docs/SPEC.md §1, R01, R07; ported from `cmd/oath/helpers.go`).
pub fn is_policy_weaker(base: Option<&Policy>, override_pol: Option<&Policy>) -> bool {
    let (Some(base), Some(ov)) = (base, override_pol) else {
        return false;
    };
    if ov.strict_mode != base.strict_mode && !ov.strict_mode {
        return true;
    }
    if ov.require_personal_sig != base.require_personal_sig && !ov.require_personal_sig {
        return true;
    }
    if ov.required_review_quorum < base.required_review_quorum {
        return true;
    }
    if ov.trust_epoch < base.trust_epoch {
        return true;
    }
    if !base.allow_submodules && ov.allow_submodules {
        return true;
    }
    if !base.allow_lfs && ov.allow_lfs {
        return true;
    }
    if !base.allow_solo_maintainer && ov.allow_solo_maintainer {
        return true;
    }
    if !base.allow_multi_assignment && ov.allow_multi_assignment {
        return true;
    }
    if !base.allow_cross_job_import && ov.allow_cross_job_import {
        return true;
    }
    if !base.allow_selective_reuse && ov.allow_selective_reuse {
        return true;
    }
    if !base.salt.is_empty() && ov.salt != base.salt {
        return true;
    }
    if let Some(base_prof) = &base.required_profiles
        && !base_prof.is_empty()
        && !is_subset_opt(Some(base_prof.as_slice()), ov.required_profiles.as_deref().unwrap_or(&[]))
    {
        return true;
    }
    if let Some(base_ver) = &base.required_verifiers
        && !base_ver.is_empty()
        && !is_subset_opt(
            Some(base_ver.as_slice()),
            ov.required_verifiers.as_deref().unwrap_or(&[]),
        )
    {
        return true;
    }
    if !check_assurance_downgrade(&base.hard_floors, &ov.hard_floors, &base.hard_floors).is_empty()
    {
        return true;
    }
    if !check_assurance_downgrade(
        &base.default_new_case_floor,
        &ov.default_new_case_floor,
        &base.hard_floors,
    )
    .is_empty()
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::parse_policy;
    use crate::types::{Counter, IsolationTier};

    fn test_policy() -> Policy {
        let raw = r#"{
            "schema_version": "oath.policy/v1",
            "project_id": "github.com/example/oath",
            "target_ref": "refs/heads/main",
            "mode": "B1",
            "strict_mode": true,
            "trust_epoch": "1",
            "salt": "0123456789abcdef0123456789abcdef",
            "default_profile": "go-core",
            "required_profiles": ["go-core"],
            "required_verifiers": ["gotest"],
            "hard_floors": {
                "min_isolation_tier": 2,
                "require_verified_tier2": true,
                "oracle_independence": "protected_blackbox",
                "evidence_kind": "go_test_json"
            },
            "default_new_case_floor": {
                "min_isolation_tier": 2,
                "require_verified_tier2": true,
                "oracle_independence": "protected_blackbox",
                "evidence_kind": "go_test_json"
            },
            "required_review_quorum": "1",
            "require_personal_sig": true
        }"#;
        parse_policy(raw.as_bytes()).unwrap()
    }

    #[test]
    fn reconcile_inventory_non_demoting_r07_r08_r21_r33() {
        let pol = test_policy();
        let high = AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier3 as i32,
            require_verified_tier2: true,
            oracle_independence: "held_out".into(),
            evidence_kind: "go_test_json".into(),
            coverage_mode: "enumerated".into(),
            min_bound: Counter(100),
            replay_required: true,
            provenance_required: true,
            freshness_required: true,
            raw_digests_required: true,
            ..Default::default()
        };
        let base_inv = Inventory {
            schema_version: "oath.inv/v1".into(),
            profile: "go-core".into(),
            platform: "linux/amd64".into(),
            cases: vec![
                InventoryCase {
                    id: "pkg/TestKeep".into(),
                    commitment: high.clone(),
                    ..Default::default()
                },
                InventoryCase {
                    id: "pkg/TestOldName".into(),
                    commitment: high.clone(),
                    ..Default::default()
                },
                InventoryCase {
                    id: "pkg/TestRetireAbsent".into(),
                    commitment: high.clone(),
                    ..Default::default()
                },
                InventoryCase {
                    id: "pkg/TestWinOnly".into(),
                    platform_rule: PlatformRule {
                        required_platforms: Some(vec!["windows/amd64".into()]),
                        excluded_platforms: None,
                    },
                    commitment: high,
                    ..Default::default()
                },
            ],
        };

        let obs = |id: &str| ObservedCase {
            id: id.into(),
            package: String::new(),
            test: String::new(),
            leaf: String::new(),
            purpose: String::new(),
            status: CaseOutcomeStatus::Pass,
            duration_ms: Counter(1),
            terminal_count: Counter(1),
            platform: "linux/amd64".into(),
            independent: true,
            event_id: String::new(),
            diagnostic: String::new(),
        };

        let res = reconcile_inventory(&InventoryReconcileInput {
            policy: Some(pol.clone()),
            target_platform: "linux/amd64".into(),
            accepted_inventory: base_inv.clone(),
            authorized_renames: BTreeMap::from([(
                "pkg/TestOldName".into(),
                "pkg/TestNewName".into(),
            )]),
            authorized_retires: BTreeMap::from([
                ("pkg/TestKeep".into(), false),
                ("pkg/TestRetireAbsent".into(), false),
            ]),
            observed_cases: vec![
                obs("pkg/TestKeep"),
                obs("pkg/TestNewName"),
                obs("pkg/TestNewAdded"),
            ],
            ..Default::default()
        })
        .unwrap();
        assert!(res.passed, "expected pass, got {res:?}");
        let by_id: HashMap<&str, &InventoryCase> = res
            .next_inventory
            .cases
            .iter()
            .map(|c| (c.id.as_str(), c))
            .collect();
        assert!(!by_id.contains_key("pkg/TestRetireAbsent"));
        assert_eq!(by_id["pkg/TestKeep"].commitment.min_isolation_tier, 3);
        assert_eq!(by_id["pkg/TestKeep"].commitment.min_bound, Counter(100));
        assert_eq!(by_id["pkg/TestKeep"].commitment.oracle_independence, "held_out");
        assert_eq!(by_id["pkg/TestNewName"].commitment.min_isolation_tier, 3);
        assert_eq!(by_id["pkg/TestNewAdded"].commitment.min_isolation_tier, 2);
        assert_eq!(
            by_id["pkg/TestNewAdded"].commitment.oracle_independence,
            "protected_blackbox"
        );

        // mandatesAbsence=true while still observed MUST fail.
        let res_abs = reconcile_inventory(&InventoryReconcileInput {
            policy: Some(pol.clone()),
            target_platform: "linux/amd64".into(),
            accepted_inventory: base_inv.clone(),
            authorized_renames: BTreeMap::from([(
                "pkg/TestOldName".into(),
                "pkg/TestNewName".into(),
            )]),
            authorized_retires: BTreeMap::from([("pkg/TestKeep".into(), true)]),
            observed_cases: vec![
                obs("pkg/TestKeep"),
                obs("pkg/TestNewName"),
                obs("pkg/TestRetireAbsent"),
            ],
            ..Default::default()
        })
        .unwrap();
        assert!(!res_abs.passed && !res_abs.failed_cases.is_empty());

        // Rename collision rejected.
        assert!(reconcile_inventory(&InventoryReconcileInput {
            policy: Some(pol.clone()),
            accepted_inventory: base_inv,
            authorized_renames: BTreeMap::from([(
                "pkg/TestOldName".into(),
                "pkg/TestKeep".into(),
            )]),
            ..Default::default()
        })
        .is_err());

        // Skip, duplicate, unclassified, and candidate-only self-report all fail.
        let mut skip_obs = obs("a");
        skip_obs.status = CaseOutcomeStatus::Skip;
        skip_obs.independent = false;
        let mut dup_obs = obs("b");
        dup_obs.terminal_count = Counter(2);
        dup_obs.independent = false;
        let mut empty_obs = obs("");
        empty_obs.independent = false;
        let res_bad = reconcile_inventory(&InventoryReconcileInput {
            policy: Some(pol),
            target_platform: "linux/amd64".into(),
            accepted_inventory: Inventory {
                cases: vec![
                    InventoryCase {
                        id: "a".into(),
                        commitment: pol_hf(),
                        ..Default::default()
                    },
                    InventoryCase {
                        id: "b".into(),
                        commitment: pol_hf(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            observed_by_candidate: true,
            observed_cases: vec![skip_obs, dup_obs, empty_obs],
            ..Default::default()
        })
        .unwrap();
        assert!(
            !res_bad.passed
                && res_bad.skipped_cases.len() == 1
                && res_bad.duplicate_cases.len() == 1
                && res_bad.unclassified_cases.len() == 1
                && !res_bad.downgrade_reasons.is_empty()
        );
    }

    fn pol_hf() -> AssuranceDimensions {
        AssuranceDimensions {
            min_isolation_tier: 3,
            oracle_independence: "held_out".into(),
            ..Default::default()
        }
    }

    #[test]
    fn check_assurance_downgrade_r07_and_oracle_partial_order_p121() {
        let committed = AssuranceDimensions {
            min_isolation_tier: 2,
            require_verified_tier2: true,
            oracle_independence: "protected_blackbox".into(),
            evidence_kind: "go_test_json".into(),
            coverage_mode: "enumerated".into(),
            min_bound: Counter(10),
            replay_required: true,
            allowed_assumptions: Some(vec!["a1".into()]),
            allowed_axioms: Some(vec!["propext".into(), "Quot.sound".into()]),
            qualified_checkers: Some(vec!["gotest-v1".into()]),
            toolchain_constraint: "go1.27.5".into(),
            proof_format: "alethe".into(),
            provenance_required: true,
            freshness_required: true,
            raw_digests_required: true,
        };
        let hard_floor = AssuranceDimensions {
            min_isolation_tier: 2,
            require_verified_tier2: true,
            oracle_independence: "protected_pinned".into(),
            min_bound: Counter(5),
            ..Default::default()
        };
        assert!(check_assurance_downgrade(&committed, &committed, &hard_floor).is_empty());

        let mut weak_iso = committed.clone();
        weak_iso.min_isolation_tier = 1;
        weak_iso.min_bound = Counter(999_999);
        assert!(check_assurance_downgrade(&committed, &weak_iso, &hard_floor).len() >= 2);

        let weak_multi = AssuranceDimensions {
            allowed_assumptions: Some(vec!["a1".into(), "unapproved".into()]),
            allowed_axioms: Some(vec!["propext".into(), "sorryAx".into()]),
            qualified_checkers: Some(vec!["rogue".into()]),
            replay_required: false,
            oracle_independence: "candidate_self".into(),
            coverage_mode: "sampled".into(),
            provenance_required: false,
            freshness_required: false,
            raw_digests_required: false,
            toolchain_constraint: "go1.20".into(),
            proof_format: "none".into(),
            evidence_kind: "stdout".into(),
            ..committed.clone()
        };
        assert!(check_assurance_downgrade(&committed, &weak_multi, &hard_floor).len() >= 12);

        // P1-21 partial order.
        assert!(oracle_meets_or_exceeds("held_out", "protected_blackbox"));
        assert!(oracle_meets_or_exceeds("proof_replay", "proof_replay"));
        assert!(!oracle_meets_or_exceeds("held_out", "proof_replay"));
        assert!(!oracle_meets_or_exceeds("proof_replay", "protected_blackbox"));
        assert!(!oracle_meets_or_exceeds("proof_replay", "held_out"));
    }

    #[test]
    fn zero_test_hard_floor_platform_purpose_and_is_policy_weaker() {
        let pol = test_policy();
        let r_zero = reconcile_inventory(&InventoryReconcileInput {
            policy: Some(pol.clone()),
            target_platform: "linux/amd64".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(!r_zero.passed);
        assert!(r_zero
            .downgrade_reasons
            .iter()
            .any(|f| f.reason_code == REASON_ZERO_TEST_SUITE));

        // Hard floor conflict keeps hard floor value.
        let r_conflict = reconcile_inventory(&InventoryReconcileInput {
            policy: Some(pol.clone()),
            target_platform: "linux/amd64".into(),
            accepted_inventory: Inventory {
                cases: vec![InventoryCase {
                    id: "pkg/TestConflict".into(),
                    commitment: AssuranceDimensions {
                        evidence_kind: "fake_stdout".into(),
                        oracle_independence: "protected_blackbox".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                }],
                ..Default::default()
            },
            observed_cases: vec![ObservedCase {
                id: "pkg/TestConflict".into(),
                package: String::new(),
                test: String::new(),
                leaf: String::new(),
                purpose: String::new(),
                status: CaseOutcomeStatus::Pass,
                duration_ms: Counter(1),
                terminal_count: Counter(1),
                platform: "linux/amd64".into(),
                independent: true,
                event_id: String::new(),
                diagnostic: String::new(),
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(!r_conflict.passed);
        assert_eq!(
            r_conflict.downgrade_reasons[0].reason_code,
            REASON_HARD_FLOOR_VIOLATION
        );
        assert_eq!(
            r_conflict.next_inventory.cases[0].commitment.evidence_kind,
            "go_test_json"
        );

        // is_policy_weaker checks.
        assert!(!is_policy_weaker(Some(&pol), Some(&pol)));
        let mut weaker = pol.clone();
        weaker.strict_mode = false;
        assert!(is_policy_weaker(Some(&pol), Some(&weaker)));
        let mut weaker_salt = pol.clone();
        weaker_salt.salt = "different".into();
        assert!(is_policy_weaker(Some(&pol), Some(&weaker_salt)));
    }
}
