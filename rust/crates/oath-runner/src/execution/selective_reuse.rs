//! Conservative selective-reuse planner (R35, R05, R11, R17).

use oath_core::types::{
    GateStatus, OathError, Policy, REASON_DUPLICATE_TERMINAL_EVENT,
    REASON_INVALID_SIGNATURE_OR_SCHEMA,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Maps a subject or dependency node ID to its direct dependencies.
pub type DependencyGraph = BTreeMap<String, Vec<String>>;

/// Describes one execution group's checked subjects and direct dependencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReuseGroup {
    pub id: String,
    pub subjects: Vec<String>,
    pub direct_deps: Vec<String>,
}

/// Records a proven independence relation between `group_a` and `group_b`.
/// `proof_digest` must be a valid 64-hex SHA-256 digest and the two groups must
/// not share any subject or transitive dependency (fail-closed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndependentPair {
    pub group_a: String,
    pub group_b: String,
    pub proof_digest: String,
}

/// Supplies old/new dependency graphs, changed subjects, and proven independence pairs.
#[derive(Debug, Clone, Default)]
pub struct SelectiveReuseInput {
    pub policy: Option<Policy>,
    pub old_deps: DependencyGraph,
    pub new_deps: DependencyGraph,
    pub changed_subjects: Vec<String>,
    pub changed_deps: Vec<String>,
    pub proven_independent_pairs: Vec<IndependentPair>,
    pub groups: Vec<ReuseGroup>,
}

/// States whether a group may reuse prior valid evidence or must be re-executed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupReuseDecision {
    pub group_id: String,
    pub must_recheck: bool,
    pub can_reuse: bool,
    pub reasons: Vec<String>,
    pub old_transitive_deps: Vec<String>,
    pub new_transitive_deps: Vec<String>,
}

/// Per-group reuse decisions across all groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectiveReusePlan {
    pub decisions: BTreeMap<String, GroupReuseDecision>,
    pub recheck_groups: Vec<String>,
    pub reusable_groups: Vec<String>,
}

/// Conservatively widens re-execution whenever dependencies change (including
/// internal edge mutations) or independence from an affected group is uncertain,
/// unproven, or contradicted by shared nodes (R35).
#[derive(Debug, Default, Clone, Copy)]
pub struct SelectiveReuseDecider;

impl SelectiveReuseDecider {
    pub fn new() -> Self {
        Self
    }

    /// Computes which groups MUST be rechecked and which groups may safely reuse prior valid results.
    pub fn decide(&self, input: &SelectiveReuseInput) -> Result<SelectiveReusePlan, OathError> {
        if input.groups.is_empty() {
            return Ok(SelectiveReusePlan::default());
        }

        let mut seen = BTreeSet::new();
        for g in &input.groups {
            if g.id.trim().is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "reuse group ID must not be empty",
                    false,
                ));
            }
            if g.id.as_bytes().contains(&0) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "reuse group ID must not contain NUL byte",
                    false,
                ));
            }
            if !seen.insert(g.id.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_DUPLICATE_TERMINAL_EVENT,
                    format!("duplicate reuse group ID {:?}", g.id),
                    false,
                ));
            }
        }

        let mut plan = SelectiveReusePlan::default();

        // If selective reuse is not enabled by policy, fail closed and recheck every group.
        if input
            .policy
            .as_ref()
            .is_none_or(|p| !p.allow_selective_reuse)
        {
            for g in &input.groups {
                let (old_closure, _) = compute_transitive_closure(g, &input.old_deps);
                let (new_closure, _) = compute_transitive_closure(g, &input.new_deps);
                plan.decisions.insert(
                    g.id.clone(),
                    GroupReuseDecision {
                        group_id: g.id.clone(),
                        must_recheck: true,
                        can_reuse: false,
                        reasons: vec!["selective_reuse_disabled".to_string()],
                        old_transitive_deps: old_closure,
                        new_transitive_deps: new_closure,
                    },
                );
                plan.recheck_groups.push(g.id.clone());
            }
            plan.recheck_groups.sort();
            return Ok(plan);
        }

        let mut changed_set = BTreeSet::new();
        for s in input
            .changed_subjects
            .iter()
            .chain(input.changed_deps.iter())
        {
            if !s.trim().is_empty() {
                changed_set.insert(s.as_str());
            }
        }

        // Step 1: determine directly affected groups using full transitive closures
        // AND full induced reachable edge sets on BOTH graphs.
        let mut recheck: BTreeMap<String, bool> = BTreeMap::new();
        let mut reasons: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut old_closures: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut new_closures: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut footprints: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for g in &input.groups {
            let (old_c, old_edges) = compute_transitive_closure(g, &input.old_deps);
            let (new_c, new_edges) = compute_transitive_closure(g, &input.new_deps);

            let mut fp = BTreeSet::new();
            for s in &g.subjects {
                fp.insert(s.clone());
            }
            for dep in &old_c {
                fp.insert(dep.clone());
            }
            for dep in &new_c {
                fp.insert(dep.clone());
            }
            footprints.insert(g.id.clone(), fp);

            let g_reasons = reasons.entry(g.id.clone()).or_default();
            if g.subjects.is_empty() {
                recheck.insert(g.id.clone(), true);
                g_reasons.insert("empty_group_subjects".to_string());
                old_closures.insert(g.id.clone(), old_c);
                new_closures.insert(g.id.clone(), new_c);
                continue;
            }
            for s in &g.subjects {
                if changed_set.contains(s.as_str()) {
                    recheck.insert(g.id.clone(), true);
                    g_reasons.insert(format!("changed_subject:{s}"));
                }
            }
            if old_c != new_c || old_edges != new_edges {
                recheck.insert(g.id.clone(), true);
                g_reasons.insert("dependency_graph_changed".to_string());
            }
            for dep in old_c.iter().chain(new_c.iter()) {
                if changed_set.contains(dep.as_str()) {
                    recheck.insert(g.id.clone(), true);
                    g_reasons.insert(format!("changed_dependency:{dep}"));
                }
            }
            old_closures.insert(g.id.clone(), old_c);
            new_closures.insert(g.id.clone(), new_c);
        }

        // Step 2: index symmetric PROVEN independent pairs.
        let mut proven = BTreeSet::new();
        for p in &input.proven_independent_pairs {
            if p.group_a.trim().is_empty() || p.group_b.trim().is_empty() || p.group_a == p.group_b
            {
                continue;
            }
            if p.group_a.as_bytes().contains(&0) || p.group_b.as_bytes().contains(&0) {
                continue;
            }
            if !seen.contains(p.group_a.as_str()) || !seen.contains(p.group_b.as_str()) {
                continue;
            }
            if !is_lower_hex_64(&p.proof_digest) {
                continue;
            }
            if !footprints[&p.group_a].is_disjoint(&footprints[&p.group_b]) {
                continue;
            }
            proven.insert(pair_key(&p.group_a, &p.group_b));
        }

        // Step 3: conservative uncertainty widening to a fixed point (R35).
        let mut group_ids: Vec<String> = input.groups.iter().map(|g| g.id.clone()).collect();
        group_ids.sort();

        let mut changed = true;
        while changed {
            changed = false;
            for affected_id in &group_ids {
                if !recheck.get(affected_id).copied().unwrap_or(false) {
                    continue;
                }
                for other_id in &group_ids {
                    if other_id == affected_id || recheck.get(other_id).copied().unwrap_or(false) {
                        continue;
                    }
                    if !proven.contains(&pair_key(affected_id, other_id)) {
                        recheck.insert(other_id.clone(), true);
                        reasons
                            .entry(other_id.clone())
                            .or_default()
                            .insert(format!("independence_unproven_with:{affected_id}"));
                        changed = true;
                    }
                }
            }
        }

        for id in group_ids {
            let must = recheck.get(&id).copied().unwrap_or(false);
            let rs: Vec<String> = reasons
                .remove(&id)
                .map(|s| s.into_iter().collect())
                .unwrap_or_default();
            plan.decisions.insert(
                id.clone(),
                GroupReuseDecision {
                    group_id: id.clone(),
                    must_recheck: must,
                    can_reuse: !must,
                    reasons: rs,
                    old_transitive_deps: old_closures.remove(&id).unwrap_or_default(),
                    new_transitive_deps: new_closures.remove(&id).unwrap_or_default(),
                },
            );
            if must {
                plan.recheck_groups.push(id);
            } else {
                plan.reusable_groups.push(id);
            }
        }
        Ok(plan)
    }
}

/// Returns the sorted transitive dependency node set and the sorted induced reachable
/// directed edge set (`"<len>:<u>-><v>"`) starting from `g.subjects ∪ g.direct_deps`.
fn compute_transitive_closure(g: &ReuseGroup, graph: &DependencyGraph) -> (Vec<String>, Vec<String>) {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for s in &g.subjects {
        if visited.insert(s.as_str()) {
            queue.push_back(s.as_str());
        }
    }
    let mut deps = BTreeSet::new();
    for dep in &g.direct_deps {
        deps.insert(dep.as_str());
        if visited.insert(dep.as_str()) {
            queue.push_back(dep.as_str());
        }
    }
    let mut edge_set = BTreeSet::new();

    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = graph.get(cur) {
            for next in nexts {
                edge_set.insert(format!("{}:{cur}->{next}", cur.len()));
                deps.insert(next.as_str());
                if visited.insert(next.as_str()) {
                    queue.push_back(next.as_str());
                }
            }
        }
    }

    (
        deps.into_iter().map(str::to_string).collect(),
        edge_set.into_iter().collect(),
    )
}

fn pair_key(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::jcs::sha256_hex;
    use oath_core::types::Policy;

    fn test_policy(allow: bool) -> Policy {
        Policy {
            schema_version: String::new(),
            project_id: String::new(),
            target_ref: String::new(),
            mode: String::new(),
            strict_mode: false,
            trust_epoch: Default::default(),
            salt: String::new(),
            spec_root_prefixes: None,
            evidence_prefixes: None,
            allow_submodules: false,
            allow_lfs: false,
            allow_multi_assignment: false,
            allow_cross_job_import: false,
            allow_selective_reuse: allow,
            default_profile: String::new(),
            required_profiles: None,
            required_verifiers: None,
            hard_floors: Default::default(),
            default_new_case_floor: Default::default(),
            allowed_env_vars: None,
            pre_declared_platform_map: None,
            control_patterns: None,
            required_review_quorum: Default::default(),
            require_personal_sig: false,
            max_infra_retries: Default::default(),
            global_worker_budget: Default::default(),
            allow_solo_maintainer: false,
            digest: String::new(),
        }
    }

    fn dep_graph(pairs: &[(&str, &[&str])]) -> DependencyGraph {
        pairs
            .iter()
            .map(|(k, vs)| {
                (
                    (*k).to_string(),
                    vs.iter().map(|v| (*v).to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn widening_edges_and_shared_deps() {
        let decider = SelectiveReuseDecider::new();
        let pol = test_policy(true);
        let proof_ac = sha256_hex(b"proof-ac");
        let proof_bc = sha256_hex(b"proof-bc");
        let proof_ab = sha256_hex(b"proof-ab");

        let old_deps = dep_graph(&[
            ("subj-A", &["lib-common"]),
            ("subj-B", &["lib-b"]),
            ("subj-C", &["lib-c"]),
            ("lib-c", &["lib-c-leaf"]),
        ]);
        let new_deps = old_deps.clone();
        let groups = vec![
            ReuseGroup {
                id: "A".into(),
                subjects: vec!["subj-A".into()],
                direct_deps: Vec::new(),
            },
            ReuseGroup {
                id: "B".into(),
                subjects: vec!["subj-B".into()],
                direct_deps: Vec::new(),
            },
            ReuseGroup {
                id: "C".into(),
                subjects: vec!["subj-C".into()],
                direct_deps: Vec::new(),
            },
        ];

        // R35: A changes; independence of B from A is unproven; C is proven independent of BOTH.
        let plan = decider
            .decide(&SelectiveReuseInput {
                policy: Some(pol.clone()),
                old_deps: old_deps.clone(),
                new_deps: new_deps.clone(),
                changed_subjects: vec!["subj-A".into()],
                changed_deps: Vec::new(),
                proven_independent_pairs: vec![
                    IndependentPair {
                        group_a: "A".into(),
                        group_b: "C".into(),
                        proof_digest: proof_ac.clone(),
                    },
                    IndependentPair {
                        group_a: "B".into(),
                        group_b: "C".into(),
                        proof_digest: proof_bc.clone(),
                    },
                    IndependentPair {
                        group_a: "A".into(),
                        group_b: "B".into(),
                        proof_digest: String::new(),
                    },
                ],
                groups: groups.clone(),
            })
            .unwrap();
        assert!(plan.decisions["A"].must_recheck);
        assert!(plan.decisions["B"].must_recheck);
        assert!(plan.decisions["C"].can_reuse && !plan.decisions["C"].must_recheck);

        // Non-64-hex proof_digest MUST be rejected.
        let plan_bad_proof = decider
            .decide(&SelectiveReuseInput {
                policy: Some(pol.clone()),
                old_deps: old_deps.clone(),
                new_deps: new_deps.clone(),
                changed_subjects: vec!["subj-A".into()],
                changed_deps: Vec::new(),
                proven_independent_pairs: vec![IndependentPair {
                    group_a: "A".into(),
                    group_b: "C".into(),
                    proof_digest: "not-a-hex-digest".into(),
                }],
                groups: groups.clone(),
            })
            .unwrap();
        assert!(plan_bad_proof.decisions["C"].must_recheck);

        // NUL byte in group ID MUST be rejected.
        assert!(decider
            .decide(&SelectiveReuseInput {
                policy: Some(pol.clone()),
                groups: vec![ReuseGroup {
                    id: "bad\0id".into(),
                    subjects: vec!["s".into()],
                    direct_deps: Vec::new(),
                }],
                ..SelectiveReuseInput::default()
            })
            .is_err());

        // Diamond/mutual edge mutation with IDENTICAL reachable node set MUST trigger recheck!
        let diamond_old = dep_graph(&[("S", &["X", "Y"]), ("X", &["Y"])]);
        let diamond_new = dep_graph(&[("S", &["X", "Y"]), ("Y", &["X"])]);
        let plan_edge = decider
            .decide(&SelectiveReuseInput {
                policy: Some(pol.clone()),
                old_deps: diamond_old,
                new_deps: diamond_new,
                groups: vec![ReuseGroup {
                    id: "D".into(),
                    subjects: vec!["S".into()],
                    direct_deps: Vec::new(),
                }],
                ..SelectiveReuseInput::default()
            })
            .unwrap();
        assert!(plan_edge.decisions["D"].must_recheck);

        // Shared transitive dep overrides claimed IndependentPair!
        let shared = dep_graph(&[("s1", &["shared-lib"]), ("s2", &["shared-lib"])]);
        let plan_shared = decider
            .decide(&SelectiveReuseInput {
                policy: Some(pol.clone()),
                old_deps: shared.clone(),
                new_deps: shared,
                changed_subjects: vec!["s1".into()],
                changed_deps: Vec::new(),
                proven_independent_pairs: vec![IndependentPair {
                    group_a: "G1".into(),
                    group_b: "G2".into(),
                    proof_digest: sha256_hex(b"fake-proof-shared"),
                }],
                groups: vec![
                    ReuseGroup {
                        id: "G1".into(),
                        subjects: vec!["s1".into()],
                        direct_deps: Vec::new(),
                    },
                    ReuseGroup {
                        id: "G2".into(),
                        subjects: vec!["s2".into()],
                        direct_deps: Vec::new(),
                    },
                ],
            })
            .unwrap();
        assert!(plan_shared.decisions["G2"].must_recheck);

        // R05: Transitive dependency edge change on C invalidates C only.
        let mutated = dep_graph(&[
            ("subj-A", &["lib-common"]),
            ("subj-B", &["lib-b"]),
            ("subj-C", &["lib-c"]),
            ("lib-c", &["lib-c-leaf-v2"]),
        ]);
        let plan2 = decider
            .decide(&SelectiveReuseInput {
                policy: Some(pol),
                old_deps: old_deps.clone(),
                new_deps: mutated,
                changed_subjects: Vec::new(),
                changed_deps: Vec::new(),
                proven_independent_pairs: vec![
                    IndependentPair {
                        group_a: "A".into(),
                        group_b: "C".into(),
                        proof_digest: proof_ac,
                    },
                    IndependentPair {
                        group_a: "B".into(),
                        group_b: "C".into(),
                        proof_digest: proof_bc,
                    },
                    IndependentPair {
                        group_a: "A".into(),
                        group_b: "B".into(),
                        proof_digest: proof_ab,
                    },
                ],
                groups: groups.clone(),
            })
            .unwrap();
        assert!(plan2.decisions["C"].must_recheck);
        assert!(plan2.decisions["A"].can_reuse);
        assert!(plan2.decisions["B"].can_reuse);

        // AllowSelectiveReuse == false rechecks ALL groups.
        let plan_disabled = decider
            .decide(&SelectiveReuseInput {
                policy: Some(test_policy(false)),
                old_deps,
                new_deps,
                changed_subjects: vec!["subj-A".into()],
                groups,
                ..SelectiveReuseInput::default()
            })
            .unwrap();
        assert_eq!(plan_disabled.recheck_groups.len(), 3);
        assert!(plan_disabled.reusable_groups.is_empty());
    }
}
