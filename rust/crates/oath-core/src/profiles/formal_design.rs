//! Formal-design profile obligation derivation and evidence evaluation
//! matching `profiles/formal-design/obligations.go` (R05, R06, R11, R15, R16, R17).

use crate::jcs::canonical_json_and_sha256;
use crate::spec::{compute_node_digest, validate_graph, ContractGraph, DependencyEdge, DomainFact, Node, NodeType};
use crate::types::{
    DiagnosticFinding, DomainVerdict, GateStatus, IsolationTier, OathError, ObservedCase,
    OpenObligation, SubjectKind, VerifierOutcome, CaseOutcomeStatus,
    REASON_ASSURANCE_DOWNGRADE, REASON_INCOMPLETE_EXECUTION, REASON_INVALID_SIGNATURE_OR_SCHEMA,
    REASON_REQUIRED_CASE_FAILED, REASON_REQUIRED_CASE_MISSING,
    REASON_REQUIRED_CASE_SKIPPED, REASON_SUBJECT_KIND_MISMATCH, REASON_ZERO_TEST_SUITE,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

// Check kind constants derived from contract graphs (docs/SPEC.md §4, R05, R06, R15, R16).
pub const CHECK_CONFLICT: &str = "conflict";
pub const CHECK_INVARIANT: &str = "invariant";
pub const CHECK_AMBIGUITY: &str = "ambiguity";
pub const CHECK_PREMISE_SAT: &str = "premise_sat";
pub const CHECK_FORMAL_FIXTURES: &str = "formal_fixtures";
pub const CHECK_REFINEMENT: &str = "refinement";
pub const CHECK_COMPATIBILITY: &str = "compatibility";
pub const CHECK_BLACKBOX_TESTS: &str = "blackbox_tests";
pub const CHECK_UI_BEHAVIOR: &str = "ui_behavior";

fn node_type_obligations(nt: NodeType) -> &'static [&'static str] {
    match nt {
        NodeType::FormalLeaf => &[
            CHECK_CONFLICT,
            CHECK_INVARIANT,
            CHECK_AMBIGUITY,
            CHECK_PREMISE_SAT,
            CHECK_FORMAL_FIXTURES,
        ],
        NodeType::CompositeGoal => &[CHECK_REFINEMENT],
        NodeType::InterfaceContract => &[CHECK_BLACKBOX_TESTS],
        NodeType::UIBehavior => &[CHECK_UI_BEHAVIOR],
    }
}

/// Controls strict outcome checks performed by [`evaluate_profile_evidence_with_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationPolicy {
    pub expected_salt: String,
    pub min_isolation_tier: IsolationTier,
    pub require_complete: bool,
    pub require_independent_observer: bool,
    pub require_verified_tier2: bool,
    pub require_design_replayed: bool,
    pub require_salt: bool,
}

impl Default for EvaluationPolicy {
    fn default() -> Self {
        default_evaluation_policy()
    }
}

/// Returns the fail-closed production policy for profile evidence evaluation.
pub fn default_evaluation_policy() -> EvaluationPolicy {
    EvaluationPolicy {
        expected_salt: String::new(),
        min_isolation_tier: IsolationTier::Tier2,
        require_complete: true,
        require_independent_observer: true,
        require_verified_tier2: true,
        require_design_replayed: true,
        require_salt: true,
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One typed check lowered from a [`ContractGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedObligation {
    pub id: String,
    pub statement_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub edge_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_type: Option<NodeType>,
    pub check_kind: String,
    pub subject_kind: SubjectKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protected_query_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_solver_verdict: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub formula_expression: String,
    pub target_digest: String,
    pub domain_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transitive_deps: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_cases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_formal_children: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tolerances: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub uncheckable: bool,
    pub mandatory: bool,
}

/// Deterministic evaluation of derived obligations against evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileEvaluation {
    pub passed: bool,
    pub candidate_commit: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reused_design_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_impl_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_obligations: Vec<OpenObligation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<DiagnosticFinding>,
}

/// Lowers a validated [`ContractGraph`] into typed core obligations (R05, R06, R15, R16, R17).
///
/// Per-node `domain_digest` hashes global facts/assumptions/exclusions PLUS only the
/// `fact_refs` and `definition_refs` referenced by that node (and its children/endpoints),
/// preserving R17 selective reuse on unrelated domain fact changes.
pub fn derive_obligations(graph: &ContractGraph) -> Result<Vec<DerivedObligation>, OathError> {
    validate_graph(graph)?;

    let mut nodes_by_id: HashMap<&str, &Node> = HashMap::with_capacity(graph.nodes.len());
    let mut children_by_parent: HashMap<&str, Vec<&Node>> = HashMap::new();
    for n in &graph.nodes {
        nodes_by_id.insert(n.id.as_str(), n);
        if !n.parent_id.is_empty() {
            children_by_parent
                .entry(n.parent_id.as_str())
                .or_default()
                .push(n);
        }
    }

    let mut node_ids: Vec<&str> = nodes_by_id.keys().copied().collect();
    node_ids.sort_unstable();

    let mut obligations = Vec::new();

    for id in node_ids {
        let n = nodes_by_id[id];
        let target_digest = compute_node_digest(n)?;
        let deps = collect_node_deps(n, graph);

        match n.node_type {
            NodeType::FormalLeaf => {
                let domain_digest =
                    compute_scoped_domain_digest(graph, &n.fact_refs, &n.definition_refs)?;
                let formal_specs = [
                    (CHECK_CONFLICT, "unsat"),
                    (CHECK_INVARIANT, "unsat"),
                    (CHECK_AMBIGUITY, "sat"),
                    (CHECK_PREMISE_SAT, "sat"),
                ];
                for (kind, expected) in formal_specs {
                    let ob_id = format!("leaf:{}:{kind}", n.id);
                    obligations.push(DerivedObligation {
                        id: ob_id.clone(),
                        statement_id: ob_id,
                        node_id: n.id.clone(),
                        edge_id: String::new(),
                        node_type: Some(n.node_type),
                        check_kind: kind.to_string(),
                        subject_kind: SubjectKind::Design,
                        protected_query_type: kind.to_string(),
                        expected_solver_verdict: expected.to_string(),
                        formula_expression: String::new(),
                        target_digest: target_digest.clone(),
                        domain_digest: domain_digest.clone(),
                        transitive_deps: deps.clone(),
                        required_cases: Vec::new(),
                        required_categories: Vec::new(),
                        non_formal_children: Vec::new(),
                        platform: String::new(),
                        tolerances: String::new(),
                        uncheckable: false,
                        mandatory: true,
                    });
                }
                let mut req_cases = n.required_cases.clone();
                req_cases.sort();
                let fix_id = format!("leaf:{}:{CHECK_FORMAL_FIXTURES}", n.id);
                obligations.push(DerivedObligation {
                    id: fix_id.clone(),
                    statement_id: fix_id,
                    node_id: n.id.clone(),
                    edge_id: String::new(),
                    node_type: Some(n.node_type),
                    check_kind: CHECK_FORMAL_FIXTURES.to_string(),
                    subject_kind: SubjectKind::Implementation,
                    protected_query_type: String::new(),
                    expected_solver_verdict: String::new(),
                    formula_expression: String::new(),
                    target_digest,
                    domain_digest,
                    transitive_deps: Vec::new(),
                    required_cases: req_cases,
                    required_categories: Vec::new(),
                    non_formal_children: Vec::new(),
                    platform: String::new(),
                    tolerances: String::new(),
                    uncheckable: false,
                    mandatory: true,
                });
            }
            NodeType::CompositeGoal => {
                let mut children: Vec<&Node> = children_by_parent
                    .get(n.id.as_str())
                    .cloned()
                    .unwrap_or_default();
                children.sort_by(|a, b| a.id.cmp(&b.id));

                let mut fact_refs = n.fact_refs.clone();
                let mut def_refs = n.definition_refs.clone();
                let mut ref_deps = deps.clone();
                let mut non_formal = Vec::new();
                let mut child_guarantees = Vec::with_capacity(children.len());
                for ch in &children {
                    fact_refs.extend(ch.fact_refs.iter().cloned());
                    def_refs.extend(ch.definition_refs.iter().cloned());
                    ref_deps.push(format!("child:{}", ch.id));
                    if ch.node_type != NodeType::FormalLeaf
                        && ch.node_type != NodeType::CompositeGoal
                    {
                        non_formal.push(ch.id.clone());
                    }
                    child_guarantees.push(format!("guarantee({})", ch.id));
                }
                let domain_digest = compute_scoped_domain_digest(graph, &fact_refs, &def_refs)?;
                ref_deps.sort();

                #[derive(Serialize)]
                struct RefinementTarget<'a> {
                    parent: &'a Node,
                    children: Option<&'a [&'a Node]>,
                }
                let (_, ref_target) = canonical_json_and_sha256(&RefinementTarget {
                    parent: n,
                    children: if children.is_empty() {
                        None
                    } else {
                        Some(&children)
                    },
                })?;

                let expr = if child_guarantees.is_empty() {
                    format!("domain_assumptions => parent_guarantee({})", n.id)
                } else {
                    format!(
                        "(domain_assumptions ∧ {}) => parent_guarantee({})",
                        child_guarantees.join(" ∧ "),
                        n.id
                    )
                };
                let ob_id = format!("goal:{}:{CHECK_REFINEMENT}", n.id);
                obligations.push(DerivedObligation {
                    id: ob_id.clone(),
                    statement_id: ob_id,
                    node_id: n.id.clone(),
                    edge_id: String::new(),
                    node_type: Some(n.node_type),
                    check_kind: CHECK_REFINEMENT.to_string(),
                    subject_kind: SubjectKind::Design,
                    protected_query_type: CHECK_REFINEMENT.to_string(),
                    expected_solver_verdict: "unsat".to_string(),
                    formula_expression: expr,
                    target_digest: ref_target,
                    domain_digest,
                    transitive_deps: ref_deps,
                    required_cases: Vec::new(),
                    required_categories: Vec::new(),
                    non_formal_children: non_formal,
                    platform: String::new(),
                    tolerances: String::new(),
                    uncheckable: false,
                    mandatory: true,
                });
            }
            NodeType::InterfaceContract => {
                let domain_digest =
                    compute_scoped_domain_digest(graph, &n.fact_refs, &n.definition_refs)?;
                let mut req_cases = Vec::with_capacity(n.interface_cases.len() + n.required_cases.len());
                let mut cat_set: BTreeSet<String> = BTreeSet::new();
                for ic in &n.interface_cases {
                    req_cases.push(ic.id.clone());
                    cat_set.insert(ic.category.clone());
                }
                req_cases.extend(n.required_cases.iter().cloned());
                // Interface contracts always require success, boundary, and error coverage (R06).
                cat_set.insert("boundary".to_string());
                cat_set.insert("error".to_string());
                cat_set.insert("success".to_string());
                let req_cats: Vec<String> = cat_set.into_iter().collect();

                let ob_id = format!("iface:{}:{CHECK_BLACKBOX_TESTS}", n.id);
                obligations.push(DerivedObligation {
                    id: ob_id.clone(),
                    statement_id: ob_id,
                    node_id: n.id.clone(),
                    edge_id: String::new(),
                    node_type: Some(n.node_type),
                    check_kind: CHECK_BLACKBOX_TESTS.to_string(),
                    subject_kind: SubjectKind::Implementation,
                    protected_query_type: String::new(),
                    expected_solver_verdict: String::new(),
                    formula_expression: String::new(),
                    target_digest,
                    domain_digest,
                    transitive_deps: Vec::new(),
                    required_cases: dedup_sorted(&req_cases),
                    required_categories: req_cats,
                    non_formal_children: Vec::new(),
                    platform: String::new(),
                    tolerances: String::new(),
                    uncheckable: false,
                    mandatory: true,
                });
            }
            NodeType::UIBehavior => {
                let domain_digest =
                    compute_scoped_domain_digest(graph, &n.fact_refs, &n.definition_refs)?;
                let mut req_cases = Vec::with_capacity(n.ui_assertions.len() + n.required_cases.len());
                for ua in &n.ui_assertions {
                    req_cases.push(ua.id.clone());
                }
                req_cases.extend(n.required_cases.iter().cloned());
                let uncheckable = n.uncheckable
                    || n.ui_assertions.is_empty()
                    || n.platform.trim().is_empty()
                    || n.tolerances.trim().is_empty();
                let ob_id = format!("ui:{}:{CHECK_UI_BEHAVIOR}", n.id);
                obligations.push(DerivedObligation {
                    id: ob_id.clone(),
                    statement_id: ob_id,
                    node_id: n.id.clone(),
                    edge_id: String::new(),
                    node_type: Some(n.node_type),
                    check_kind: CHECK_UI_BEHAVIOR.to_string(),
                    subject_kind: SubjectKind::Implementation,
                    protected_query_type: String::new(),
                    expected_solver_verdict: String::new(),
                    formula_expression: String::new(),
                    target_digest,
                    domain_digest,
                    transitive_deps: Vec::new(),
                    required_cases: dedup_sorted(&req_cases),
                    required_categories: Vec::new(),
                    non_formal_children: Vec::new(),
                    platform: n.platform.trim().to_string(),
                    tolerances: n.tolerances.trim().to_string(),
                    uncheckable,
                    mandatory: true,
                });
            }
        }
    }

    // Process dependency edges in deterministic sorted order.
    let mut edges: Vec<&DependencyEdge> = graph.edges.iter().collect();
    edges.sort_by(|a, b| a.id.cmp(&b.id));
    for e in edges {
        let prov = nodes_by_id.get(e.provider_id.as_str()).copied().ok_or_else(|| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("edge {:?} references missing provider {:?}", e.id, e.provider_id),
                false,
            )
        })?;
        let cons = nodes_by_id.get(e.consumer_id.as_str()).copied().ok_or_else(|| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("edge {:?} references missing consumer {:?}", e.id, e.consumer_id),
                false,
            )
        })?;

        let mut edge_fact_refs =
            Vec::with_capacity(e.fact_refs.len() + prov.fact_refs.len() + cons.fact_refs.len());
        edge_fact_refs.extend(e.fact_refs.iter().cloned());
        edge_fact_refs.extend(prov.fact_refs.iter().cloned());
        edge_fact_refs.extend(cons.fact_refs.iter().cloned());

        let mut edge_def_refs = Vec::with_capacity(
            e.definition_refs.len() + prov.definition_refs.len() + cons.definition_refs.len(),
        );
        edge_def_refs.extend(e.definition_refs.iter().cloned());
        edge_def_refs.extend(prov.definition_refs.iter().cloned());
        edge_def_refs.extend(cons.definition_refs.iter().cloned());

        let domain_digest = compute_scoped_domain_digest(graph, &edge_fact_refs, &edge_def_refs)?;

        #[derive(Serialize)]
        struct EdgeTarget<'a> {
            edge: &'a DependencyEdge,
            provider: &'a Node,
            consumer: &'a Node,
        }
        let (_, edge_target) = canonical_json_and_sha256(&EdgeTarget {
            edge: e,
            provider: prov,
            consumer: cons,
        })?;

        let mut deps = vec![
            format!("provider:{}", e.provider_id),
            format!("consumer:{}", e.consumer_id),
            format!("edge:{}", e.id),
        ];
        for fr in &e.fact_refs {
            deps.push(format!("fact:{fr}"));
        }
        for dr in &e.definition_refs {
            deps.push(format!("def:{dr}"));
        }
        let expr = format!(
            "(provider_guarantee({}) ∧ shared_conditions({})) => consumer_assumption({})",
            e.provider_id, e.id, e.consumer_id
        );
        let ob_id = format!("edge:{}:{CHECK_COMPATIBILITY}", e.id);
        obligations.push(DerivedObligation {
            id: ob_id.clone(),
            statement_id: ob_id,
            node_id: String::new(),
            edge_id: e.id.clone(),
            node_type: None,
            check_kind: CHECK_COMPATIBILITY.to_string(),
            subject_kind: SubjectKind::Design,
            protected_query_type: CHECK_COMPATIBILITY.to_string(),
            expected_solver_verdict: "unsat".to_string(),
            formula_expression: expr,
            target_digest: edge_target,
            domain_digest,
            transitive_deps: dedup_sorted(&deps),
            required_cases: Vec::new(),
            required_categories: Vec::new(),
            non_formal_children: Vec::new(),
            platform: String::new(),
            tolerances: String::new(),
            uncheckable: false,
            mandatory: true,
        });
    }

    Ok(obligations)
}

/// Enforces that changing a node's type NEVER downgrades required check depth relative to
/// `prior_graph` before deriving `new_graph`'s obligations.
pub fn derive_obligations_with_prior(
    prior_graph: Option<&ContractGraph>,
    new_graph: &ContractGraph,
) -> Result<Vec<DerivedObligation>, OathError> {
    if let Some(prior) = prior_graph {
        verify_node_type_change_safety(prior, new_graph)?;
    }
    derive_obligations(new_graph)
}

/// Rejects any node-type swap across incomparable categories that would drop mandatory
/// obligations relative to `prior_graph` (P1-14).
pub fn verify_node_type_change_safety(
    prior_graph: &ContractGraph,
    new_graph: &ContractGraph,
) -> Result<(), OathError> {
    validate_graph(prior_graph)?;
    validate_graph(new_graph)?;

    let old_types: HashMap<&str, NodeType> = prior_graph
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.node_type))
        .collect();

    for n in &new_graph.nodes {
        let Some(&old_t) = old_types.get(n.id.as_str()) else {
            continue;
        };
        if old_t == n.node_type {
            continue;
        }
        let old_set: BTreeSet<&str> = node_type_obligations(old_t).iter().copied().collect();
        let new_set: BTreeSet<&str> = node_type_obligations(n.node_type).iter().copied().collect();
        let dropped: Vec<&str> = old_set.difference(&new_set).copied().collect();
        if !dropped.is_empty() || old_set.is_empty() || new_set.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ASSURANCE_DOWNGRADE,
                format!(
                    "node {:?} type change {:?} -> {:?} would drop required obligations {:?}",
                    n.id, old_t, n.node_type, dropped
                ),
                false,
            ));
        }
    }
    Ok(())
}

/// Enforces every derived obligation independently using [`default_evaluation_policy`]
/// (R06, R11, R15, R17).
pub fn evaluate_profile_evidence(
    obligations: &[DerivedObligation],
    design_outcomes: &[&VerifierOutcome],
    impl_outcomes: &[&VerifierOutcome],
    cand_commit: &str,
) -> Result<ProfileEvaluation, OathError> {
    evaluate_profile_evidence_with_policy(
        obligations,
        design_outcomes,
        impl_outcomes,
        cand_commit,
        &default_evaluation_policy(),
    )
}

/// Enforces every derived obligation independently under the supplied verification policy.
pub fn evaluate_profile_evidence_with_policy(
    obligations: &[DerivedObligation],
    design_outcomes: &[&VerifierOutcome],
    impl_outcomes: &[&VerifierOutcome],
    cand_commit: &str,
    policy: &EvaluationPolicy,
) -> Result<ProfileEvaluation, OathError> {
    if obligations.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ZERO_TEST_SUITE,
            "profile obligations must not be empty",
            false,
        ));
    }
    if cand_commit.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "candidate commit must not be empty",
            false,
        ));
    }

    let mut eval = ProfileEvaluation {
        passed: false,
        candidate_commit: cand_commit.to_string(),
        reused_design_ids: Vec::new(),
        verified_impl_ids: Vec::new(),
        open_obligations: Vec::new(),
        findings: Vec::new(),
    };

    // Index design outcomes by statement_id.
    let mut design_by_stmt: HashMap<&str, Vec<&VerifierOutcome>> = HashMap::new();
    for &out in design_outcomes {
        if out.subject_kind != SubjectKind::Design || out.implementation.is_some() {
            continue;
        }
        let Some(ref d) = out.design else {
            continue;
        };
        design_by_stmt
            .entry(d.statement_id.as_str())
            .or_default()
            .push(out);
    }

    // Index implementation outcomes by evidence_kind.
    let mut impl_by_kind: HashMap<&str, Vec<&VerifierOutcome>> = HashMap::new();
    for &out in impl_outcomes {
        if out.subject_kind != SubjectKind::Implementation || out.design.is_some() {
            continue;
        }
        if out.implementation.is_none() {
            continue;
        }
        impl_by_kind
            .entry(out.evidence_kind.as_str())
            .or_default()
            .push(out);
    }

    for ob in obligations {
        if !ob.mandatory {
            continue;
        }

        match ob.subject_kind {
            SubjectKind::Design => {
                let mut matched = false;
                let mut fail_reason = String::new();
                if let Some(candidates) = design_by_stmt.get(ob.statement_id.as_str()) {
                    for &out in candidates {
                        match validate_design_outcome(ob, out, policy) {
                            Ok(()) => {
                                matched = true;
                                break;
                            }
                            Err(msg) => fail_reason = msg,
                        }
                    }
                }
                if matched {
                    eval.reused_design_ids.push(ob.id.clone());
                } else {
                    let rc = if !fail_reason.is_empty() && fail_reason.contains("query") {
                        REASON_SUBJECT_KIND_MISMATCH
                    } else {
                        REASON_REQUIRED_CASE_MISSING
                    };
                    if fail_reason.is_empty() {
                        fail_reason = format!(
                            "missing valid design outcome for check_kind {:?}",
                            ob.check_kind
                        );
                    }
                    eval.open_obligations.push(OpenObligation {
                        id: ob.id.clone(),
                        kind: ob.check_kind.clone(),
                        reason_code: rc.to_string(),
                        detail: fail_reason,
                    });
                    eval.findings.push(DiagnosticFinding {
                        reason_code: rc.to_string(),
                        case_id: ob.id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
            }
            SubjectKind::Implementation => {
                if ob.uncheckable {
                    let detail = format!(
                        "mandatory {} obligation {:?} is uncheckable (requires platform, tolerances, and observable assertions)",
                        ob.check_kind, ob.id
                    );
                    eval.open_obligations.push(OpenObligation {
                        id: ob.id.clone(),
                        kind: ob.check_kind.clone(),
                        reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                        detail,
                    });
                    eval.findings.push(DiagnosticFinding {
                        reason_code: REASON_INCOMPLETE_EXECUTION.to_string(),
                        case_id: ob.id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                    continue;
                }
                let mut matched = false;
                let mut last_reason = format!(
                    "missing implementation outcome ({}) at commit {cand_commit}",
                    ob.check_kind
                );
                if let Some(candidates) = impl_by_kind.get(ob.check_kind.as_str()) {
                    for &out in candidates {
                        match validate_impl_outcome(ob, out, cand_commit, policy) {
                            Ok(()) => {
                                matched = true;
                                break;
                            }
                            Err(msg) => last_reason = msg,
                        }
                    }
                }
                if matched {
                    eval.verified_impl_ids.push(ob.id.clone());
                } else {
                    let rc = if last_reason.contains("failed") {
                        REASON_REQUIRED_CASE_FAILED
                    } else if last_reason.contains("skipped") {
                        REASON_REQUIRED_CASE_SKIPPED
                    } else {
                        REASON_REQUIRED_CASE_MISSING
                    };
                    eval.open_obligations.push(OpenObligation {
                        id: ob.id.clone(),
                        kind: ob.check_kind.clone(),
                        reason_code: rc.to_string(),
                        detail: last_reason,
                    });
                    eval.findings.push(DiagnosticFinding {
                        reason_code: rc.to_string(),
                        case_id: ob.id.clone(),
                        path: String::new(),
                        retryable: false,
                        counterexample: String::new(),
                    });
                }
            }
        }
    }

    eval.reused_design_ids.sort();
    eval.verified_impl_ids.sort();
    eval.passed = eval.open_obligations.is_empty();
    Ok(eval)
}

fn validate_outcome_header(
    kind: &str,
    out: &VerifierOutcome,
    policy: &EvaluationPolicy,
) -> Result<(), String> {
    if out.domain_verdict != DomainVerdict::Pass {
        return Err(format!(
            "{kind} outcome verdict {:?} != pass",
            out.domain_verdict.as_str()
        ));
    }
    if !out.execution_error.is_explicit_null() {
        return Err(format!("{kind} outcome execution_error must be explicit null"));
    }
    if policy.require_complete && !out.complete {
        return Err(format!("{kind} outcome is incomplete"));
    }
    if policy.require_independent_observer && !out.independent_observer {
        return Err(format!("{kind} outcome lacks independent observer"));
    }
    if policy.min_isolation_tier > IsolationTier::Tier0
        && out.actual_isolation_tier < policy.min_isolation_tier
    {
        return Err(format!(
            "{kind} outcome isolation tier {} < required {}",
            out.actual_isolation_tier as i32, policy.min_isolation_tier as i32
        ));
    }
    if policy.require_verified_tier2 && !out.actual_isolation_props.verified_tier2() {
        return Err(format!(
            "{kind} outcome lacks verified Tier-2 isolation properties"
        ));
    }
    if policy.require_salt && out.salt.trim().is_empty() {
        return Err(format!("{kind} outcome missing salt"));
    }
    if !policy.expected_salt.is_empty() && out.salt != policy.expected_salt {
        return Err(format!("{kind} outcome salt mismatch"));
    }
    check_subset(
        &format!("{kind} observed_axioms"),
        out.observed_axioms.as_deref(),
        out.permitted_axioms.as_deref(),
    )?;
    check_subset(
        &format!("{kind} observed_assumptions"),
        out.observed_assumptions.as_deref(),
        out.permitted_assumptions.as_deref(),
    )?;
    Ok(())
}

fn check_subset(
    label: &str,
    observed: Option<&[String]>,
    permitted: Option<&[String]>,
) -> Result<(), String> {
    let Some(obs) = observed else {
        return Ok(());
    };
    if obs.is_empty() {
        return Ok(());
    }
    let allowed: BTreeSet<&str> = permitted
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    for o in obs {
        if !allowed.contains(o.as_str()) {
            return Err(format!("{label} contains unpermitted entry {o:?}"));
        }
    }
    Ok(())
}

fn validate_design_outcome(
    ob: &DerivedObligation,
    out: &VerifierOutcome,
    policy: &EvaluationPolicy,
) -> Result<(), String> {
    validate_outcome_header("design", out, policy)?;
    let Some(ref design) = out.design else {
        return Err("design outcome missing design payload".to_string());
    };
    if policy.require_design_replayed && out.replay_status != "replayed" {
        return Err(format!(
            "design outcome replay_status {:?} != replayed",
            out.replay_status
        ));
    }
    if out.evidence_kind != ob.check_kind {
        return Err(format!(
            "unrelated query evidence_kind {:?} != required {:?}",
            out.evidence_kind, ob.check_kind
        ));
    }
    // Reject unrelated equivalence query or mismatched protected query type (R06).
    if !ob.protected_query_type.is_empty() && out.purpose != ob.protected_query_type {
        return Err(format!(
            "unrelated query purpose {:?} != protected query_type {:?}",
            out.purpose, ob.protected_query_type
        ));
    }
    // R03/R06/R16: Directly reconcile expected_solver_verdict ("sat"/"unsat") against
    // observed_solver_verdict carried in the signed DesignOutcomePayload.
    if !ob.expected_solver_verdict.is_empty() {
        let obs_verdict = design.observed_solver_verdict.trim().to_ascii_lowercase();
        if obs_verdict.is_empty() {
            return Err(format!(
                "design outcome missing observed_solver_verdict (expected {:?})",
                ob.expected_solver_verdict
            ));
        }
        let exp_verdict = ob.expected_solver_verdict.trim().to_ascii_lowercase();
        if obs_verdict != exp_verdict {
            return Err(format!(
                "design outcome observed_solver_verdict {obs_verdict:?} != expected_solver_verdict {exp_verdict:?}"
            ));
        }
    }
    if !ob.target_digest.is_empty() && design.target_digest != ob.target_digest {
        return Err("design outcome target_digest stale or mismatched".to_string());
    }
    if !ob.domain_digest.is_empty() && design.domain_digest != ob.domain_digest {
        return Err("design outcome domain_digest stale or mismatched".to_string());
    }
    // Ensure transitive dependency list has not shifted in either direction (P1-R2-03).
    let obs_slice = design.transitive_deps.as_deref().unwrap_or(&[]);
    if !ob.transitive_deps.is_empty() || !obs_slice.is_empty() {
        let mut obs_deps: Vec<&str> = obs_slice.iter().map(String::as_str).collect();
        obs_deps.sort_unstable();
        let mut exp_deps: Vec<&str> = ob.transitive_deps.iter().map(String::as_str).collect();
        exp_deps.sort_unstable();
        if obs_deps != exp_deps {
            return Err("design outcome transitive_deps mismatch".to_string());
        }
    }
    Ok(())
}

fn matches_node_id(case_id: &str, node_id: &str) -> bool {
    if node_id.is_empty() {
        return true;
    }
    case_id == node_id
        || (case_id.len() > node_id.len()
            && case_id.starts_with(node_id)
            && case_id.as_bytes()[node_id.len()] == b'/')
}

fn case_matches_category(oc: &ObservedCase, node_id: &str, cat: &str) -> bool {
    if oc.status != CaseOutcomeStatus::Pass || !oc.independent || oc.terminal_count.0 != 1 {
        return false;
    }
    if !matches_node_id(&oc.id, node_id) {
        return false;
    }
    let cat_lower = cat.to_ascii_lowercase();
    let suffix = if !node_id.is_empty()
        && oc.id.len() > node_id.len()
        && oc.id.starts_with(node_id)
        && oc.id.as_bytes()[node_id.len()] == b'/'
    {
        &oc.id[node_id.len() + 1..]
    } else {
        oc.id.as_str()
    };
    let check_field = |s: &str| {
        s.to_ascii_lowercase()
            .split(['/', '_', '-', '.', ':', ' '])
            .any(|tok| tok == cat_lower)
    };
    check_field(suffix) || check_field(&oc.leaf)
}

fn match_distinct_category_cases(
    categories: &[String],
    candidates: &[ObservedCase],
    node_id: &str,
) -> bool {
    if categories.is_empty() {
        return true;
    }
    let mut adj: Vec<Vec<usize>> = Vec::with_capacity(categories.len());
    for cat in categories {
        let matches: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(oi, oc)| case_matches_category(oc, node_id, cat).then_some(oi))
            .collect();
        if matches.is_empty() {
            return false;
        }
        adj.push(matches);
    }

    let mut match_case: Vec<Option<usize>> = vec![None; candidates.len()];
    fn augment(
        cat_idx: usize,
        adj: &[Vec<usize>],
        visited: &mut [bool],
        match_case: &mut [Option<usize>],
    ) -> bool {
        for &oi in &adj[cat_idx] {
            if visited[oi] {
                continue;
            }
            visited[oi] = true;
            if match_case[oi].is_none()
                || match_case[oi].is_some_and(|prev| augment(prev, adj, visited, match_case))
            {
                match_case[oi] = Some(cat_idx);
                return true;
            }
        }
        false
    }
    for ci in 0..categories.len() {
        let mut visited = vec![false; candidates.len()];
        if !augment(ci, &adj, &mut visited, &mut match_case) {
            return false;
        }
    }
    true
}

fn validate_impl_outcome(
    ob: &DerivedObligation,
    out: &VerifierOutcome,
    cand_commit: &str,
    policy: &EvaluationPolicy,
) -> Result<(), String> {
    validate_outcome_header("implementation", out, policy)?;
    let Some(ref imp) = out.implementation else {
        return Err("implementation outcome missing implementation payload".to_string());
    };
    if imp.producing_commit != cand_commit {
        return Err(format!(
            "implementation outcome producing_commit {:?} != candidate commit {cand_commit:?}",
            imp.producing_commit
        ));
    }
    if !ob.platform.is_empty() && out.platform != ob.platform {
        return Err(format!(
            "implementation outcome platform {:?} != required {:?}",
            out.platform, ob.platform
        ));
    }

    let cases = imp.observed_cases.as_deref().unwrap_or(&[]);
    let mut obs_by_id: HashMap<&str, &ObservedCase> = HashMap::with_capacity(cases.len());
    let mut passed_for_node = 0usize;
    for oc in cases {
        if oc.id.trim().is_empty() {
            return Err("implementation outcome contains empty observed case ID".to_string());
        }
        if obs_by_id.contains_key(oc.id.as_str()) {
            return Err(format!("duplicate observed case ID {:?} for {}", oc.id, ob.id));
        }
        if oc.terminal_count.0 != 1 {
            return Err(format!(
                "observed case {:?} has terminal_count={} (must be 1)",
                oc.id, oc.terminal_count.0
            ));
        }
        obs_by_id.insert(oc.id.as_str(), oc);
        if oc.status == CaseOutcomeStatus::Pass && oc.independent && matches_node_id(&oc.id, &ob.node_id) {
            passed_for_node += 1;
        }
    }

    // Verify every required case passed cleanly (zero skips, zero failures, independent == true).
    for req_id in &ob.required_cases {
        let Some(&oc) = obs_by_id.get(req_id.as_str()) else {
            return Err(format!("missing required case {req_id:?} for {}", ob.id));
        };
        if oc.status == CaseOutcomeStatus::Skip {
            return Err(format!("required case {req_id:?} skipped"));
        }
        if oc.status != CaseOutcomeStatus::Pass {
            return Err(format!(
                "required case {req_id:?} failed with status {:?}",
                oc.status
            ));
        }
        if !oc.independent {
            return Err(format!(
                "required {} case {req_id:?} lacks independent acceptance",
                ob.check_kind
            ));
        }
    }

    // For interface contracts, verify DISTINCT independent passing cases cover all required categories.
    if ob.check_kind == CHECK_BLACKBOX_TESTS
        && !match_distinct_category_cases(&ob.required_categories, cases, &ob.node_id)
    {
        return Err(format!(
            "missing distinct independent passing blackbox cases covering categories {:?} for {}",
            ob.required_categories, ob.id
        ));
    }

    // For formal_fixtures, require explicit independent passing fixture matching exact leaf prefix even if required_cases wasn't enumerated.
    if ob.check_kind == CHECK_FORMAL_FIXTURES && ob.required_cases.is_empty() && passed_for_node == 0
    {
        return Err(format!(
            "missing independent passing formal_fixtures case for leaf {:?}",
            ob.node_id
        ));
    }

    Ok(())
}

fn compute_scoped_domain_digest(
    g: &ContractGraph,
    fact_refs: &[String],
    def_refs: &[String],
) -> Result<String, OathError> {
    let fact_want: BTreeSet<&str> = fact_refs.iter().map(String::as_str).collect();
    let mut scoped_facts: Vec<&DomainFact> = g
        .domain_facts
        .iter()
        .filter(|f| f.global || fact_want.contains(f.id.as_str()))
        .collect();
    scoped_facts.sort_by(|a, b| a.id.cmp(&b.id));

    let mut scoped_defs: BTreeMap<&str, &str> = BTreeMap::new();
    for dr in def_refs {
        if let Some(val) = g.definitions.get(dr.as_str()) {
            scoped_defs.insert(dr.as_str(), val.as_str());
        }
    }

    #[derive(Serialize)]
    struct ScopedDomain<'a> {
        facts: Option<&'a [&'a DomainFact]>,
        definitions: Option<&'a BTreeMap<&'a str, &'a str>>,
        global_assumptions: Option<&'a [String]>,
        exclusions: Option<&'a [String]>,
    }

    let (_, digest) = canonical_json_and_sha256(&ScopedDomain {
        facts: if scoped_facts.is_empty() {
            None
        } else {
            Some(&scoped_facts)
        },
        definitions: if scoped_defs.is_empty() {
            None
        } else {
            Some(&scoped_defs)
        },
        global_assumptions: if g.global_assumptions.is_empty() {
            None
        } else {
            Some(&g.global_assumptions)
        },
        exclusions: if g.exclusions.is_empty() {
            None
        } else {
            Some(&g.exclusions)
        },
    })?;
    Ok(digest)
}

fn collect_node_deps(n: &Node, g: &ContractGraph) -> Vec<String> {
    let mut deps = Vec::new();
    for fr in &n.fact_refs {
        deps.push(format!("fact:{fr}"));
    }
    for dr in &n.definition_refs {
        deps.push(format!("def:{dr}"));
    }
    for mg in &g.mutual_groups {
        if mg.node_ids.iter().any(|nid| nid == &n.id) {
            deps.push(format!("mutual_group:{}", mg.id));
        }
    }
    dedup_sorted(&deps)
}

fn dedup_sorted(input: &[String]) -> Vec<String> {
    let set: BTreeSet<&str> = input
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    set.into_iter().map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{
        InterfaceCase, MutualDependencyGroup, UIAssertion, SCHEMA_VERSION_SPEC_CHANGE,
    };
    use crate::types::{
        Counter, DesignOutcomePayload, ImplOutcomePayload, IsolationProperties, NullableError,
        SourceManifest, REASON_POLICY_VIOLATION, SCHEMA_VERSION_VERIFIER_OUTCOME,
    };

    fn sample_full_graph() -> ContractGraph {
        ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
            project_id: "proj-fd".to_string(),
            graph_id: "g-fd".to_string(),
            revision: "r1".to_string(),
            parent_spec_digest: String::new(),
            strict: None,
            domain_facts: vec![DomainFact {
                id: "f1".to_string(),
                content: "integer arithmetic".to_string(),
                pinned_source: String::new(),
                global: false,
            }],
            definitions: BTreeMap::new(),
            global_assumptions: Vec::new(),
            exclusions: Vec::new(),
            nodes: vec![
                {
                    let mut n = Node::new("goal-1", NodeType::CompositeGoal, "Parent goal");
                    n.guarantees = vec!["g_parent".to_string()];
                    n.fact_refs = vec!["f1".to_string()];
                    n
                },
                {
                    let mut n = Node::new("leaf-1", NodeType::FormalLeaf, "Leaf 1");
                    n.parent_id = "goal-1".to_string();
                    n.guarantees = vec!["g1".to_string()];
                    n.fact_refs = vec!["f1".to_string()];
                    n.required_cases = vec!["leaf-1/fixture_a".to_string()];
                    n
                },
                {
                    let mut n = Node::new("leaf-2", NodeType::FormalLeaf, "Leaf 2 (independent)");
                    n.guarantees = vec!["g2".to_string()];
                    n
                },
                {
                    let mut n = Node::new("iface-1", NodeType::InterfaceContract, "Public Parse API");
                    n.interface_cases = vec![
                        InterfaceCase {
                            id: "iface-1/success".to_string(),
                            category: "success".to_string(),
                            summary: "valid input".to_string(),
                        },
                        InterfaceCase {
                            id: "iface-1/boundary".to_string(),
                            category: "boundary".to_string(),
                            summary: "max size".to_string(),
                        },
                        InterfaceCase {
                            id: "iface-1/error".to_string(),
                            category: "error".to_string(),
                            summary: "invalid syntax".to_string(),
                        },
                    ];
                    n
                },
                {
                    let mut n = Node::new("ui-1", NodeType::UIBehavior, "Approval banner");
                    n.platform = "linux/amd64".to_string();
                    n.tolerances = "layout_px<=2".to_string();
                    n.ui_assertions = vec![UIAssertion {
                        id: "ui-1/render".to_string(),
                        kind: "rendering".to_string(),
                        condition: "shows diff summary".to_string(),
                    }];
                    n
                },
            ],
            edges: vec![DependencyEdge {
                id: "e1".to_string(),
                name: "provides_g1".to_string(),
                provider_id: "leaf-1".to_string(),
                consumer_id: "leaf-2".to_string(),
                fact_refs: vec!["f1".to_string()],
                ..Default::default()
            }],
            mutual_groups: Vec::new(),
            hidden_material_ref: String::new(),
            self_certified_claim: false,
        }
    }

    fn verified_tier2_props() -> IsolationProperties {
        IsolationProperties {
            ephemeral_sandbox: true,
            read_only_inputs: true,
            private_writable_outputs: true,
            clean_home_tmp: true,
            network_denied: true,
            resource_limits_enforced: true,
            external_supervisor: true,
            held_out_controller: false,
        }
    }

    fn empty_manifest() -> SourceManifest {
        SourceManifest {
            schema_version: String::new(),
            commit_oid: String::new(),
            tree_oid: String::new(),
            entries: Vec::new(),
            digest: String::new(),
        }
    }

    fn make_design_outcome(ob: &DerivedObligation) -> VerifierOutcome {
        VerifierOutcome {
            schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
            project_id: String::new(),
            subject_kind: SubjectKind::Design,
            manifest_digest: String::new(),
            purpose: ob.protected_query_type.clone(),
            group: String::new(),
            obligation_revision: String::new(),
            dependency_manifest_digest: String::new(),
            policy_digest: String::new(),
            spec_identity: String::new(),
            trust_epoch: Counter(0),
            salt: "salt-v1".to_string(),
            observable_inputs_digest: String::new(),
            run_id: String::new(),
            shard_id: String::new(),
            verifier_id: String::new(),
            verifier_binary_digest: String::new(),
            checker_id: String::new(),
            checker_digest: String::new(),
            invocation_digest: String::new(),
            environment_digest: String::new(),
            platform: String::new(),
            profile: String::new(),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: verified_tier2_props(),
            trust_domain: String::new(),
            evidence_kind: ob.check_kind.clone(),
            coverage_mode: String::new(),
            toolchain_constraint: String::new(),
            proof_format: String::new(),
            oracle_independence: String::new(),
            independent_observer: true,
            complete: true,
            bounds: Counter(0),
            seed: String::new(),
            replay_status: "replayed".to_string(),
            observed_assumptions: None,
            permitted_assumptions: None,
            observed_axioms: None,
            permitted_axioms: None,
            domain_verdict: DomainVerdict::Pass,
            execution_error: NullableError::null(),
            design: Some(DesignOutcomePayload {
                statement_id: ob.statement_id.clone(),
                target_digest: ob.target_digest.clone(),
                domain_digest: ob.domain_digest.clone(),
                transitive_deps: if ob.transitive_deps.is_empty() {
                    None
                } else {
                    Some(ob.transitive_deps.clone())
                },
                qualification_digest: String::new(),
                proof_or_model_digest: String::new(),
                observed_solver_verdict: ob.expected_solver_verdict.clone(),
            }),
            implementation: None,
        }
    }

    fn make_case(id: &str, leaf: &str, status: CaseOutcomeStatus, independent: bool, tc: u64) -> ObservedCase {
        ObservedCase {
            id: id.to_string(),
            package: String::new(),
            test: String::new(),
            leaf: leaf.to_string(),
            purpose: String::new(),
            status,
            duration_ms: Counter(0),
            terminal_count: Counter(tc),
            platform: String::new(),
            independent,
            event_id: String::new(),
            diagnostic: String::new(),
        }
    }

    fn make_impl_outcome(check_kind: &str, commit: &str, platform: &str, mut cases: Vec<ObservedCase>) -> VerifierOutcome {
        for c in &mut cases {
            if c.terminal_count.0 == 0 {
                c.terminal_count = Counter(1);
            }
        }
        VerifierOutcome {
            schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
            project_id: String::new(),
            subject_kind: SubjectKind::Implementation,
            manifest_digest: String::new(),
            purpose: check_kind.to_string(),
            group: String::new(),
            obligation_revision: String::new(),
            dependency_manifest_digest: String::new(),
            policy_digest: String::new(),
            spec_identity: String::new(),
            trust_epoch: Counter(0),
            salt: "salt-v1".to_string(),
            observable_inputs_digest: String::new(),
            run_id: String::new(),
            shard_id: String::new(),
            verifier_id: String::new(),
            verifier_binary_digest: String::new(),
            checker_id: String::new(),
            checker_digest: String::new(),
            invocation_digest: String::new(),
            environment_digest: String::new(),
            platform: platform.to_string(),
            profile: String::new(),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: verified_tier2_props(),
            trust_domain: String::new(),
            evidence_kind: check_kind.to_string(),
            coverage_mode: String::new(),
            toolchain_constraint: String::new(),
            proof_format: String::new(),
            oracle_independence: String::new(),
            independent_observer: true,
            complete: true,
            bounds: Counter(0),
            seed: String::new(),
            replay_status: String::new(),
            observed_assumptions: None,
            permitted_assumptions: None,
            observed_axioms: None,
            permitted_axioms: None,
            domain_verdict: DomainVerdict::Pass,
            execution_error: NullableError::null(),
            design: None,
            implementation: Some(ImplOutcomePayload {
                producing_commit: commit.to_string(),
                candidate_tree: String::new(),
                source_manifest: empty_manifest(),
                tested_object_digest: String::new(),
                build_provenance_digest: String::new(),
                effective_config_digest: String::new(),
                observable_git_inputs: None,
                expected_scope: None,
                observed_cases: Some(cases),
                case_claim_links: None,
            }),
        }
    }

    #[test]
    fn test_derive_and_evaluate_profile_evidence_r05_r06_r11_r15_r17() {
        let g = sample_full_graph();
        let obs = derive_obligations(&g).expect("derive_obligations");
        assert_eq!(obs.len(), 14);

        let design_outs: Vec<VerifierOutcome> = obs
            .iter()
            .filter(|ob| ob.subject_kind == SubjectKind::Design)
            .map(make_design_outcome)
            .collect();
        let design_refs: Vec<&VerifierOutcome> = design_outs.iter().collect();

        let impl_outs = [
            make_impl_outcome(
                CHECK_FORMAL_FIXTURES,
                "cand-1",
                "linux/amd64",
                vec![
                    make_case("leaf-1/fixture_a", "", CaseOutcomeStatus::Pass, true, 1),
                    make_case("leaf-2/fixture_ok", "", CaseOutcomeStatus::Pass, true, 1),
                ],
            ),
            make_impl_outcome(
                CHECK_BLACKBOX_TESTS,
                "cand-1",
                "linux/amd64",
                vec![
                    make_case("iface-1/success", "success", CaseOutcomeStatus::Pass, true, 1),
                    make_case("iface-1/boundary", "boundary", CaseOutcomeStatus::Pass, true, 1),
                    make_case("iface-1/error", "error", CaseOutcomeStatus::Pass, true, 1),
                ],
            ),
            make_impl_outcome(
                CHECK_UI_BEHAVIOR,
                "cand-1",
                "linux/amd64",
                vec![make_case("ui-1/render", "", CaseOutcomeStatus::Pass, true, 1)],
            ),
        ];
        let impl_refs: Vec<&VerifierOutcome> = impl_outs.iter().collect();

        // Full pass!
        let eval = evaluate_profile_evidence(&obs, &design_refs, &impl_refs, "cand-1").unwrap();
        assert!(eval.passed, "open: {:?}", eval.open_obligations);
        assert_eq!(eval.reused_design_ids.len(), 10);

        // R11 / R17: Code-only edit (cand-2) reuses valid design evidence while re-verifying impl at cand-2!
        let eval_old = evaluate_profile_evidence(&obs, &design_refs, &impl_refs, "cand-2").unwrap();
        assert!(!eval_old.passed);
        assert_eq!(eval_old.reused_design_ids.len(), 10);

        // R15: Design proof succeeds, formal_fixtures missing for leaf-1 -> BLOCKS!
        let impl_missing = [
            make_impl_outcome(
                CHECK_FORMAL_FIXTURES,
                "cand-1",
                "linux/amd64",
                vec![make_case("leaf-2/fixture_ok", "", CaseOutcomeStatus::Pass, true, 1)],
            ),
            impl_outs[1].clone(),
            impl_outs[2].clone(),
        ];
        let impl_missing_refs: Vec<&VerifierOutcome> = impl_missing.iter().collect();
        let eval_r15 =
            evaluate_profile_evidence(&obs, &design_refs, &impl_missing_refs, "cand-1").unwrap();
        assert!(!eval_r15.passed);
        assert_eq!(eval_r15.open_obligations.len(), 1);
        assert_eq!(eval_r15.open_obligations[0].id, "leaf:leaf-1:formal_fixtures");

        // R06: Unrelated equivalence query submitted for conflict obligation -> BLOCKS!
        let mut tampered_design = design_outs.clone();
        tampered_design[0].purpose = "unrelated_equiv".to_string();
        let tampered_refs: Vec<&VerifierOutcome> = tampered_design.iter().collect();
        let eval_r06 =
            evaluate_profile_evidence(&obs, &tampered_refs, &impl_refs, "cand-1").unwrap();
        assert!(!eval_r06.passed);

        // R06: Uncheckable UI behavior (missing tolerances) stays OPEN!
        let mut g_ui = sample_full_graph();
        g_ui.nodes[4].tolerances.clear();
        let obs_ui = derive_obligations(&g_ui).unwrap();
        let eval_ui =
            evaluate_profile_evidence(&obs_ui, &design_refs, &impl_refs, "cand-1").unwrap();
        assert!(!eval_ui.passed);
        assert!(eval_ui
            .open_obligations
            .iter()
            .any(|oo| oo.kind == CHECK_UI_BEHAVIOR));
    }

    #[test]
    fn test_node_type_change_cannot_downgrade() {
        let old_g = sample_full_graph();
        let mut new_g = sample_full_graph();
        new_g.revision = "r2".to_string();
        new_g.nodes[1].node_type = NodeType::UIBehavior;
        let err = derive_obligations_with_prior(Some(&old_g), &new_g).unwrap_err();
        let (status, reason, _) = err.gate_details(GateStatus::Failed, REASON_POLICY_VIOLATION);
        assert_eq!(status, GateStatus::PolicyViolation);
        assert_eq!(reason, REASON_ASSURANCE_DOWNGRADE);
        assert!(err.to_string().contains("leaf-1"));

        // P1-14: interface_contract -> composite_goal rejected.
        let mut new_g2 = sample_full_graph();
        new_g2.revision = "r3".to_string();
        new_g2.nodes[3].node_type = NodeType::CompositeGoal;
        assert!(derive_obligations_with_prior(Some(&old_g), &new_g2).is_err());

        // P1-14: ui_behavior -> composite_goal rejected.
        let mut new_g3 = sample_full_graph();
        new_g3.revision = "r4".to_string();
        new_g3.nodes[4].node_type = NodeType::CompositeGoal;
        assert!(derive_obligations_with_prior(Some(&old_g), &new_g3).is_err());
    }

    #[test]
    fn test_formal_design_audit_regressions_p0_27_p1_14() {
        let g = sample_full_graph();
        let obs = derive_obligations(&g).unwrap();
        let design_outs: Vec<VerifierOutcome> = obs
            .iter()
            .filter(|ob| ob.subject_kind == SubjectKind::Design)
            .map(make_design_outcome)
            .collect();
        let design_refs: Vec<&VerifierOutcome> = design_outs.iter().collect();

        let valid_impl = || {
            vec![
                make_impl_outcome(
                    CHECK_FORMAL_FIXTURES,
                    "cand-1",
                    "linux/amd64",
                    vec![
                        make_case("leaf-1/fixture_a", "", CaseOutcomeStatus::Pass, true, 1),
                        make_case("leaf-2/fixture_ok", "", CaseOutcomeStatus::Pass, true, 1),
                    ],
                ),
                make_impl_outcome(
                    CHECK_BLACKBOX_TESTS,
                    "cand-1",
                    "linux/amd64",
                    vec![
                        make_case("iface-1/success", "success", CaseOutcomeStatus::Pass, true, 1),
                        make_case("iface-1/boundary", "boundary", CaseOutcomeStatus::Pass, true, 1),
                        make_case("iface-1/error", "error", CaseOutcomeStatus::Pass, true, 1),
                    ],
                ),
                make_impl_outcome(
                    CHECK_UI_BEHAVIOR,
                    "cand-1",
                    "linux/amd64",
                    vec![make_case("ui-1/render", "", CaseOutcomeStatus::Pass, true, 1)],
                ),
            ]
        };

        // 1. ExpectedSalt mismatch rejected.
        let mut pol = default_evaluation_policy();
        pol.expected_salt = "expected-salt-xyz".to_string();
        let vi = valid_impl();
        let vi_refs: Vec<&VerifierOutcome> = vi.iter().collect();
        assert!(!evaluate_profile_evidence_with_policy(&obs, &design_refs, &vi_refs, "cand-1", &pol).unwrap().passed);

        // 2. Incomplete, non-independent observer, Tier0, unreplayed, bad axiom, bad assumption rejected.
        type OutcomeMutator = (&'static str, fn(&mut VerifierOutcome));
        let mutations: &[OutcomeMutator] = &[
            ("incomplete", |o| o.complete = false),
            ("non_indep", |o| o.independent_observer = false),
            ("tier0", |o| o.actual_isolation_tier = IsolationTier::Tier0),
            ("unreplayed", |o| o.replay_status = "unreplayed".to_string()),
            ("bad_axiom", |o| o.observed_axioms = Some(vec!["EvilAxiom".to_string()])),
            ("bad_assume", |o| o.observed_assumptions = Some(vec!["HiddenAssume".to_string()])),
        ];
        for (name, mutate) in mutations {
            let mut bad = design_outs.clone();
            mutate(&mut bad[0]);
            let bad_refs: Vec<&VerifierOutcome> = bad.iter().collect();
            let ev = evaluate_profile_evidence(&obs, &bad_refs, &vi_refs, "cand-1").unwrap();
            assert!(!ev.passed, "case {name} must fail closed");
        }

        // 3. Duplicate ObservedCase IDs (fail then pass) rejected.
        let mut dup = valid_impl();
        dup[0].implementation.as_mut().unwrap().observed_cases = Some(vec![
            make_case("leaf-1/fixture_a", "", CaseOutcomeStatus::Fail, true, 1),
            make_case("leaf-1/fixture_a", "", CaseOutcomeStatus::Pass, true, 1),
            make_case("leaf-2/fixture_ok", "", CaseOutcomeStatus::Pass, true, 1),
        ]);
        let dup_refs: Vec<&VerifierOutcome> = dup.iter().collect();
        assert!(!evaluate_profile_evidence(&obs, &design_refs, &dup_refs, "cand-1").unwrap().passed);

        // 4. TerminalCount != 1 rejected.
        let mut bad_tc = valid_impl();
        bad_tc[0].implementation.as_mut().unwrap().observed_cases.as_mut().unwrap()[0].terminal_count = Counter(2);
        let bad_tc_refs: Vec<&VerifierOutcome> = bad_tc.iter().collect();
        assert!(!evaluate_profile_evidence(&obs, &design_refs, &bad_tc_refs, "cand-1").unwrap().passed);

        // 5. Independent: false on formal_fixtures and ui_behavior rejected.
        let mut non_indep_fix = valid_impl();
        non_indep_fix[0].implementation.as_mut().unwrap().observed_cases.as_mut().unwrap()[0].independent = false;
        let nif_refs: Vec<&VerifierOutcome> = non_indep_fix.iter().collect();
        assert!(!evaluate_profile_evidence(&obs, &design_refs, &nif_refs, "cand-1").unwrap().passed);

        let mut non_indep_ui = valid_impl();
        non_indep_ui[2].implementation.as_mut().unwrap().observed_cases.as_mut().unwrap()[0].independent = false;
        let niu_refs: Vec<&VerifierOutcome> = non_indep_ui.iter().collect();
        assert!(!evaluate_profile_evidence(&obs, &design_refs, &niu_refs, "cand-1").unwrap().passed);

        // 6. Prefix collision leaf-10/unrelated must NOT satisfy leaf-1.
        let g_prefix = ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
            project_id: "p".to_string(),
            graph_id: "g".to_string(),
            revision: "r1".to_string(),
            nodes: vec![Node::new("leaf-1", NodeType::FormalLeaf, "leaf one")],
            ..Default::default()
        };
        let obs_p = derive_obligations(&g_prefix).unwrap();
        let design_p: Vec<VerifierOutcome> = obs_p
            .iter()
            .filter(|ob| ob.subject_kind == SubjectKind::Design)
            .map(make_design_outcome)
            .collect();
        let design_p_refs: Vec<&VerifierOutcome> = design_p.iter().collect();
        let impl_p = [make_impl_outcome(
            CHECK_FORMAL_FIXTURES,
            "cand-1",
            "linux/amd64",
            vec![make_case("leaf-10/unrelated", "", CaseOutcomeStatus::Pass, true, 1)],
        )];
        let impl_p_refs: Vec<&VerifierOutcome> = impl_p.iter().collect();
        assert!(!evaluate_profile_evidence(&obs_p, &design_p_refs, &impl_p_refs, "cand-1").unwrap().passed);

        // 7. Single combined blackbox test must NOT satisfy all 3 categories.
        let g_iface = ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
            project_id: "p".to_string(),
            graph_id: "g".to_string(),
            revision: "r1".to_string(),
            nodes: vec![Node::new("iface-1", NodeType::InterfaceContract, "api")],
            ..Default::default()
        };
        let obs_i = derive_obligations(&g_iface).unwrap();
        let impl_i = [make_impl_outcome(
            CHECK_BLACKBOX_TESTS,
            "cand-1",
            "linux/amd64",
            vec![make_case(
                "iface-1/success_boundary_error",
                "success_boundary_error",
                CaseOutcomeStatus::Pass,
                true,
                1,
            )],
        )];
        let impl_i_refs: Vec<&VerifierOutcome> = impl_i.iter().collect();
        assert!(!evaluate_profile_evidence(&obs_i, &[], &impl_i_refs, "cand-1").unwrap().passed);

        // 8. P1-14 / R17: Mutating unrelated non-global fact f1 MUST NOT change leaf-2's domain_digest.
        let mut g2 = sample_full_graph();
        g2.revision = "r2".to_string();
        g2.domain_facts[0].content = "int128 arithmetic".to_string();
        let obs2 = derive_obligations(&g2).unwrap();
        let d1 = &obs.iter().find(|o| o.id == "leaf:leaf-2:conflict").unwrap().domain_digest;
        let d2 = &obs2.iter().find(|o| o.id == "leaf:leaf-2:conflict").unwrap().domain_digest;
        assert!(!d1.is_empty() && d1 == d2, "R17 violated: {d1} vs {d2}");

        // 9. P1-R2-03: Removing MutualDependencyGroup rejects stale design outcome with non-empty transitive_deps.
        let g_mut_old = ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
            project_id: "p".to_string(),
            graph_id: "g".to_string(),
            revision: "r1".to_string(),
            nodes: vec![
                Node::new("leaf-m1", NodeType::FormalLeaf, "m1"),
                Node::new("leaf-m2", NodeType::FormalLeaf, "m2"),
            ],
            mutual_groups: vec![MutualDependencyGroup {
                id: "M1".into(),
                node_ids: vec!["leaf-m1".into(), "leaf-m2".into()],
                composition_rule: "induct".into(),
                justification: "mutual".into(),
            }],
            ..Default::default()
        };
        let g_mut_new = ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
            project_id: "p".to_string(),
            graph_id: "g".to_string(),
            revision: "r2".to_string(),
            nodes: g_mut_old.nodes.clone(),
            ..Default::default()
        };
        let obs_old_m = derive_obligations(&g_mut_old).unwrap();
        let obs_new_m = derive_obligations(&g_mut_new).unwrap();
        let stale_m: Vec<VerifierOutcome> = obs_old_m
            .iter()
            .filter(|ob| ob.subject_kind == SubjectKind::Design)
            .map(make_design_outcome)
            .collect();
        let stale_m_refs: Vec<&VerifierOutcome> = stale_m.iter().collect();
        let impl_new_m = [make_impl_outcome(
            CHECK_FORMAL_FIXTURES,
            "cand-1",
            "linux/amd64",
            vec![
                make_case("leaf-m1/fx", "", CaseOutcomeStatus::Pass, true, 1),
                make_case("leaf-m2/fx", "", CaseOutcomeStatus::Pass, true, 1),
            ],
        )];
        let impl_new_m_refs: Vec<&VerifierOutcome> = impl_new_m.iter().collect();
        assert!(!evaluate_profile_evidence(&obs_new_m, &stale_m_refs, &impl_new_m_refs, "cand-1").unwrap().passed);

        // 10. expected_solver_verdict mismatch or missing rejected.
        let mut wrong_v = design_outs.clone();
        for (i, ob) in obs.iter().filter(|o| o.subject_kind == SubjectKind::Design).enumerate() {
            if ob.check_kind == CHECK_PREMISE_SAT {
                wrong_v[i].design.as_mut().unwrap().observed_solver_verdict = "unsat".to_string();
            }
        }
        let wrong_v_refs: Vec<&VerifierOutcome> = wrong_v.iter().collect();
        assert!(!evaluate_profile_evidence(&obs, &wrong_v_refs, &vi_refs, "cand-1").unwrap().passed);

        let mut missing_v = design_outs.clone();
        for (i, ob) in obs.iter().filter(|o| o.subject_kind == SubjectKind::Design).enumerate() {
            if ob.check_kind == CHECK_CONFLICT {
                missing_v[i].design.as_mut().unwrap().observed_solver_verdict.clear();
            }
        }
        let missing_v_refs: Vec<&VerifierOutcome> = missing_v.iter().collect();
        assert!(!evaluate_profile_evidence(&obs, &missing_v_refs, &vi_refs, "cand-1").unwrap().passed);
    }
}
