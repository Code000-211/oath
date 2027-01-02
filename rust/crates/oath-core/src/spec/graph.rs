//! Typed `oath.spec-change.v1` contract graph validation and canonical digests,
//! matching `internal/spec/graph.go`.

use crate::enrollment::is_lower_hex_64;
use crate::jcs::{canonical_json_and_sha256, validate_strict_json_no_case_collisions};
use crate::spec::lineage::StrictConfig;
use crate::types::{
    GateStatus, OathError, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_POLICY_VIOLATION,
    REASON_PROHIBITED_CONTROL_MUTATION,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

/// Sole accepted contract graph schema version (docs/SPEC.md §2).
pub const SCHEMA_VERSION_SPEC_CHANGE: &str = "oath.spec-change.v1";

/// Strictly allowlisted typed contract graph node kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeType {
    #[serde(rename = "formal_leaf")]
    FormalLeaf,
    #[serde(rename = "composite_goal")]
    CompositeGoal,
    #[serde(rename = "interface_contract")]
    InterfaceContract,
    #[serde(rename = "ui_behavior")]
    UIBehavior,
}

/// Binds a contract statement or clause to a target identifier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingEntry {
    #[serde(default)]
    pub source_id: String,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub kind: String,
}

/// Named domain fact or pinned external source referenced by nodes or edges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainFact {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub content: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pinned_source: String,
    #[serde(default)]
    pub global: bool,
}

/// Blackbox interface test obligation category.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceCase {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub category: String, // "success" | "boundary" | "error"
    #[serde(default)]
    pub summary: String,
}

/// Observable structural, interaction, or rendering UI assertion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UIAssertion {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String, // "structural" | "interaction" | "rendering"
    #[serde(default)]
    pub condition: String,
}

/// One typed node in a `ContractGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: NodeType,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_id: String,
    #[serde(default)]
    pub statement: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub formal_body: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guarantees: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fact_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub definition_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<MappingEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_cases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface_cases: Vec<InterfaceCase>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui_assertions: Vec<UIAssertion>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tolerances: String,
    #[serde(default)]
    pub uncheckable: bool,
    #[serde(default)]
    pub uncertain_independence: bool,
    // Fields explicitly rejected when misused by untrusted proposals:
    #[serde(default)]
    pub self_certified: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verdict: String,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exec_command: String,
}

impl Node {
    /// Convenience constructor for a node with empty optional collections.
    pub fn new(id: impl Into<String>, node_type: NodeType, statement: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            node_type,
            parent_id: String::new(),
            statement: statement.into(),
            domain: String::new(),
            signature: String::new(),
            formal_body: String::new(),
            assumptions: Vec::new(),
            guarantees: Vec::new(),
            fact_refs: Vec::new(),
            definition_refs: Vec::new(),
            mappings: Vec::new(),
            required_cases: Vec::new(),
            interface_cases: Vec::new(),
            ui_assertions: Vec::new(),
            platform: String::new(),
            tolerances: String::new(),
            uncheckable: false,
            uncertain_independence: false,
            self_certified: false,
            verdict: String::new(),
            hidden: false,
            secret_ref: String::new(),
            exec_command: String::new(),
        }
    }
}

/// Named provider -> consumer relationship with shared conditions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyEdge {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub consumer_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_conditions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fact_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub definition_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<MappingEntry>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub guarantee_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assumption_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exec_command: String,
    #[serde(default)]
    pub hidden: bool,
}

/// Explicitly justifies a mutual dependency cycle with a composition rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutualDependencyGroup {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub composition_rule: String,
    #[serde(default)]
    pub justification: String,
}

/// Canonical `oath.spec-change.v1` contract graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractGraph {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub graph_id: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_spec_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<StrictConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_facts: Vec<DomainFact>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub definitions: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_assumptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<String>,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<DependencyEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutual_groups: Vec<MutualDependencyGroup>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hidden_material_ref: String,
    #[serde(default)]
    pub self_certified_claim: bool,
}

static INLINE_EXEC_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"(?i)\b(?:sh|bash|zsh|dash|ksh|cmd\.exe|powershell)\s+-c\b").unwrap(),
        Regex::new(r"\$\([^)]+\)").unwrap(),
        Regex::new(r"`[^`]+`").unwrap(),
        Regex::new(r"(?i)\b(?:os\.system|subprocess\.(?:run|popen|call)|exec\.Command|eval\s*\(|child_process)\b").unwrap(),
        Regex::new(r"(?i)\b(?:curl|wget)\s+https?://").unwrap(),
    ]
});

static SELF_CERTIFIED_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![Regex::new(
        r"(?i)^\s*(?:verdict\s*[:=]\s*pass|self[_-]?certified|approved\s*[:=]\s*true|status\s*[:=]\s*eligible)\s*$",
    )
    .unwrap()]
});

fn contains_inline_exec(s: &str) -> bool {
    !s.is_empty() && INLINE_EXEC_PATTERNS.iter().any(|re| re.is_match(s))
}

fn is_self_certified_text(s: &str) -> bool {
    SELF_CERTIFIED_PATTERNS.iter().any(|re| re.is_match(s))
}

/// Strictly decodes raw JSON bytes into a `ContractGraph` (rejecting duplicate/case-colliding
/// keys and unknown fields) and validates all graph invariants.
pub fn parse_contract_graph(raw: &[u8]) -> Result<ContractGraph, OathError> {
    validate_strict_json_no_case_collisions(raw)?;
    let g: ContractGraph = serde_json::from_slice(raw).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("strict JSON decode failed for contract graph: {e}"),
            false,
        )
    })?;
    validate_graph(&g)?;
    Ok(g)
}

/// Enforces every structural, semantic, and security invariant of `oath.spec-change.v1`
/// (docs/SPEC.md §2, R05, R12, R16).
pub fn validate_graph(g: &ContractGraph) -> Result<(), OathError> {
    if g.schema_version != SCHEMA_VERSION_SPEC_CHANGE {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "unsupported contract graph schema_version {:?}, want {SCHEMA_VERSION_SPEC_CHANGE:?}",
                g.schema_version
            ),
            false,
        ));
    }
    if g.project_id.trim().is_empty() || g.graph_id.trim().is_empty() || g.revision.trim().is_empty()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "contract graph requires non-empty project_id, graph_id, and revision",
            false,
        ));
    }
    if !g.hidden_material_ref.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "public contract graph must not contain hidden_material_ref",
            false,
        ));
    }
    if g.self_certified_claim {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "contract graph must not self-certify authority or verdict",
            false,
        ));
    }

    if let Some(strict) = &g.strict {
        validate_strict_config_struct(strict)?;
    }
    for a in &g.global_assumptions {
        if contains_inline_exec(a) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                "global assumption contains inline executable command",
                false,
            ));
        }
    }
    for ex in &g.exclusions {
        if contains_inline_exec(ex) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                "exclusion contains inline executable command",
                false,
            ));
        }
    }
    for (k, v) in &g.definitions {
        if k.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "definition key must not be empty",
                false,
            ));
        }
        if contains_inline_exec(k) || contains_inline_exec(v) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("definition {k:?} contains inline executable command"),
                false,
            ));
        }
    }

    // Index domain facts and reject duplicates.
    let mut facts: HashMap<&str, &DomainFact> = HashMap::with_capacity(g.domain_facts.len());
    for f in &g.domain_facts {
        if f.id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "domain fact ID must not be empty",
                false,
            ));
        }
        if facts.insert(f.id.as_str(), f).is_some() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("duplicate domain fact ID {:?}", f.id),
                false,
            ));
        }
        if contains_inline_exec(&f.id)
            || contains_inline_exec(&f.content)
            || contains_inline_exec(&f.pinned_source)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("domain fact {:?} contains inline executable command", f.id),
                false,
            ));
        }
    }

    // Index nodes and validate node invariants.
    let mut nodes: HashMap<&str, &Node> = HashMap::with_capacity(g.nodes.len());
    for n in &g.nodes {
        if n.id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "node ID must not be empty",
                false,
            ));
        }
        if nodes.insert(n.id.as_str(), n).is_some() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("duplicate node ID {:?}", n.id),
                false,
            ));
        }
        if n.statement.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("node {:?} requires non-empty statement", n.id),
                false,
            ));
        }
        if n.self_certified || !n.verdict.trim().is_empty() || is_self_certified_text(&n.statement) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("node {:?} must not carry self-certified verdict", n.id),
                false,
            ));
        }
        if n.hidden || !n.secret_ref.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "node {:?} must not embed hidden material or secret_ref",
                    n.id
                ),
                false,
            ));
        }
        if !n.exec_command.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("node {:?} contains forbidden exec_command", n.id),
                false,
            ));
        }
        if contains_inline_exec(&n.id)
            || contains_inline_exec(&n.statement)
            || contains_inline_exec(&n.formal_body)
            || contains_inline_exec(&n.domain)
            || contains_inline_exec(&n.signature)
            || contains_inline_exec(&n.platform)
            || contains_inline_exec(&n.tolerances)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("node {:?} contains inline executable command", n.id),
                false,
            ));
        }
        for rc in &n.required_cases {
            if contains_inline_exec(rc) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!(
                        "node {:?} required_case contains inline executable command",
                        n.id
                    ),
                    false,
                ));
            }
        }
        for a in &n.assumptions {
            if contains_inline_exec(a) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!(
                        "node {:?} assumption contains inline executable command",
                        n.id
                    ),
                    false,
                ));
            }
        }
        for gr in &n.guarantees {
            if contains_inline_exec(gr) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!(
                        "node {:?} guarantee contains inline executable command",
                        n.id
                    ),
                    false,
                ));
            }
        }
        for fr in &n.fact_refs {
            if !facts.contains_key(fr.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("node {:?} references dangling domain fact {fr:?}", n.id),
                    false,
                ));
            }
        }
        for dr in &n.definition_refs {
            if !g.definitions.contains_key(dr) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("node {:?} references dangling definition {dr:?}", n.id),
                    false,
                ));
            }
        }
        validate_mappings(&format!("node {:?}", n.id), &n.mappings)?;
        for ic in &n.interface_cases {
            if !matches!(ic.category.as_str(), "success" | "boundary" | "error") {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "node {:?} interface case {:?} has unknown category {:?}",
                        n.id, ic.id, ic.category
                    ),
                    false,
                ));
            }
            if ic.id.trim().is_empty()
                || contains_inline_exec(&ic.id)
                || contains_inline_exec(&ic.summary)
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("node {:?} has invalid interface case {:?}", n.id, ic.id),
                    false,
                ));
            }
        }
        for ua in &n.ui_assertions {
            if !matches!(ua.kind.as_str(), "structural" | "interaction" | "rendering") {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "node {:?} UI assertion {:?} has unknown kind {:?}",
                        n.id, ua.id, ua.kind
                    ),
                    false,
                ));
            }
            if ua.id.trim().is_empty()
                || ua.condition.trim().is_empty()
                || contains_inline_exec(&ua.id)
                || contains_inline_exec(&ua.condition)
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("node {:?} has invalid UI assertion {:?}", n.id, ua.id),
                    false,
                ));
            }
        }
    }

    // Validate ParentID references and containment cycles.
    for n in &g.nodes {
        if !n.parent_id.is_empty() && !nodes.contains_key(n.parent_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "node {:?} references dangling parent_id {:?}",
                    n.id, n.parent_id
                ),
                false,
            ));
        }
    }
    detect_containment_cycles(&nodes)?;

    // Validate edges and build dependency adjacency list.
    let mut edge_ids: HashSet<&str> = HashSet::with_capacity(g.edges.len());
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(nodes.len());
    for e in &g.edges {
        if e.id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "dependency edge ID must not be empty",
                false,
            ));
        }
        if !edge_ids.insert(e.id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("duplicate dependency edge ID {:?}", e.id),
                false,
            ));
        }
        if e.hidden {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("edge {:?} must not contain hidden material", e.id),
                false,
            ));
        }
        if !e.exec_command.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("edge {:?} contains forbidden exec_command", e.id),
                false,
            ));
        }
        if contains_inline_exec(&e.id)
            || contains_inline_exec(&e.name)
            || contains_inline_exec(&e.guarantee_ref)
            || contains_inline_exec(&e.assumption_ref)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("edge {:?} contains inline executable command", e.id),
                false,
            ));
        }
        for sc in &e.shared_conditions {
            if contains_inline_exec(sc) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_PROHIBITED_CONTROL_MUTATION,
                    format!(
                        "edge {:?} shared condition contains inline executable command",
                        e.id
                    ),
                    false,
                ));
            }
        }
        if !nodes.contains_key(e.provider_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "edge {:?} references dangling provider_id {:?}",
                    e.id, e.provider_id
                ),
                false,
            ));
        }
        if !nodes.contains_key(e.consumer_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "edge {:?} references dangling consumer_id {:?}",
                    e.id, e.consumer_id
                ),
                false,
            ));
        }
        // Reject self-loops unconditionally regardless of mutual_groups membership (P1-13).
        if e.provider_id == e.consumer_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "edge {:?} is a forbidden self-loop on node {:?}",
                    e.id, e.provider_id
                ),
                false,
            ));
        }
        for fr in &e.fact_refs {
            if !facts.contains_key(fr.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("edge {:?} references dangling domain fact {fr:?}", e.id),
                    false,
                ));
            }
        }
        for dr in &e.definition_refs {
            if !g.definitions.contains_key(dr) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("edge {:?} references dangling definition {dr:?}", e.id),
                    false,
                ));
            }
        }
        validate_mappings(&format!("edge {:?}", e.id), &e.mappings)?;
        adj.entry(e.provider_id.as_str())
            .or_default()
            .push(e.consumer_id.as_str());
    }

    // Validate mutual dependency groups.
    let mut group_ids: HashSet<&str> = HashSet::with_capacity(g.mutual_groups.len());
    let mut covered_groups: Vec<HashSet<&str>> = Vec::with_capacity(g.mutual_groups.len());
    for mg in &g.mutual_groups {
        if mg.id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "mutual dependency group ID must not be empty",
                false,
            ));
        }
        if !group_ids.insert(mg.id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("duplicate mutual dependency group ID {:?}", mg.id),
                false,
            ));
        }
        if mg.node_ids.len() < 2 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "mutual dependency group {:?} requires at least 2 nodes",
                    mg.id
                ),
                false,
            ));
        }
        if mg.composition_rule.trim().is_empty() || mg.justification.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "mutual dependency group {:?} requires non-empty composition_rule and justification",
                    mg.id
                ),
                false,
            ));
        }
        if contains_inline_exec(&mg.composition_rule) || contains_inline_exec(&mg.justification) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!(
                    "mutual dependency group {:?} contains inline executable command",
                    mg.id
                ),
                false,
            ));
        }
        let mut set: HashSet<&str> = HashSet::with_capacity(mg.node_ids.len());
        for nid in &mg.node_ids {
            if !nodes.contains_key(nid.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "mutual dependency group {:?} references dangling node {nid:?}",
                        mg.id
                    ),
                    false,
                ));
            }
            if !set.insert(nid.as_str()) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!(
                        "mutual dependency group {:?} lists duplicate node {nid:?}",
                        mg.id
                    ),
                    false,
                ));
            }
        }
        covered_groups.push(set);
    }

    // Reject any non-trivial mutual dependency cycle lacking an explicit covering group.
    let sccs = tarjan_scc(&nodes, &adj);
    for mut scc in sccs {
        let is_cycle = scc.len() > 1
            || (scc.len() == 1
                && adj
                    .get(scc[0])
                    .is_some_and(|dsts| dsts.contains(&scc[0])));
        if !is_cycle {
            continue;
        }
        let covered = covered_groups
            .iter()
            .any(|grp| scc.iter().all(|nid| grp.contains(nid)));
        if !covered {
            scc.sort_unstable();
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "mutual dependency cycle {scc:?} lacks an explicit covering mutual_groups entry with composition_rule"
                ),
                false,
            ));
        }
    }

    Ok(())
}

fn validate_mappings(owner: &str, mappings: &[MappingEntry]) -> Result<(), OathError> {
    let mut seen_source: HashSet<&str> = HashSet::with_capacity(mappings.len());
    for m in mappings {
        if m.source_id.trim().is_empty()
            || m.target_id.trim().is_empty()
            || m.kind.trim().is_empty()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("{owner} contains incomplete mapping entry"),
                false,
            ));
        }
        if contains_inline_exec(&m.source_id)
            || contains_inline_exec(&m.target_id)
            || contains_inline_exec(&m.kind)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_PROHIBITED_CONTROL_MUTATION,
                format!("{owner} mapping contains inline executable command"),
                false,
            ));
        }
        if !seen_source.insert(m.source_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "{owner} has ambiguous duplicate mapping for source_id {:?}",
                    m.source_id
                ),
                false,
            ));
        }
    }
    Ok(())
}

fn validate_strict_config_struct(s: &StrictConfig) -> Result<(), OathError> {
    if !s.enabled {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "contract graph strict config must be enabled when present",
            false,
        ));
    }
    let expected_commit = s.expected_spec_commit.trim();
    if expected_commit.is_empty() || expected_commit != s.expected_spec_commit {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "contract graph strict config missing or malformed expected_spec_commit",
            false,
        ));
    }
    if !is_lower_hex_64(s.expected_raw_sha256.trim())
        || s.expected_raw_sha256.trim() != s.expected_raw_sha256
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "contract graph strict config expected_raw_sha256 must be 64-char lowercase hex",
            false,
        ));
    }
    if s.lineage.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "contract graph strict config requires non-empty lineage",
            false,
        ));
    }
    if s.allowed_signers.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "contract graph strict config requires non-empty allowed_signers",
            false,
        ));
    }
    if s.signed_envelope.is_none() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "contract graph strict config requires top-level signed_envelope",
            false,
        ));
    }
    let mut seen: HashSet<&str> = HashSet::with_capacity(s.lineage.len());
    for (i, link) in s.lineage.iter().enumerate() {
        let c = link.commit_oid.trim();
        if c.is_empty() || c != link.commit_oid {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("strict lineage[{i}] missing or malformed commit_oid"),
                false,
            ));
        }
        if !seen.insert(c) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("strict lineage contains duplicate commit {c:?}"),
                false,
            ));
        }
        if !is_lower_hex_64(&link.raw_sha256) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("strict lineage[{i}] invalid raw_sha256"),
                false,
            ));
        }
        if link.envelope.is_none() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("strict lineage[{i}] missing cryptographic DSSE envelope"),
                false,
            ));
        }
        if i > 0 && link.parent_commit_oid != s.lineage[i - 1].commit_oid {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("strict lineage broken at index {i}"),
                false,
            ));
        }
    }
    let tip = &s.lineage[s.lineage.len() - 1];
    if tip.commit_oid != expected_commit || tip.raw_sha256 != s.expected_raw_sha256 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "strict lineage tip does not match expected_spec_commit/expected_raw_sha256",
            false,
        ));
    }
    Ok(())
}

fn detect_containment_cycles(nodes: &HashMap<&str, &Node>) -> Result<(), OathError> {
    let mut state: HashMap<&str, u8> = HashMap::with_capacity(nodes.len());
    for &id in nodes.keys() {
        if state.get(id).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut cur = id;
        let mut chain: Vec<&str> = Vec::new();
        while !cur.is_empty() {
            match state.get(cur).copied().unwrap_or(0) {
                2 => break,
                1 => {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("containment cycle detected involving node {cur:?} ({chain:?})"),
                        false,
                    ));
                }
                _ => {
                    state.insert(cur, 1);
                    chain.push(cur);
                    cur = nodes[cur].parent_id.as_str();
                }
            }
        }
        for c in chain {
            state.insert(c, 2);
        }
    }
    Ok(())
}

fn tarjan_scc<'a>(
    nodes: &HashMap<&'a str, &Node>,
    adj: &HashMap<&'a str, Vec<&'a str>>,
) -> Vec<Vec<&'a str>> {
    struct State<'a> {
        index: usize,
        indices: HashMap<&'a str, usize>,
        lowlink: HashMap<&'a str, usize>,
        on_stack: HashSet<&'a str>,
        stack: Vec<&'a str>,
        sccs: Vec<Vec<&'a str>>,
    }

    impl<'a> State<'a> {
        fn strong_connect(&mut self, v: &'a str, adj: &HashMap<&'a str, Vec<&'a str>>) {
            self.index += 1;
            self.indices.insert(v, self.index);
            self.lowlink.insert(v, self.index);
            self.stack.push(v);
            self.on_stack.insert(v);

            let mut neighbors: Vec<&'a str> = adj.get(v).cloned().unwrap_or_default();
            neighbors.sort_unstable();
            for w in neighbors {
                if !self.indices.contains_key(w) {
                    self.strong_connect(w, adj);
                    let lw = self.lowlink[w];
                    let lv = self.lowlink[v];
                    if lw < lv {
                        self.lowlink.insert(v, lw);
                    }
                } else if self.on_stack.contains(w) {
                    let iw = self.indices[w];
                    let lv = self.lowlink[v];
                    if iw < lv {
                        self.lowlink.insert(v, iw);
                    }
                }
            }

            if self.lowlink[v] == self.indices[v] {
                let mut comp = Vec::new();
                while let Some(w) = self.stack.pop() {
                    self.on_stack.remove(w);
                    comp.push(w);
                    if w == v {
                        break;
                    }
                }
                self.sccs.push(comp);
            }
        }
    }

    let mut keys: Vec<&'a str> = nodes.keys().copied().collect();
    keys.sort_unstable();
    let mut st = State {
        index: 0,
        indices: HashMap::with_capacity(nodes.len()),
        lowlink: HashMap::with_capacity(nodes.len()),
        on_stack: HashSet::with_capacity(nodes.len()),
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for k in keys {
        if !st.indices.contains_key(k) {
            st.strong_connect(k, adj);
        }
    }
    st.sccs
}

/// Computes the RFC 8785 canonical SHA-256 digest of a `ContractGraph`.
pub fn compute_graph_digest(g: &ContractGraph) -> Result<String, OathError> {
    let (_, digest) = canonical_json_and_sha256(g)?;
    Ok(digest)
}

/// Computes the RFC 8785 canonical SHA-256 digest of a `Node`.
pub fn compute_node_digest(n: &Node) -> Result<String, OathError> {
    let (_, digest) = canonical_json_and_sha256(n)?;
    Ok(digest)
}

/// Computes the RFC 8785 canonical SHA-256 digest of a `DependencyEdge`.
pub fn compute_edge_digest(e: &DependencyEdge) -> Result<String, OathError> {
    let (_, digest) = canonical_json_and_sha256(e)?;
    Ok(digest)
}
