//! Exact affected closure computation across old and proposed contract graphs
//! (R05, R11, R17, R35), matching `internal/spec/closure.go`.

use crate::jcs::canonical_json_and_sha256;
use crate::spec::graph::{validate_graph, ContractGraph, DependencyEdge, DomainFact, MutualDependencyGroup, Node};
use crate::types::{GateStatus, OathError, REASON_INVALID_SIGNATURE_OR_SCHEMA};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Exact invalidated and preserved nodes/edges across old and proposed contract graphs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedClosure {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_fact_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_definitions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_node_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_edge_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_node_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_edge_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_node_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_edge_ids: Vec<String>,
    #[serde(default)]
    pub global_invalidated: bool,
    #[serde(default)]
    pub closure_digest: String,
}

impl AffectedClosure {
    /// Reports whether `node_id` is inside the invalidated closure.
    pub fn is_node_affected(&self, node_id: &str) -> bool {
        self.global_invalidated || self.affected_node_ids.iter().any(|id| id == node_id)
    }

    /// Reports whether `edge_id` is inside the invalidated closure.
    pub fn is_edge_affected(&self, edge_id: &str) -> bool {
        self.global_invalidated || self.affected_edge_ids.iter().any(|id| id == edge_id)
    }
}

/// Computes the exact impacted closure from BOTH `old_graph` AND `new_graph` when a
/// child guarantee, domain fact, definition, assumption, mapping, or dependency edge
/// changes or is removed under the same ID (R05, R11, R17, R35).
pub fn compute_affected_closure(
    old_graph: &ContractGraph,
    new_graph: &ContractGraph,
) -> Result<AffectedClosure, OathError> {
    validate_graph(old_graph)?;
    validate_graph(new_graph)?;

    let old_nodes: HashMap<&str, &Node> = old_graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let new_nodes: HashMap<&str, &Node> = new_graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let old_edges: HashMap<&str, &DependencyEdge> = old_graph.edges.iter().map(|e| (e.id.as_str(), e)).collect();
    let new_edges: HashMap<&str, &DependencyEdge> = new_graph.edges.iter().map(|e| (e.id.as_str(), e)).collect();
    let old_facts: HashMap<&str, &DomainFact> = old_graph.domain_facts.iter().map(|f| (f.id.as_str(), f)).collect();
    let new_facts: HashMap<&str, &DomainFact> = new_graph.domain_facts.iter().map(|f| (f.id.as_str(), f)).collect();
    let old_groups: HashMap<&str, &MutualDependencyGroup> = old_graph.mutual_groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let new_groups: HashMap<&str, &MutualDependencyGroup> = new_graph.mutual_groups.iter().map(|g| (g.id.as_str(), g)).collect();

    let mut changed_facts: BTreeSet<String> = BTreeSet::new();
    let mut changed_defs: BTreeSet<String> = BTreeSet::new();
    let mut changed_nodes: BTreeSet<String> = BTreeSet::new();
    let mut changed_edges: BTreeSet<String> = BTreeSet::new();
    let mut affected_nodes: BTreeSet<String> = BTreeSet::new();
    let mut affected_edges: BTreeSet<String> = BTreeSet::new();
    let mut global_invalidated = false;

    if !equal_digest(&old_graph.global_assumptions, &new_graph.global_assumptions)
        || !equal_digest(&old_graph.exclusions, &new_graph.exclusions)
    {
        global_invalidated = true;
    }

    for (&id, &of) in &old_facts {
        match new_facts.get(id) {
            Some(&nf) if equal_digest(of, nf) => {}
            opt_nf => {
                changed_facts.insert(id.to_string());
                if of.global || opt_nf.is_some_and(|nf| nf.global) {
                    global_invalidated = true;
                }
            }
        }
    }
    for (&id, &nf) in &new_facts {
        if !old_facts.contains_key(id) {
            changed_facts.insert(id.to_string());
            if nf.global {
                global_invalidated = true;
            }
        }
    }

    for (k, ov) in &old_graph.definitions {
        if new_graph.definitions.get(k) != Some(ov) {
            changed_defs.insert(k.clone());
        }
    }
    for k in new_graph.definitions.keys() {
        if !old_graph.definitions.contains_key(k) {
            changed_defs.insert(k.clone());
        }
    }

    for (&id, &on) in &old_nodes {
        let opt_nn = new_nodes.get(id).copied();
        if opt_nn.is_none_or(|nn| !equal_digest(on, nn)) {
            changed_nodes.insert(id.to_string());
            affected_nodes.insert(id.to_string());
        }
        if !on.parent_id.is_empty() && opt_nn.is_none_or(|nn| on.parent_id != nn.parent_id) {
            affected_nodes.insert(on.parent_id.clone());
        }
        if let Some(nn) = opt_nn
            && !nn.parent_id.is_empty()
            && on.parent_id != nn.parent_id
        {
            affected_nodes.insert(nn.parent_id.clone());
        }
    }
    for (&id, &nn) in &new_nodes {
        if !old_nodes.contains_key(id) {
            changed_nodes.insert(id.to_string());
            affected_nodes.insert(id.to_string());
            if !nn.parent_id.is_empty() {
                affected_nodes.insert(nn.parent_id.clone());
            }
        }
    }

    for (&id, &oe) in &old_edges {
        let opt_ne = new_edges.get(id).copied();
        if opt_ne.is_none_or(|ne| !equal_digest(oe, ne)) {
            changed_edges.insert(id.to_string());
            affected_edges.insert(id.to_string());
            affected_nodes.insert(oe.provider_id.clone());
            affected_nodes.insert(oe.consumer_id.clone());
            if let Some(ne) = opt_ne {
                affected_nodes.insert(ne.provider_id.clone());
                affected_nodes.insert(ne.consumer_id.clone());
            }
        }
    }
    for (&id, &ne) in &new_edges {
        if !old_edges.contains_key(id) {
            changed_edges.insert(id.to_string());
            affected_edges.insert(id.to_string());
            affected_nodes.insert(ne.provider_id.clone());
            affected_nodes.insert(ne.consumer_id.clone());
        }
    }

    let mut changed_groups = false;
    for (&id, &og) in &old_groups {
        let opt_ng = new_groups.get(id).copied();
        if opt_ng.is_none_or(|ng| !equal_digest(og, ng)) {
            changed_groups = true;
            for nid in &og.node_ids {
                affected_nodes.insert(nid.clone());
            }
            if let Some(ng) = opt_ng {
                for nid in &ng.node_ids {
                    affected_nodes.insert(nid.clone());
                }
            }
        }
    }
    for (&id, &ng) in &new_groups {
        if !old_groups.contains_key(id) {
            changed_groups = true;
            for nid in &ng.node_ids {
                affected_nodes.insert(nid.clone());
            }
        }
    }

    // Seed nodes & edges referencing any changed fact or definition (in either graph).
    let mut fact_referenced: BTreeSet<String> = BTreeSet::new();
    let mut def_referenced: BTreeSet<String> = BTreeSet::new();
    for g in [old_graph, new_graph] {
        for n in &g.nodes {
            for fr in &n.fact_refs {
                fact_referenced.insert(fr.clone());
                if changed_facts.contains(fr) {
                    affected_nodes.insert(n.id.clone());
                }
            }
            for dr in &n.definition_refs {
                def_referenced.insert(dr.clone());
                if changed_defs.contains(dr) {
                    affected_nodes.insert(n.id.clone());
                }
            }
        }
        for e in &g.edges {
            for fr in &e.fact_refs {
                fact_referenced.insert(fr.clone());
                if changed_facts.contains(fr) {
                    affected_edges.insert(e.id.clone());
                    affected_nodes.insert(e.provider_id.clone());
                    affected_nodes.insert(e.consumer_id.clone());
                }
            }
            for dr in &e.definition_refs {
                def_referenced.insert(dr.clone());
                if changed_defs.contains(dr) {
                    affected_edges.insert(e.id.clone());
                    affected_nodes.insert(e.provider_id.clone());
                    affected_nodes.insert(e.consumer_id.clone());
                }
            }
        }
    }

    // Unreferenced changed facts/definitions conservatively invalidate globally (R35).
    if changed_facts.iter().any(|f| !fact_referenced.contains(f))
        || changed_defs.iter().any(|d| !def_referenced.contains(d))
    {
        global_invalidated = true;
    }

    // Build union adjacency from BOTH graphs.
    let mut parents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut out_edges: BTreeMap<String, BTreeMap<String, &DependencyEdge>> = BTreeMap::new();
    let mut in_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut mutual_peers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for g in [old_graph, new_graph] {
        for n in &g.nodes {
            if !n.parent_id.is_empty() {
                parents
                    .entry(n.id.clone())
                    .or_default()
                    .insert(n.parent_id.clone());
            }
        }
        for e in &g.edges {
            out_edges
                .entry(e.provider_id.clone())
                .or_default()
                .insert(e.id.clone(), e);
            in_edges
                .entry(e.consumer_id.clone())
                .or_default()
                .insert(e.id.clone());
        }
        for mg in &g.mutual_groups {
            for a in &mg.node_ids {
                let entry = mutual_peers.entry(a.clone()).or_default();
                for b in &mg.node_ids {
                    if a != b {
                        entry.insert(b.clone());
                    }
                }
            }
        }
    }

    let is_uncertain_node = |nid: &str| {
        old_nodes.get(nid).is_some_and(|n| n.uncertain_independence)
            || new_nodes.get(nid).is_some_and(|n| n.uncertain_independence)
    };

    let has_any_change = global_invalidated
        || !changed_facts.is_empty()
        || !changed_defs.is_empty()
        || !changed_nodes.is_empty()
        || !changed_edges.is_empty()
        || changed_groups;

    if !global_invalidated && affected_nodes.iter().any(|nid| is_uncertain_node(nid)) {
        global_invalidated = true;
    }

    if !global_invalidated {
        let propagate = |aff_n: &mut BTreeSet<String>, aff_e: &mut BTreeSet<String>| {
            let mut changed = true;
            while changed {
                changed = false;
                let snapshot: Vec<String> = aff_n.iter().cloned().collect();
                for nid in snapshot {
                    if let Some(ps) = parents.get(&nid) {
                        for pid in ps {
                            if aff_n.insert(pid.clone()) {
                                changed = true;
                            }
                        }
                    }
                    if let Some(oes) = out_edges.get(&nid) {
                        for (eid, e) in oes {
                            if aff_e.insert(eid.clone()) {
                                changed = true;
                            }
                            if aff_n.insert(e.consumer_id.clone()) {
                                changed = true;
                            }
                        }
                    }
                    if let Some(ies) = in_edges.get(&nid) {
                        for eid in ies {
                            if aff_e.insert(eid.clone()) {
                                changed = true;
                            }
                        }
                    }
                    if let Some(peers) = mutual_peers.get(&nid) {
                        for peer in peers {
                            if aff_n.insert(peer.clone()) {
                                changed = true;
                            }
                        }
                    }
                }
            }
        };

        propagate(&mut affected_nodes, &mut affected_edges);

        // Check again AFTER transitive propagation: reaching an uncertain node widens globally.
        if affected_nodes.iter().any(|nid| is_uncertain_node(nid)) {
            global_invalidated = true;
        }

        // R35: Whenever ANY change exists, every UncertainIndependence node is marked affected.
        if !global_invalidated && has_any_change {
            let mut added_uncertain = false;
            for (&id, &n) in old_nodes.iter().chain(new_nodes.iter()) {
                if n.uncertain_independence && affected_nodes.insert(id.to_string()) {
                    added_uncertain = true;
                }
            }
            if added_uncertain {
                propagate(&mut affected_nodes, &mut affected_edges);
            }
        }
    }

    if global_invalidated {
        for &id in old_nodes.keys().chain(new_nodes.keys()) {
            affected_nodes.insert(id.to_string());
        }
        for &id in old_edges.keys().chain(new_edges.keys()) {
            affected_edges.insert(id.to_string());
        }
    }

    let preserved_nodes: Vec<String> = new_nodes
        .keys()
        .filter(|&&id| !affected_nodes.contains(id))
        .map(|&id| id.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let preserved_edges: Vec<String> = new_edges
        .keys()
        .filter(|&&id| !affected_edges.contains(id))
        .map(|&id| id.to_string())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut res = AffectedClosure {
        changed_fact_ids: changed_facts.into_iter().collect(),
        changed_definitions: changed_defs.into_iter().collect(),
        changed_node_ids: changed_nodes.into_iter().collect(),
        changed_edge_ids: changed_edges.into_iter().collect(),
        affected_node_ids: affected_nodes.into_iter().collect(),
        affected_edge_ids: affected_edges.into_iter().collect(),
        preserved_node_ids: preserved_nodes,
        preserved_edge_ids: preserved_edges,
        global_invalidated,
        closure_digest: String::new(),
    };
    let (_, digest) = canonical_json_and_sha256(&res).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "failed to compute affected closure digest",
            false,
        )
    })?;
    res.closure_digest = digest;
    Ok(res)
}

fn equal_digest<T: Serialize>(a: &T, b: &T) -> bool {
    match (canonical_json_and_sha256(a), canonical_json_and_sha256(b)) {
        (Ok((_, da)), Ok((_, db))) => da == db,
        _ => false,
    }
}
