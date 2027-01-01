package spec

import (
	"sort"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// AffectedClosure reports the exact invalidated and preserved nodes/edges across
// old and proposed contract graphs (R05, R11, R17, R35).
type AffectedClosure struct {
	ChangedFactIDs     []string `json:"changed_fact_ids,omitempty"`
	ChangedDefinitions []string `json:"changed_definitions,omitempty"`
	ChangedNodeIDs     []string `json:"changed_node_ids,omitempty"`
	ChangedEdgeIDs     []string `json:"changed_edge_ids,omitempty"`
	AffectedNodeIDs    []string `json:"affected_node_ids,omitempty"`
	AffectedEdgeIDs    []string `json:"affected_edge_ids,omitempty"`
	PreservedNodeIDs   []string `json:"preserved_node_ids,omitempty"`
	PreservedEdgeIDs   []string `json:"preserved_edge_ids,omitempty"`
	GlobalInvalidated  bool     `json:"global_invalidated"`
	ClosureDigest      string   `json:"closure_digest"`
}

// IsNodeAffected reports whether nodeID is inside the invalidated closure.
func (c *AffectedClosure) IsNodeAffected(nodeID string) bool {
	if c == nil {
		return true
	}
	if c.GlobalInvalidated {
		return true
	}
	for _, id := range c.AffectedNodeIDs {
		if id == nodeID {
			return true
		}
	}
	return false
}

// IsEdgeAffected reports whether edgeID is inside the invalidated closure.
func (c *AffectedClosure) IsEdgeAffected(edgeID string) bool {
	if c == nil {
		return true
	}
	if c.GlobalInvalidated {
		return true
	}
	for _, id := range c.AffectedEdgeIDs {
		if id == edgeID {
			return true
		}
	}
	return false
}

// ComputeAffectedClosure computes the exact impacted closure from BOTH oldGraph
// AND newGraph when a child guarantee, domain fact, definition, assumption, mapping,
// or dependency edge changes or is removed under the same ID (R05, R11, R17, R35).
// Provably independent nodes remain in PreservedNodeIDs so valid design evidence survives.
func ComputeAffectedClosure(oldGraph, newGraph *ContractGraph) (*AffectedClosure, error) {
	if err := ValidateGraph(oldGraph); err != nil {
		return nil, err
	}
	if err := ValidateGraph(newGraph); err != nil {
		return nil, err
	}

	oldNodes := indexNodes(oldGraph)
	newNodes := indexNodes(newGraph)
	oldEdges := indexEdges(oldGraph)
	newEdges := indexEdges(newGraph)
	oldFacts := indexFacts(oldGraph)
	newFacts := indexFacts(newGraph)
	oldGroups := indexGroups(oldGraph)
	newGroups := indexGroups(newGraph)

	changedFacts := make(map[string]bool)
	changedDefs := make(map[string]bool)
	changedNodes := make(map[string]bool)
	changedEdges := make(map[string]bool)
	affectedNodes := make(map[string]bool)
	affectedEdges := make(map[string]bool)
	globalInvalidated := false

	// Check global assumptions & exclusions (unscoped global changes widen to full graph).
	if !equalDigest(oldGraph.GlobalAssumptions, newGraph.GlobalAssumptions) ||
		!equalDigest(oldGraph.Exclusions, newGraph.Exclusions) {
		globalInvalidated = true
	}

	// Detect added/removed/changed domain facts.
	for id, of := range oldFacts {
		nf, ok := newFacts[id]
		if !ok || !equalDigest(of, nf) {
			changedFacts[id] = true
			if of.Global || (ok && nf.Global) {
				globalInvalidated = true
			}
		}
	}
	for id, nf := range newFacts {
		if _, ok := oldFacts[id]; !ok {
			changedFacts[id] = true
			if nf.Global {
				globalInvalidated = true
			}
		}
	}

	// Detect added/removed/changed definitions.
	for k, ov := range oldGraph.Definitions {
		nv, ok := newGraph.Definitions[k]
		if !ok || ov != nv {
			changedDefs[k] = true
		}
	}
	for k := range newGraph.Definitions {
		if _, ok := oldGraph.Definitions[k]; !ok {
			changedDefs[k] = true
		}
	}

	// Detect added/removed/changed nodes.
	for id, on := range oldNodes {
		nn, ok := newNodes[id]
		if !ok || !equalDigest(on, nn) {
			changedNodes[id] = true
			affectedNodes[id] = true
		}
		if on.ParentID != "" && (!ok || on.ParentID != nn.ParentID) {
			affectedNodes[on.ParentID] = true
		}
		if ok && nn.ParentID != "" && on.ParentID != nn.ParentID {
			affectedNodes[nn.ParentID] = true
		}
	}
	for id, nn := range newNodes {
		if _, ok := oldNodes[id]; !ok {
			changedNodes[id] = true
			affectedNodes[id] = true
			if nn.ParentID != "" {
				affectedNodes[nn.ParentID] = true
			}
		}
	}

	// Detect added/removed/changed edges.
	for id, oe := range oldEdges {
		ne, ok := newEdges[id]
		if !ok || !equalDigest(oe, ne) {
			changedEdges[id] = true
			affectedEdges[id] = true
			affectedNodes[oe.ProviderID] = true
			affectedNodes[oe.ConsumerID] = true
			if ok {
				affectedNodes[ne.ProviderID] = true
				affectedNodes[ne.ConsumerID] = true
			}
		}
	}
	for id, ne := range newEdges {
		if _, ok := oldEdges[id]; !ok {
			changedEdges[id] = true
			affectedEdges[id] = true
			affectedNodes[ne.ProviderID] = true
			affectedNodes[ne.ConsumerID] = true
		}
	}

	// Detect added/removed/changed mutual dependency groups.
	changedGroups := false
	for id, og := range oldGroups {
		ng, ok := newGroups[id]
		if !ok || !equalDigest(og, ng) {
			changedGroups = true
			for _, nid := range og.NodeIDs {
				affectedNodes[nid] = true
			}
			if ok {
				for _, nid := range ng.NodeIDs {
					affectedNodes[nid] = true
				}
			}
		}
	}
	for id, ng := range newGroups {
		if _, ok := oldGroups[id]; !ok {
			changedGroups = true
			for _, nid := range ng.NodeIDs {
				affectedNodes[nid] = true
			}
		}
	}

	// Seed nodes & edges referencing any changed fact or definition (in either graph).
	factReferenced := make(map[string]bool)
	defReferenced := make(map[string]bool)
	seedRefs := func(g *ContractGraph) {
		for _, n := range g.Nodes {
			for _, fr := range n.FactRefs {
				factReferenced[fr] = true
				if changedFacts[fr] {
					affectedNodes[n.ID] = true
				}
			}
			for _, dr := range n.DefinitionRefs {
				defReferenced[dr] = true
				if changedDefs[dr] {
					affectedNodes[n.ID] = true
				}
			}
		}
		for _, e := range g.Edges {
			for _, fr := range e.FactRefs {
				factReferenced[fr] = true
				if changedFacts[fr] {
					affectedEdges[e.ID] = true
					affectedNodes[e.ProviderID] = true
					affectedNodes[e.ConsumerID] = true
				}
			}
			for _, dr := range e.DefinitionRefs {
				defReferenced[dr] = true
				if changedDefs[dr] {
					affectedEdges[e.ID] = true
					affectedNodes[e.ProviderID] = true
					affectedNodes[e.ConsumerID] = true
				}
			}
		}
	}
	seedRefs(oldGraph)
	seedRefs(newGraph)

	// Unreferenced changed facts/definitions conservatively invalidate globally (R35).
	for fid := range changedFacts {
		if !factReferenced[fid] {
			globalInvalidated = true
		}
	}
	for defKey := range changedDefs {
		if !defReferenced[defKey] {
			globalInvalidated = true
		}
	}

	// Build union adjacency (parent links, dependency edges, mutual groups) from BOTH graphs.
	parents := make(map[string]map[string]bool)
	outEdges := make(map[string]map[string]DependencyEdge)
	inEdges := make(map[string]map[string]DependencyEdge)
	mutualPeers := make(map[string]map[string]bool)

	addGraphTopology := func(g *ContractGraph) {
		for _, n := range g.Nodes {
			if n.ParentID != "" {
				if parents[n.ID] == nil {
					parents[n.ID] = make(map[string]bool)
				}
				parents[n.ID][n.ParentID] = true
			}
		}
		for _, e := range g.Edges {
			if outEdges[e.ProviderID] == nil {
				outEdges[e.ProviderID] = make(map[string]DependencyEdge)
			}
			outEdges[e.ProviderID][e.ID] = e
			if inEdges[e.ConsumerID] == nil {
				inEdges[e.ConsumerID] = make(map[string]DependencyEdge)
			}
			inEdges[e.ConsumerID][e.ID] = e
		}
		for _, mg := range g.MutualGroups {
			for _, a := range mg.NodeIDs {
				if mutualPeers[a] == nil {
					mutualPeers[a] = make(map[string]bool)
				}
				for _, b := range mg.NodeIDs {
					if a != b {
						mutualPeers[a][b] = true
					}
				}
			}
		}
	}
	addGraphTopology(oldGraph)
	addGraphTopology(newGraph)

	isUncertainNode := func(nid string) bool {
		if n, ok := oldNodes[nid]; ok && n.UncertainIndependence {
			return true
		}
		if n, ok := newNodes[nid]; ok && n.UncertainIndependence {
			return true
		}
		return false
	}

	hasAnyChange := globalInvalidated ||
		len(changedFacts) > 0 ||
		len(changedDefs) > 0 ||
		len(changedNodes) > 0 ||
		len(changedEdges) > 0 ||
		changedGroups

	// Fixed-point transitive propagation across parents, edges, and mutual groups.
	// If any changed OR transitively affected node declares UncertainIndependence, widen globally (R35).
	if !globalInvalidated {
		for nid := range affectedNodes {
			if isUncertainNode(nid) {
				globalInvalidated = true
				break
			}
		}
	}

	if !globalInvalidated {
		propagate := func() {
			changed := true
			for changed {
				changed = false
				for nid := range affectedNodes {
					// Propagate upward to composite goal parents (refinement depends on children).
					for pid := range parents[nid] {
						if !affectedNodes[pid] {
							affectedNodes[pid] = true
							changed = true
						}
					}
					// Propagate across outgoing edges: provider changed -> edge & consumer invalidated.
					for eid, e := range outEdges[nid] {
						if !affectedEdges[eid] {
							affectedEdges[eid] = true
							changed = true
						}
						if !affectedNodes[e.ConsumerID] {
							affectedNodes[e.ConsumerID] = true
							changed = true
						}
					}
					// Invalidate incoming edges when consumer assumption/meaning changes (compatibility recheck).
					for eid := range inEdges[nid] {
						if !affectedEdges[eid] {
							affectedEdges[eid] = true
							changed = true
						}
					}
					// Propagate to all members of mutual dependency groups.
					for peer := range mutualPeers[nid] {
						if !affectedNodes[peer] {
							affectedNodes[peer] = true
							changed = true
						}
					}
				}
			}
		}
		propagate()

		// Check again AFTER transitive propagation: if a change reached an uncertain node, widen globally.
		for nid := range affectedNodes {
			if isUncertainNode(nid) {
				globalInvalidated = true
				break
			}
		}

		// R35: Whenever ANY change exists in the graph, EVERY node declaring
		// UncertainIndependence (in either oldGraph or newGraph, even if untouched)
		// must be marked affected and have its dependents rechecked.
		if !globalInvalidated && hasAnyChange {
			addedUncertain := false
			for id, n := range oldNodes {
				if n.UncertainIndependence && !affectedNodes[id] {
					affectedNodes[id] = true
					addedUncertain = true
				}
			}
			for id, n := range newNodes {
				if n.UncertainIndependence && !affectedNodes[id] {
					affectedNodes[id] = true
					addedUncertain = true
				}
			}
			if addedUncertain {
				propagate()
			}
		}
	}

	if globalInvalidated {
		for id := range oldNodes {
			affectedNodes[id] = true
		}
		for id := range newNodes {
			affectedNodes[id] = true
		}
		for id := range oldEdges {
			affectedEdges[id] = true
		}
		for id := range newEdges {
			affectedEdges[id] = true
		}
	}

	// Collect preserved nodes/edges present in newGraph and strictly outside the closure.
	var preservedNodes []string
	for id := range newNodes {
		if !affectedNodes[id] {
			preservedNodes = append(preservedNodes, id)
		}
	}
	var preservedEdges []string
	for id := range newEdges {
		if !affectedEdges[id] {
			preservedEdges = append(preservedEdges, id)
		}
	}

	res := &AffectedClosure{
		ChangedFactIDs:     sortedKeys(changedFacts),
		ChangedDefinitions: sortedKeys(changedDefs),
		ChangedNodeIDs:     sortedKeys(changedNodes),
		ChangedEdgeIDs:     sortedKeys(changedEdges),
		AffectedNodeIDs:    sortedKeys(affectedNodes),
		AffectedEdgeIDs:    sortedKeys(affectedEdges),
		PreservedNodeIDs:   sortedSlice(preservedNodes),
		PreservedEdgeIDs:   sortedSlice(preservedEdges),
		GlobalInvalidated:  globalInvalidated,
	}
	digest, err := receipt.SHA256Canonical(res)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "failed to compute affected closure digest", false, err)
	}
	res.ClosureDigest = digest
	return res, nil
}

func indexNodes(g *ContractGraph) map[string]Node {
	m := make(map[string]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		m[n.ID] = n
	}
	return m
}

func indexEdges(g *ContractGraph) map[string]DependencyEdge {
	m := make(map[string]DependencyEdge, len(g.Edges))
	for _, e := range g.Edges {
		m[e.ID] = e
	}
	return m
}

func indexFacts(g *ContractGraph) map[string]DomainFact {
	m := make(map[string]DomainFact, len(g.DomainFacts))
	for _, f := range g.DomainFacts {
		m[f.ID] = f
	}
	return m
}

func indexGroups(g *ContractGraph) map[string]MutualDependencyGroup {
	m := make(map[string]MutualDependencyGroup, len(g.MutualGroups))
	for _, mg := range g.MutualGroups {
		m[mg.ID] = mg
	}
	return m
}

func equalDigest(a, b any) bool {
	da, errA := receipt.SHA256Canonical(a)
	db, errB := receipt.SHA256Canonical(b)
	if errA != nil || errB != nil {
		return false
	}
	return da == db
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedSlice(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	sort.Strings(s)
	return s
}
