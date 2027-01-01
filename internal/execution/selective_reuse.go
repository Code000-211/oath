package execution

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Code000-211/oath/pkg/oath"
)

// DependencyGraph maps a subject or dependency node ID to its direct dependencies.
type DependencyGraph map[string][]string

// ReuseGroup describes one execution group's checked subjects and direct dependencies.
type ReuseGroup struct {
	ID         string
	Subjects   []string
	DirectDeps []string
}

// IndependentPair records a proven independence relation between GroupA and GroupB.
// ProofDigest must be a valid 64-hex SHA-256 digest and the two groups must not
// share any subject or transitive dependency (fail-closed).
type IndependentPair struct {
	GroupA      string
	GroupB      string
	ProofDigest string
}

// SelectiveReuseInput supplies old/new dependency graphs, changed subjects, and
// proven independence pairs for R35 / R05 / R11 / R17.
type SelectiveReuseInput struct {
	Policy                 *oath.Policy
	OldDeps                DependencyGraph
	NewDeps                DependencyGraph
	ChangedSubjects        []string
	ChangedDeps            []string
	ProvenIndependentPairs []IndependentPair
	Groups                 []ReuseGroup
}

// GroupReuseDecision states whether a group may reuse prior valid evidence or
// must be re-executed.
type GroupReuseDecision struct {
	GroupID           string
	MustRecheck       bool
	CanReuse          bool
	Reasons           []string
	OldTransitiveDeps []string
	NewTransitiveDeps []string
}

// SelectiveReusePlan contains per-group reuse decisions across all groups.
type SelectiveReusePlan struct {
	Decisions      map[string]GroupReuseDecision
	RecheckGroups  []string
	ReusableGroups []string
}

// SelectiveReuseDecider conservatively widens re-execution whenever dependencies
// change (including internal edge mutations) or independence from an affected
// group is uncertain, unproven, or contradicted by shared nodes (R35).
type SelectiveReuseDecider struct{}

// NewSelectiveReuseDecider constructs a stateless SelectiveReuseDecider.
func NewSelectiveReuseDecider() *SelectiveReuseDecider {
	return &SelectiveReuseDecider{}
}

// Decide computes which groups MUST be rechecked and which groups may safely reuse
// prior valid results.
func (d *SelectiveReuseDecider) Decide(in SelectiveReuseInput) (*SelectiveReusePlan, error) {
	if len(in.Groups) == 0 {
		return &SelectiveReusePlan{
			Decisions: make(map[string]GroupReuseDecision),
		}, nil
	}

	seen := make(map[string]bool, len(in.Groups))
	for _, g := range in.Groups {
		if strings.TrimSpace(g.ID) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				"reuse group ID must not be empty", false, nil)
		}
		if strings.IndexByte(g.ID, 0) >= 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				"reuse group ID must not contain NUL byte", false, nil)
		}
		if seen[g.ID] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateTerminalEvent,
				fmt.Sprintf("duplicate reuse group ID %q", g.ID), false, nil)
		}
		seen[g.ID] = true
	}

	plan := &SelectiveReusePlan{
		Decisions: make(map[string]GroupReuseDecision, len(in.Groups)),
	}

	// If selective reuse is not enabled by policy, fail closed and recheck every group.
	if in.Policy == nil || !in.Policy.AllowSelectiveReuse {
		for _, g := range in.Groups {
			oldClosure, _ := computeTransitiveClosure(g, in.OldDeps)
			newClosure, _ := computeTransitiveClosure(g, in.NewDeps)
			plan.Decisions[g.ID] = GroupReuseDecision{
				GroupID:           g.ID,
				MustRecheck:       true,
				CanReuse:          false,
				Reasons:           []string{"selective_reuse_disabled"},
				OldTransitiveDeps: oldClosure,
				NewTransitiveDeps: newClosure,
			}
			plan.RecheckGroups = append(plan.RecheckGroups, g.ID)
		}
		sort.Strings(plan.RecheckGroups)
		return plan, nil
	}

	changedSet := make(map[string]bool, len(in.ChangedSubjects)+len(in.ChangedDeps))
	for _, s := range in.ChangedSubjects {
		if strings.TrimSpace(s) != "" {
			changedSet[s] = true
		}
	}
	for _, dep := range in.ChangedDeps {
		if strings.TrimSpace(dep) != "" {
			changedSet[dep] = true
		}
	}

	// Step 1: determine directly affected groups using full transitive closures
	// AND full induced reachable edge sets on BOTH graphs (catches diamond/mutual edge mutations).
	recheck := make(map[string]bool, len(in.Groups))
	reasons := make(map[string][]string, len(in.Groups))
	oldClosures := make(map[string][]string, len(in.Groups))
	newClosures := make(map[string][]string, len(in.Groups))
	footprints := make(map[string]map[string]bool, len(in.Groups))

	addReason := func(gid, r string) {
		for _, existing := range reasons[gid] {
			if existing == r {
				return
			}
		}
		reasons[gid] = append(reasons[gid], r)
	}

	for _, g := range in.Groups {
		oldC, oldEdges := computeTransitiveClosure(g, in.OldDeps)
		newC, newEdges := computeTransitiveClosure(g, in.NewDeps)
		oldClosures[g.ID] = oldC
		newClosures[g.ID] = newC

		fp := make(map[string]bool, len(g.Subjects)+len(oldC)+len(newC))
		for _, s := range g.Subjects {
			fp[s] = true
		}
		for _, dep := range oldC {
			fp[dep] = true
		}
		for _, dep := range newC {
			fp[dep] = true
		}
		footprints[g.ID] = fp

		if len(g.Subjects) == 0 {
			recheck[g.ID] = true
			addReason(g.ID, "empty_group_subjects")
			continue
		}
		for _, s := range g.Subjects {
			if changedSet[s] {
				recheck[g.ID] = true
				addReason(g.ID, "changed_subject:"+s)
			}
		}
		if !stringSlicesEqual(oldC, newC) || !stringSlicesEqual(oldEdges, newEdges) {
			recheck[g.ID] = true
			addReason(g.ID, "dependency_graph_changed")
		}
		// Any transitive dependency (old or new) that changed invalidates this group (R05, R11).
		for _, dep := range oldC {
			if changedSet[dep] {
				recheck[g.ID] = true
				addReason(g.ID, "changed_dependency:"+dep)
			}
		}
		for _, dep := range newC {
			if changedSet[dep] {
				recheck[g.ID] = true
				addReason(g.ID, "changed_dependency:"+dep)
			}
		}
	}

	// Step 2: index symmetric PROVEN independent pairs.
	// Reject NUL bytes, self-pairs, unknown groups, invalid/non-64-hex ProofDigest,
	// and ANY pair whose footprints (Subjects ∪ OldTransitiveDeps ∪ NewTransitiveDeps) intersect!
	proven := make(map[string]bool, len(in.ProvenIndependentPairs))
	for _, p := range in.ProvenIndependentPairs {
		if strings.TrimSpace(p.GroupA) == "" || strings.TrimSpace(p.GroupB) == "" || p.GroupA == p.GroupB {
			continue
		}
		if strings.IndexByte(p.GroupA, 0) >= 0 || strings.IndexByte(p.GroupB, 0) >= 0 {
			continue
		}
		if !seen[p.GroupA] || !seen[p.GroupB] {
			continue
		}
		if !isLowerHex64Digest(p.ProofDigest) {
			continue
		}
		if setsIntersect(footprints[p.GroupA], footprints[p.GroupB]) {
			continue
		}
		proven[pairKey(p.GroupA, p.GroupB)] = true
	}

	// Step 3: conservative uncertainty widening (R35).
	// Iterate to a fixed point: whenever group A must be rechecked and independence
	// of group B from A is uncertain/unproven, mark B for rechecking too.
	groupIDs := make([]string, 0, len(in.Groups))
	for _, g := range in.Groups {
		groupIDs = append(groupIDs, g.ID)
	}
	sort.Strings(groupIDs)

	changed := true
	for changed {
		changed = false
		for _, affectedID := range groupIDs {
			if !recheck[affectedID] {
				continue
			}
			for _, otherID := range groupIDs {
				if otherID == affectedID || recheck[otherID] {
					continue
				}
				if !proven[pairKey(affectedID, otherID)] {
					recheck[otherID] = true
					addReason(otherID, "independence_unproven_with:"+affectedID)
					changed = true
				}
			}
		}
	}

	for _, id := range groupIDs {
		must := recheck[id]
		rs := reasons[id]
		sort.Strings(rs)
		plan.Decisions[id] = GroupReuseDecision{
			GroupID:           id,
			MustRecheck:       must,
			CanReuse:          !must,
			Reasons:           rs,
			OldTransitiveDeps: oldClosures[id],
			NewTransitiveDeps: newClosures[id],
		}
		if must {
			plan.RecheckGroups = append(plan.RecheckGroups, id)
		} else {
			plan.ReusableGroups = append(plan.ReusableGroups, id)
		}
	}
	return plan, nil
}

// computeTransitiveClosure returns both the sorted transitive dependency node set
// and the sorted induced reachable directed edge set ("u->v") over all reachable
// nodes starting from g.Subjects ∪ g.DirectDeps.
func computeTransitiveClosure(g ReuseGroup, graph DependencyGraph) ([]string, []string) {
	visited := make(map[string]bool)
	queue := make([]string, 0, len(g.Subjects)+len(g.DirectDeps))
	for _, s := range g.Subjects {
		if !visited[s] {
			visited[s] = true
			queue = append(queue, s)
		}
	}
	deps := make(map[string]bool)
	for _, dep := range g.DirectDeps {
		deps[dep] = true
		if !visited[dep] {
			visited[dep] = true
			queue = append(queue, dep)
		}
	}
	edgeSet := make(map[string]bool)

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range graph[cur] {
			edgeSet[fmt.Sprintf("%d:%s->%s", len(cur), cur, next)] = true
			deps[next] = true
			if !visited[next] {
				visited[next] = true
				queue = append(queue, next)
			}
		}
	}

	depOut := make([]string, 0, len(deps))
	for dep := range deps {
		depOut = append(depOut, dep)
	}
	sort.Strings(depOut)

	edgeOut := make([]string, 0, len(edgeSet))
	for e := range edgeSet {
		edgeOut = append(edgeOut, e)
	}
	sort.Strings(edgeOut)
	return depOut, edgeOut
}

func setsIntersect(a, b map[string]bool) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

func pairKey(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "\x00" + b
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isLowerHex64Digest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
