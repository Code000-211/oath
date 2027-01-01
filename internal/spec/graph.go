package spec

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// SchemaVersionSpecChange is the sole accepted contract graph schema version (docs/SPEC.md §2).
const SchemaVersionSpecChange = "oath.spec-change.v1"

// NodeType enumerates the strictly allowlisted typed contract graph node kinds.
type NodeType string

const (
	NodeFormalLeaf        NodeType = "formal_leaf"
	NodeCompositeGoal     NodeType = "composite_goal"
	NodeInterfaceContract NodeType = "interface_contract"
	NodeUIBehavior        NodeType = "ui_behavior"
)

var allowedNodeTypes = map[NodeType]bool{
	NodeFormalLeaf:        true,
	NodeCompositeGoal:     true,
	NodeInterfaceContract: true,
	NodeUIBehavior:        true,
}

// MappingEntry binds a contract statement or clause to a target identifier.
type MappingEntry struct {
	SourceID string `json:"source_id"`
	TargetID string `json:"target_id"`
	Kind     string `json:"kind"`
}

// DomainFact captures a named domain fact or pinned external source referenced by nodes or edges.
type DomainFact struct {
	ID           string `json:"id"`
	Content      string `json:"content"`
	PinnedSource string `json:"pinned_source,omitempty"`
	Global       bool   `json:"global,omitempty"`
}

// InterfaceCase declares a blackbox interface test obligation category.
type InterfaceCase struct {
	ID       string `json:"id"`
	Category string `json:"category"` // "success" | "boundary" | "error"
	Summary  string `json:"summary"`
}

// UIAssertion declares an observable structural, interaction, or rendering assertion.
type UIAssertion struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // "structural" | "interaction" | "rendering"
	Condition string `json:"condition"`
}

// Node represents one typed node in a ContractGraph.
type Node struct {
	ID                    string          `json:"id"`
	Type                  NodeType        `json:"type"`
	ParentID              string          `json:"parent_id,omitempty"`
	Statement             string          `json:"statement"`
	Domain                string          `json:"domain,omitempty"`
	Signature             string          `json:"signature,omitempty"`
	FormalBody            string          `json:"formal_body,omitempty"`
	Assumptions           []string        `json:"assumptions,omitempty"`
	Guarantees            []string        `json:"guarantees,omitempty"`
	FactRefs              []string        `json:"fact_refs,omitempty"`
	DefinitionRefs        []string        `json:"definition_refs,omitempty"`
	Mappings              []MappingEntry  `json:"mappings,omitempty"`
	RequiredCases         []string        `json:"required_cases,omitempty"`
	InterfaceCases        []InterfaceCase `json:"interface_cases,omitempty"`
	UIAssertions          []UIAssertion   `json:"ui_assertions,omitempty"`
	Platform              string          `json:"platform,omitempty"`
	Tolerances            string          `json:"tolerances,omitempty"`
	Uncheckable           bool            `json:"uncheckable,omitempty"`
	UncertainIndependence bool            `json:"uncertain_independence,omitempty"`
	// Fields explicitly rejected when misused by untrusted proposals:
	SelfCertified bool   `json:"self_certified,omitempty"`
	Verdict       string `json:"verdict,omitempty"`
	Hidden        bool   `json:"hidden,omitempty"`
	SecretRef     string `json:"secret_ref,omitempty"`
	ExecCommand   string `json:"exec_command,omitempty"`
}

// DependencyEdge represents a named provider -> consumer relationship with shared conditions.
type DependencyEdge struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ProviderID       string         `json:"provider_id"`
	ConsumerID       string         `json:"consumer_id"`
	SharedConditions []string       `json:"shared_conditions,omitempty"`
	FactRefs         []string       `json:"fact_refs,omitempty"`
	DefinitionRefs   []string       `json:"definition_refs,omitempty"`
	Mappings         []MappingEntry `json:"mappings,omitempty"`
	GuaranteeRef     string         `json:"guarantee_ref,omitempty"`
	AssumptionRef    string         `json:"assumption_ref,omitempty"`
	ExecCommand      string         `json:"exec_command,omitempty"`
	Hidden           bool           `json:"hidden,omitempty"`
}

// MutualDependencyGroup explicitly justifies a mutual dependency cycle with a composition rule.
type MutualDependencyGroup struct {
	ID              string   `json:"id"`
	NodeIDs         []string `json:"node_ids"`
	CompositionRule string   `json:"composition_rule"`
	Justification   string   `json:"justification"`
}

// ContractGraph is the canonical `oath.spec-change.v1` contract graph.
type ContractGraph struct {
	SchemaVersion      string                  `json:"schema_version"`
	ProjectID          string                  `json:"project_id"`
	GraphID            string                  `json:"graph_id"`
	Revision           string                  `json:"revision"`
	ParentSpecDigest   string                  `json:"parent_spec_digest,omitempty"`
	Strict             *StrictConfig           `json:"strict,omitempty"`
	DomainFacts        []DomainFact            `json:"domain_facts,omitempty"`
	Definitions        map[string]string       `json:"definitions,omitempty"`
	GlobalAssumptions  []string                `json:"global_assumptions,omitempty"`
	Exclusions         []string                `json:"exclusions,omitempty"`
	Nodes              []Node                  `json:"nodes"`
	Edges              []DependencyEdge        `json:"edges,omitempty"`
	MutualGroups       []MutualDependencyGroup `json:"mutual_groups,omitempty"`
	HiddenMaterialRef  string                  `json:"hidden_material_ref,omitempty"`
	SelfCertifiedClaim bool                    `json:"self_certified_claim,omitempty"`
}

// ParseContractGraph strictly decodes raw JSON bytes into a ContractGraph using
// internal/receipt.DecodeStrictJSON and validates all graph invariants.
func ParseContractGraph(raw []byte) (*ContractGraph, error) {
	var g ContractGraph
	if err := receipt.DecodeStrictJSON(raw, &g); err != nil {
		return nil, err
	}
	if err := ValidateGraph(&g); err != nil {
		return nil, err
	}
	return &g, nil
}

// inlineExecPatterns detects prohibited inline executable commands in public spec fields.
var inlineExecPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:sh|bash|zsh|dash|ksh|cmd\.exe|powershell)\s+-c\b`),
	regexp.MustCompile(`\$\([^)]+\)`),
	regexp.MustCompile("`[^`]+`"),
	regexp.MustCompile(`(?i)\b(?:os\.system|subprocess\.(?:run|popen|call)|exec\.Command|eval\s*\(|child_process)\b`),
	regexp.MustCompile(`(?i)\b(?:curl|wget)\s+https?://`),
}

func containsInlineExec(s string) bool {
	if s == "" {
		return false
	}
	for _, re := range inlineExecPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// selfCertifiedPatterns rejects embedded verdict claims in declarative statements.
var selfCertifiedPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^\s*(?:verdict\s*[:=]\s*pass|self[_-]?certified|approved\s*[:=]\s*true|status\s*[:=]\s*eligible)\s*$`),
}

func isSelfCertifiedText(s string) bool {
	for _, re := range selfCertifiedPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// ValidateGraph enforces every structural, semantic, and security invariant of
// `oath.spec-change.v1` (docs/SPEC.md §2, R05, R12, R16).
func ValidateGraph(g *ContractGraph) error {
	if g == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph must not be nil", false, nil)
	}
	if g.SchemaVersion != SchemaVersionSpecChange {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported contract graph schema_version %q, want %q", g.SchemaVersion, SchemaVersionSpecChange), false, nil)
	}
	if strings.TrimSpace(g.ProjectID) == "" || strings.TrimSpace(g.GraphID) == "" || strings.TrimSpace(g.Revision) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph requires non-empty project_id, graph_id, and revision", false, nil)
	}
	if g.HiddenMaterialRef != "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "public contract graph must not contain hidden_material_ref", false, nil)
	}
	if g.SelfCertifiedClaim {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "contract graph must not self-certify authority or verdict", false, nil)
	}

	// Validate global text fields for inline executable commands.
	if g.Strict != nil {
		if err := validateStrictConfigStruct(g.Strict); err != nil {
			return err
		}
	}
	for _, a := range g.GlobalAssumptions {
		if containsInlineExec(a) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, "global assumption contains inline executable command", false, nil)
		}
	}
	for _, ex := range g.Exclusions {
		if containsInlineExec(ex) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, "exclusion contains inline executable command", false, nil)
		}
	}
	for k, v := range g.Definitions {
		if strings.TrimSpace(k) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "definition key must not be empty", false, nil)
		}
		if containsInlineExec(k) || containsInlineExec(v) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("definition %q contains inline executable command", k), false, nil)
		}
	}

	// Index domain facts and reject duplicates.
	facts := make(map[string]DomainFact, len(g.DomainFacts))
	for _, f := range g.DomainFacts {
		if strings.TrimSpace(f.ID) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "domain fact ID must not be empty", false, nil)
		}
		if _, dup := facts[f.ID]; dup {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("duplicate domain fact ID %q", f.ID), false, nil)
		}
		if containsInlineExec(f.ID) || containsInlineExec(f.Content) || containsInlineExec(f.PinnedSource) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("domain fact %q contains inline executable command", f.ID), false, nil)
		}
		facts[f.ID] = f
	}

	// Index nodes and validate node invariants.
	nodes := make(map[string]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		if strings.TrimSpace(n.ID) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "node ID must not be empty", false, nil)
		}
		if _, dup := nodes[n.ID]; dup {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("duplicate node ID %q", n.ID), false, nil)
		}
		if !allowedNodeTypes[n.Type] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q has unknown type %q", n.ID, n.Type), false, nil)
		}
		if strings.TrimSpace(n.Statement) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q requires non-empty statement", n.ID), false, nil)
		}
		if n.SelfCertified || strings.TrimSpace(n.Verdict) != "" || isSelfCertifiedText(n.Statement) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("node %q must not carry self-certified verdict", n.ID), false, nil)
		}
		if n.Hidden || strings.TrimSpace(n.SecretRef) != "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("node %q must not embed hidden material or secret_ref", n.ID), false, nil)
		}
		if strings.TrimSpace(n.ExecCommand) != "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("node %q contains forbidden exec_command", n.ID), false, nil)
		}
		if containsInlineExec(n.ID) || containsInlineExec(n.Statement) || containsInlineExec(n.FormalBody) || containsInlineExec(n.Domain) || containsInlineExec(n.Signature) || containsInlineExec(n.Platform) || containsInlineExec(n.Tolerances) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("node %q contains inline executable command", n.ID), false, nil)
		}
		for _, rc := range n.RequiredCases {
			if containsInlineExec(rc) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("node %q required_case contains inline executable command", n.ID), false, nil)
			}
		}
		for _, a := range n.Assumptions {
			if containsInlineExec(a) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("node %q assumption contains inline executable command", n.ID), false, nil)
			}
		}
		for _, gr := range n.Guarantees {
			if containsInlineExec(gr) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("node %q guarantee contains inline executable command", n.ID), false, nil)
			}
		}
		for _, fr := range n.FactRefs {
			if _, ok := facts[fr]; !ok {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q references dangling domain fact %q", n.ID, fr), false, nil)
			}
		}
		for _, dr := range n.DefinitionRefs {
			if _, ok := g.Definitions[dr]; !ok {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q references dangling definition %q", n.ID, dr), false, nil)
			}
		}
		if err := validateMappings(fmt.Sprintf("node %q", n.ID), n.Mappings); err != nil {
			return err
		}
		for _, ic := range n.InterfaceCases {
			switch ic.Category {
			case "success", "boundary", "error":
			default:
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q interface case %q has unknown category %q", n.ID, ic.ID, ic.Category), false, nil)
			}
			if strings.TrimSpace(ic.ID) == "" || containsInlineExec(ic.ID) || containsInlineExec(ic.Summary) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q has invalid interface case %q", n.ID, ic.ID), false, nil)
			}
		}
		for _, ua := range n.UIAssertions {
			switch ua.Kind {
			case "structural", "interaction", "rendering":
			default:
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q UI assertion %q has unknown kind %q", n.ID, ua.ID, ua.Kind), false, nil)
			}
			if strings.TrimSpace(ua.ID) == "" || strings.TrimSpace(ua.Condition) == "" || containsInlineExec(ua.ID) || containsInlineExec(ua.Condition) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q has invalid UI assertion %q", n.ID, ua.ID), false, nil)
			}
		}
		nodes[n.ID] = n
	}

	// Validate ParentID references and containment cycles.
	for _, n := range g.Nodes {
		if n.ParentID == "" {
			continue
		}
		if _, ok := nodes[n.ParentID]; !ok {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("node %q references dangling parent_id %q", n.ID, n.ParentID), false, nil)
		}
	}
	if err := detectContainmentCycles(nodes); err != nil {
		return err
	}

	// Validate edges and build dependency adjacency list.
	edgeIDs := make(map[string]bool, len(g.Edges))
	adj := make(map[string][]string, len(nodes))
	for _, e := range g.Edges {
		if strings.TrimSpace(e.ID) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "dependency edge ID must not be empty", false, nil)
		}
		if edgeIDs[e.ID] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("duplicate dependency edge ID %q", e.ID), false, nil)
		}
		edgeIDs[e.ID] = true
		if e.Hidden {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("edge %q must not contain hidden material", e.ID), false, nil)
		}
		if strings.TrimSpace(e.ExecCommand) != "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("edge %q contains forbidden exec_command", e.ID), false, nil)
		}
		if containsInlineExec(e.ID) || containsInlineExec(e.Name) || containsInlineExec(e.GuaranteeRef) || containsInlineExec(e.AssumptionRef) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("edge %q contains inline executable command", e.ID), false, nil)
		}
		for _, sc := range e.SharedConditions {
			if containsInlineExec(sc) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("edge %q shared condition contains inline executable command", e.ID), false, nil)
			}
		}
		if _, ok := nodes[e.ProviderID]; !ok {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("edge %q references dangling provider_id %q", e.ID, e.ProviderID), false, nil)
		}
		if _, ok := nodes[e.ConsumerID]; !ok {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("edge %q references dangling consumer_id %q", e.ID, e.ConsumerID), false, nil)
		}
		// Reject self-loops unconditionally regardless of mutual_groups membership (P1-13).
		if e.ProviderID == e.ConsumerID {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("edge %q is a forbidden self-loop on node %q", e.ID, e.ProviderID), false, nil)
		}
		for _, fr := range e.FactRefs {
			if _, ok := facts[fr]; !ok {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("edge %q references dangling domain fact %q", e.ID, fr), false, nil)
			}
		}
		for _, dr := range e.DefinitionRefs {
			if _, ok := g.Definitions[dr]; !ok {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("edge %q references dangling definition %q", e.ID, dr), false, nil)
			}
		}
		if err := validateMappings(fmt.Sprintf("edge %q", e.ID), e.Mappings); err != nil {
			return err
		}
		adj[e.ProviderID] = append(adj[e.ProviderID], e.ConsumerID)
	}

	// Validate mutual dependency groups.
	groupIDs := make(map[string]bool, len(g.MutualGroups))
	coveredGroups := make([]map[string]bool, 0, len(g.MutualGroups))
	for _, mg := range g.MutualGroups {
		if strings.TrimSpace(mg.ID) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "mutual dependency group ID must not be empty", false, nil)
		}
		if groupIDs[mg.ID] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("duplicate mutual dependency group ID %q", mg.ID), false, nil)
		}
		groupIDs[mg.ID] = true
		if len(mg.NodeIDs) < 2 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("mutual dependency group %q requires at least 2 nodes", mg.ID), false, nil)
		}
		if strings.TrimSpace(mg.CompositionRule) == "" || strings.TrimSpace(mg.Justification) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("mutual dependency group %q requires non-empty composition_rule and justification", mg.ID), false, nil)
		}
		if containsInlineExec(mg.CompositionRule) || containsInlineExec(mg.Justification) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("mutual dependency group %q contains inline executable command", mg.ID), false, nil)
		}
		set := make(map[string]bool, len(mg.NodeIDs))
		for _, nid := range mg.NodeIDs {
			if _, ok := nodes[nid]; !ok {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("mutual dependency group %q references dangling node %q", mg.ID, nid), false, nil)
			}
			if set[nid] {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("mutual dependency group %q lists duplicate node %q", mg.ID, nid), false, nil)
			}
			set[nid] = true
		}
		coveredGroups = append(coveredGroups, set)
	}

	// Reject any non-trivial mutual dependency cycle (including self-loops) lacking an explicit covering group.
	sccs := tarjanSCC(nodes, adj)
	for _, scc := range sccs {
		isCycle := len(scc) > 1
		if len(scc) == 1 {
			nid := scc[0]
			for _, dst := range adj[nid] {
				if dst == nid {
					isCycle = true
					break
				}
			}
		}
		if !isCycle {
			continue
		}
		covered := false
		for _, grp := range coveredGroups {
			allIn := true
			for _, nid := range scc {
				if !grp[nid] {
					allIn = false
					break
				}
			}
			if allIn {
				covered = true
				break
			}
		}
		if !covered {
			sort.Strings(scc)
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("mutual dependency cycle %v lacks an explicit covering mutual_groups entry with composition_rule", scc), false, nil)
		}
	}

	return nil
}

func validateMappings(owner string, mappings []MappingEntry) error {
	seenSource := make(map[string]bool, len(mappings))
	for _, m := range mappings {
		if strings.TrimSpace(m.SourceID) == "" || strings.TrimSpace(m.TargetID) == "" || strings.TrimSpace(m.Kind) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s contains incomplete mapping entry", owner), false, nil)
		}
		if containsInlineExec(m.SourceID) || containsInlineExec(m.TargetID) || containsInlineExec(m.Kind) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("%s mapping contains inline executable command", owner), false, nil)
		}
		if seenSource[m.SourceID] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s has ambiguous duplicate mapping for source_id %q", owner, m.SourceID), false, nil)
		}
		seenSource[m.SourceID] = true
	}
	return nil
}

func validateStrictConfigStruct(s *StrictConfig) error {
	if !s.Enabled {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph strict config must be enabled when present", false, nil)
	}
	expectedCommit := strings.TrimSpace(s.ExpectedSpecCommit)
	if expectedCommit == "" || expectedCommit != s.ExpectedSpecCommit {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph strict config missing or malformed expected_spec_commit", false, nil)
	}
	if !isLowerHex64(strings.TrimSpace(s.ExpectedRawSHA256)) || strings.TrimSpace(s.ExpectedRawSHA256) != s.ExpectedRawSHA256 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph strict config expected_raw_sha256 must be 64-char lowercase hex", false, nil)
	}
	if len(s.Lineage) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph strict config requires non-empty lineage", false, nil)
	}
	if len(s.AllowedSigners) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph strict config requires non-empty allowed_signers", false, nil)
	}
	if s.SignedEnvelope == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "contract graph strict config requires top-level signed_envelope", false, nil)
	}
	seen := make(map[string]bool, len(s.Lineage))
	for i, link := range s.Lineage {
		c := strings.TrimSpace(link.CommitOID)
		if c == "" || c != link.CommitOID {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("strict lineage[%d] missing or malformed commit_oid", i), false, nil)
		}
		if seen[c] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("strict lineage contains duplicate commit %q", c), false, nil)
		}
		seen[c] = true
		if !isLowerHex64(link.RawSHA256) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("strict lineage[%d] invalid raw_sha256", i), false, nil)
		}
		if link.Envelope == nil {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("strict lineage[%d] missing cryptographic DSSE envelope", i), false, nil)
		}
		if i > 0 && link.ParentCommitOID != s.Lineage[i-1].CommitOID {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("strict lineage broken at index %d", i), false, nil)
		}
	}
	tip := s.Lineage[len(s.Lineage)-1]
	if tip.CommitOID != expectedCommit || tip.RawSHA256 != s.ExpectedRawSHA256 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict lineage tip does not match expected_spec_commit/expected_raw_sha256", false, nil)
	}
	return nil
}

func detectContainmentCycles(nodes map[string]Node) error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(nodes))
	for id := range nodes {
		if state[id] != unvisited {
			continue
		}
		cur := id
		var chain []string
		for cur != "" {
			if state[cur] == visited {
				break
			}
			if state[cur] == visiting {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("containment cycle detected involving node %q (%v)", cur, chain), false, nil)
			}
			state[cur] = visiting
			chain = append(chain, cur)
			cur = nodes[cur].ParentID
		}
		for _, c := range chain {
			state[c] = visited
		}
	}
	return nil
}

func tarjanSCC(nodes map[string]Node, adj map[string][]string) [][]string {
	index := 0
	indices := make(map[string]int, len(nodes))
	lowlink := make(map[string]int, len(nodes))
	onStack := make(map[string]bool, len(nodes))
	var stack []string
	var sccs [][]string

	keys := make([]string, 0, len(nodes))
	for k := range nodes {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var strongConnect func(v string)
	strongConnect = func(v string) {
		index++
		indices[v] = index
		lowlink[v] = index
		stack = append(stack, v)
		onStack[v] = true

		neighbors := append([]string(nil), adj[v]...)
		sort.Strings(neighbors)
		for _, w := range neighbors {
			if indices[w] == 0 {
				strongConnect(w)
				if lowlink[w] < lowlink[v] {
					lowlink[v] = lowlink[w]
				}
			} else if onStack[w] {
				if indices[w] < lowlink[v] {
					lowlink[v] = indices[w]
				}
			}
		}

		if lowlink[v] == indices[v] {
			var comp []string
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			sccs = append(sccs, comp)
		}
	}

	for _, k := range keys {
		if indices[k] == 0 {
			strongConnect(k)
		}
	}
	return sccs
}

// ComputeGraphDigest computes the RFC 8785 canonical SHA-256 digest of a ContractGraph.
func ComputeGraphDigest(g *ContractGraph) (string, error) {
	return receipt.SHA256Canonical(g)
}

// ComputeNodeDigest computes the RFC 8785 canonical SHA-256 digest of a Node.
func ComputeNodeDigest(n Node) (string, error) {
	return receipt.SHA256Canonical(n)
}

// ComputeEdgeDigest computes the RFC 8785 canonical SHA-256 digest of a DependencyEdge.
func ComputeEdgeDigest(e DependencyEdge) (string, error) {
	return receipt.SHA256Canonical(e)
}
