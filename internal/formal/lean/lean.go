// Package lean implements the Lean 4.37+ version-accurate,
// theorem-closure-scoped dependency and compiler-attribute auditor (R28).
//
// It binds the human-authorized challenge digest (verifying SHA-256 and a
// required personal SSHSIG signature against allowed_signers under
// oath-approval-v1 or oath-spec-v1), validates leanchecker replay and
// lean4export/comparator signature matching, and audits transitive axioms,
// generated declarations, and compiler attributes strictly over the transitive
// dependency closure of target theorems and signed spec declarations.
//
// Auxiliary executable drivers outside target theorem closures (for example
// SpecOracle.main CLI drivers using partial/IO/@[extern]) are audited
// separately for their executable role without disqualifying pure theorems.
//
// Note on Lean version accuracy: Lean.trustCompiler was removed in Lean 4.35
// and is never relied upon as the sole soundness check on Lean >= 4.37.0.
package lean

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// MinLeanVersion is the minimum pinned Lean toolchain version required by R28.
	MinLeanVersion = "4.37.0"

	// SchemaVersionAuditSpec identifies an AuditSpec document.
	SchemaVersionAuditSpec = "oath.lean-audit-spec/v1"

	// SchemaVersionAuditReport identifies an AuditReport document.
	SchemaVersionAuditReport = "oath.lean-audit-report/v1"

	// RemovedAxiomTrustCompiler documents the axiom removed in Lean 4.35.
	// This auditor never relies on Lean.trustCompiler being present or absent.
	RemovedAxiomTrustCompiler = "Lean.trustCompiler"

	// AxiomSorry is unconditionally rejected in every target theorem closure.
	AxiomSorry = "sorryAx"

	// EvidenceKindLeanProof is the canonical evidence_kind for Lean design proofs.
	EvidenceKindLeanProof = "lean_proof"
)

// DefaultPermittedAxioms returns a fresh copy of the default allowed Lean axioms.
func DefaultPermittedAxioms() []string {
	return []string{"propext", "Quot.sound", "Classical.choice"}
}

// AllowedChallengeNamespaces defines the strict SSHSIG namespace allowlist for
// personal human challenge authorization (R28).
var AllowedChallengeNamespaces = map[string]bool{
	oath.SSHSIGNamespaceApproval: true,
	oath.SSHSIGNamespaceSpec:     true,
}

// AllowedHumanRoles defines the strict human role allowlist for personal
// challenge signatures. Service, agent, bot, and verifier roles are rejected.
var AllowedHumanRoles = map[string]bool{
	"maintainer": true,
	"owner":      true,
	"publisher":  true,
	"security":   true,
	"reviewer":   true,
}

// AllowedComparatorTools lists the qualified specification comparator tools.
var AllowedComparatorTools = map[string]bool{
	"lean4export": true,
	"comparator":  true,
}

// knownReductionAxioms enumerates tactic/compiler reduction axioms that must be
// explicitly detected even if not declared as standalone DeclNode entries.
var knownReductionAxioms = map[string]string{
	"Lean.ofReduceBool":          "native_decide",
	"Lean.reduceBool":            "native_decide",
	"Lean.ofReduceNat":           "native_decide",
	"Lean.reduceNat":             "native_decide",
	"Lean.trustCompiler":         "removed_axiom_ref",
	"Std.Tactic.BVDecide.verify": "bv_decide",
	"bv_decide.trust":            "bv_decide",
}

// restrictedAttributes enumerates compiler/FFI/soundness-sensitive attributes
// rejected inside target theorem closures unless explicitly allowlisted.
var restrictedAttributes = map[string]bool{
	"extern":         true,
	"implemented_by": true,
	"csimp":          true,
	"export":         true,
	"unsafe":         true,
}

// LeanPolicy configures version, axiom, attribute, and authorization constraints.
type LeanPolicy struct {
	MinToolchainVersion        string   `json:"min_toolchain_version,omitempty"`
	PermittedAxioms            []string `json:"permitted_axioms,omitempty"`
	PermittedAttributes        []string `json:"permitted_attributes,omitempty"`
	PermittedTacticAssumptions []string `json:"permitted_tactic_assumptions,omitempty"`
	AllowPartialInClosure      bool     `json:"allow_partial_in_closure,omitempty"`
	AllowOpaqueInClosure       bool     `json:"allow_opaque_in_closure,omitempty"`
	AllowUnsafeInClosure       bool     `json:"allow_unsafe_in_closure,omitempty"`
	RequirePersonalSig         bool     `json:"require_personal_sig,omitempty"`
}

// DeclNode describes a single Lean declaration inside a dependency graph.
type DeclNode struct {
	Name             string   `json:"name"`
	Kind             string   `json:"kind"` // theorem, def, axiom, inductive, opaque, partial, unsafe, driver, ...
	Module           string   `json:"module,omitempty"`
	Dependencies     []string `json:"dependencies,omitempty"`
	Axioms           []string `json:"axioms,omitempty"`
	Attributes       []string `json:"attributes,omitempty"`
	IsUnsafe         bool     `json:"is_unsafe,omitempty"`
	IsPartial        bool     `json:"is_partial,omitempty"`
	IsOpaque         bool     `json:"is_opaque,omitempty"`
	IsGenerated      bool     `json:"is_generated,omitempty"`
	UsesNativeDecide bool     `json:"uses_native_decide,omitempty"`
	UsesBVDecide     bool     `json:"uses_bv_decide,omitempty"`
	UsesIO           bool     `json:"uses_io,omitempty"`
	TacticsUsed      []string `json:"tactics_used,omitempty"`
	ExecutableRole   bool     `json:"executable_role,omitempty"`
	IsSpecDecl       bool     `json:"is_spec_decl,omitempty"`
}

// DeclGraph is the extracted declaration dependency graph for a pinned toolchain.
type DeclGraph struct {
	ToolchainVersion string              `json:"toolchain_version"`
	Decls            map[string]DeclNode `json:"decls"`
}

// ClosureFinding records one concrete violation inside a target theorem closure.
type ClosureFinding struct {
	Target   string `json:"target"`
	DeclName string `json:"decl_name"`
	Kind     string `json:"kind"`
	Detail   string `json:"detail"`
}

// DriverAudit records the separate audit result for an executable driver outside
// all target theorem closures (e.g. SpecOracle.main).
type DriverAudit struct {
	DeclName             string   `json:"decl_name"`
	Module               string   `json:"module,omitempty"`
	Role                 string   `json:"role"`
	Attributes           []string `json:"attributes,omitempty"`
	UsesUnsafe           bool     `json:"uses_unsafe,omitempty"`
	UsesPartial          bool     `json:"uses_partial,omitempty"`
	UsesOpaque           bool     `json:"uses_opaque,omitempty"`
	UsesIO               bool     `json:"uses_io,omitempty"`
	DisqualifiesTheorems bool     `json:"disqualifies_theorems"`
	Notes                []string `json:"notes,omitempty"`
}

// AuditResult is the output of theorem-closure-scoped auditing.
type AuditResult struct {
	Passed                 bool                `json:"passed"`
	ToolchainVersion       string              `json:"toolchain_version"`
	Lean437Verified        bool                `json:"lean_437_verified"`
	ClosureDecls           map[string][]string `json:"closure_decls"`
	AllClosureDecls        []string            `json:"all_closure_decls"`
	ObservedAxioms         []string            `json:"observed_axioms,omitempty"`
	PermittedAxioms        []string            `json:"permitted_axioms"`
	ObservedAttributes     []string            `json:"observed_attributes,omitempty"`
	ObservedAssumptions    []string            `json:"observed_assumptions,omitempty"`
	Findings               []ClosureFinding    `json:"findings,omitempty"`
	ExecutableDriverAudits []DriverAudit       `json:"executable_driver_audits,omitempty"`
	Notes                  []string            `json:"notes,omitempty"`
}

// ChallengeAuth holds the personal SSHSIG authorization binding a challenge digest.
// The signed SSHSIG message is the lowercase 64-hex ChallengeDigest string bytes.
type ChallengeAuth struct {
	ChallengeBytes    []byte    `json:"challenge_bytes,omitempty"`
	SignaturePEM      []byte    `json:"signature_pem"`
	Namespace         string    `json:"namespace"` // oath-approval-v1 or oath-spec-v1
	AllowedSignersRaw []byte    `json:"allowed_signers_raw"`
	ExpectedPrincipal string    `json:"expected_principal,omitempty"`
	Now               time.Time `json:"now,omitempty"`
}

// LeanCheckerEvidence records execution and completeness of `leanchecker`.
type LeanCheckerEvidence struct {
	Ran               bool   `json:"ran"`
	Passed            bool   `json:"passed"`
	ExitCode          int    `json:"exit_code"`
	Complete          bool   `json:"complete"`
	BinaryDigest      string `json:"binary_digest"`
	EnvironmentDigest string `json:"environment_digest"`
	TranscriptBytes   []byte `json:"transcript_bytes,omitempty"`
	TranscriptDigest  string `json:"transcript_digest"`
}

// ComparatorEvidence records lean4export or comparator verification against the signed spec.
type ComparatorEvidence struct {
	Tool             string `json:"tool"` // "lean4export" or "comparator"
	Ran              bool   `json:"ran"`
	Passed           bool   `json:"passed"`
	SignatureMatched bool   `json:"signature_matched"`
	SpecDigest       string `json:"spec_digest"`
	ChallengeDigest  string `json:"challenge_digest"`
	ToolDigest       string `json:"tool_digest"`
	TranscriptDigest string `json:"transcript_digest"`
}

// AuditSpec supplies all pinned inputs for a complete R28 Lean audit.
type AuditSpec struct {
	SchemaVersion          string                   `json:"schema_version"`
	ProjectID              string                   `json:"project_id"`
	StatementID            string                   `json:"statement_id"`
	SpecDigest             string                   `json:"spec_digest"`
	ChallengeDigest        string                   `json:"challenge_digest"`
	ToolchainVersion       string                   `json:"toolchain_version"`
	PinnedImports          []string                 `json:"pinned_imports"`
	TargetTheorems         []string                 `json:"target_theorems"`
	TargetDigest           string                   `json:"target_digest"`
	DomainDigest           string                   `json:"domain_digest"`
	QualificationDigest    string                   `json:"qualification_digest"`
	ProofEnvDigest         string                   `json:"proof_env_digest"`
	ProofEnvBytes          []byte                   `json:"proof_env_bytes,omitempty"`
	Policy                 LeanPolicy               `json:"policy"`
	ChallengeAuth          ChallengeAuth            `json:"challenge_auth"`
	LeanChecker            LeanCheckerEvidence      `json:"lean_checker"`
	Comparator             ComparatorEvidence       `json:"comparator"`
	Graph                  DeclGraph                `json:"graph"`
	Salt                   string                   `json:"salt"`
	ObservableInputsDigest string                   `json:"observable_inputs_digest"`
	PolicyDigest           string                   `json:"policy_digest"`
	ObligationRevision     string                   `json:"obligation_revision"`
	RunID                  string                   `json:"run_id"`
	ShardID                string                   `json:"shard_id"`
	VerifierID             string                   `json:"verifier_id"`
	VerifierBinaryDigest   string                   `json:"verifier_binary_digest"`
	InvocationDigest       string                   `json:"invocation_digest"`
	EnvironmentDigest      string                   `json:"environment_digest"`
	Platform               string                   `json:"platform"`
	Profile                string                   `json:"profile"`
	Purpose                string                   `json:"purpose"`
	Group                  string                   `json:"group"`
	TrustEpoch             oath.Counter             `json:"trust_epoch"`
	TrustDomain            string                   `json:"trust_domain"`
	ActualIsolationTier    oath.IsolationTier       `json:"actual_isolation_tier"`
	ActualIsolationProps   oath.IsolationProperties `json:"actual_isolation_props"`
}

// AuditReport captures the full result of Audit, including the emitted design VerifierOutcome.
type AuditReport struct {
	SchemaVersion     string                `json:"schema_version"`
	Passed            bool                  `json:"passed"`
	ReasonCode        string                `json:"reason_code"`
	ChallengeVerified bool                  `json:"challenge_verified"`
	ChallengeSigner   string                `json:"challenge_signer,omitempty"`
	ChallengeRole     string                `json:"challenge_role,omitempty"`
	LeanCheckerPassed bool                  `json:"lean_checker_passed"`
	ComparatorPassed  bool                  `json:"comparator_passed"`
	ClosureResult     *AuditResult          `json:"closure_result,omitempty"`
	Outcome           *oath.VerifierOutcome `json:"outcome,omitempty"`
	Errors            []string              `json:"errors,omitempty"`
}

// SemVer represents a parsed Lean major.minor.patch version.
type SemVer struct {
	Major int
	Minor int
	Patch int
}

// ParseLeanVersion parses Lean version strings such as "4.37.0", "v4.37.0", or
// "leanprover/lean4:v4.37.0". Pre-release suffixes and arbitrary colon prefixes
// are rejected for pinned builds.
func ParseLeanVersion(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return SemVer{}, fmt.Errorf("empty Lean version")
	}
	if strings.ContainsRune(s, ':') {
		if !strings.HasPrefix(s, "leanprover/lean4:") {
			return SemVer{}, fmt.Errorf("malformed Lean version %q: only \"leanprover/lean4:\" prefix is permitted", raw)
		}
		s = strings.TrimPrefix(s, "leanprover/lean4:")
		if strings.ContainsRune(s, ':') {
			return SemVer{}, fmt.Errorf("malformed Lean version %q: unexpected extra ':'", raw)
		}
	}
	s = strings.TrimPrefix(s, "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("malformed Lean version %q (expected major.minor.patch)", raw)
	}
	nums := make([]int, 3)
	for i, p := range parts {
		if p == "" {
			return SemVer{}, fmt.Errorf("malformed Lean version %q", raw)
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return SemVer{}, fmt.Errorf("malformed Lean version %q: non-numeric segment %q", raw, p)
			}
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return SemVer{}, fmt.Errorf("malformed Lean version %q: %w", raw, err)
		}
		nums[i] = v
	}
	return SemVer{Major: nums[0], Minor: nums[1], Patch: nums[2]}, nil
}

// Compare returns -1 if a < b, 0 if a == b, +1 if a > b.
func (a SemVer) Compare(b SemVer) int {
	switch {
	case a.Major != b.Major:
		if a.Major < b.Major {
			return -1
		}
		return 1
	case a.Minor != b.Minor:
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	case a.Patch != b.Patch:
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	default:
		return 0
	}
}

// String formats SemVer canonically as "major.minor.patch".
func (a SemVer) String() string {
	return fmt.Sprintf("%d.%d.%d", a.Major, a.Minor, a.Patch)
}

// MeetsMinLeanVersion checks that raw parses cleanly and is >= minVersion (default 4.37.0).
func MeetsMinLeanVersion(raw, minVersion string) (bool, error) {
	if strings.TrimSpace(minVersion) == "" {
		minVersion = MinLeanVersion
	}
	floor, err := ParseLeanVersion(MinLeanVersion)
	if err != nil {
		return false, err
	}
	req, err := ParseLeanVersion(minVersion)
	if err != nil {
		return false, fmt.Errorf("invalid minimum Lean version: %w", err)
	}
	if req.Compare(floor) < 0 {
		return false, fmt.Errorf("minimum Lean version %s cannot be lower than %s", req, floor)
	}
	got, err := ParseLeanVersion(raw)
	if err != nil {
		return false, err
	}
	return got.Compare(req) >= 0, nil
}

// VerifyChallengeSignature validates the SHA-256 challenge digest (if raw bytes
// are supplied) and verifies the required personal human SSHSIG signature against
// allowed_signers under oath-approval-v1 or oath-spec-v1 (R28).
func VerifyChallengeSignature(challengeDigest string, auth ChallengeAuth) (*oath.SignerIdentity, error) {
	if !isLowerHex64(challengeDigest) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "challenge_digest must be a 64-hex sha256 digest", false, nil)
	}
	if len(auth.ChallengeBytes) > 0 {
		sum := sha256.Sum256(auth.ChallengeBytes)
		actual := hex.EncodeToString(sum[:])
		if actual != challengeDigest {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch, fmt.Sprintf("challenge bytes sha256 %s does not match pinned challenge_digest %s", actual, challengeDigest), false, nil)
		}
	}
	if !AllowedChallengeNamespaces[auth.Namespace] {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid challenge SSHSIG namespace %q (expected oath-approval-v1 or oath-spec-v1)", auth.Namespace), false, nil)
	}
	if len(auth.SignaturePEM) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing required personal SSHSIG challenge signature", false, nil)
	}
	if len(auth.AllowedSignersRaw) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing allowed_signers for challenge verification", false, nil)
	}
	signers, err := receipt.ParseAllowedSigners(auth.AllowedSignersRaw)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid allowed_signers", false, err)
	}
	now := auth.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Global key revocation pass: any key revoked on any line is unconditionally rejected.
	revokedKeys := make(map[string]bool)
	for _, s := range signers {
		if s.Revoked {
			revokedKeys[s.KeyID] = true
		}
	}

	msg := []byte(challengeDigest)
	var sawRevoked bool
	var sawRoleErr bool
	var sawNamespaceErr bool
	var sawExpired bool
	var sawPrincipalMismatch bool

	for _, s := range signers {
		pub, keyID, err := receipt.ParseOpenSSHPublicKey(s.PublicKey)
		if err != nil {
			continue
		}
		if err := receipt.VerifySSHSIG(auth.SignaturePEM, pub, auth.Namespace, msg); err != nil {
			continue
		}
		if s.Revoked || revokedKeys[keyID] || revokedKeys[s.KeyID] {
			sawRevoked = true
			continue
		}
		if len(s.Namespaces) > 0 && !containsString(s.Namespaces, auth.Namespace) {
			sawNamespaceErr = true
			continue
		}
		if s.ValidAfter != nil && now.Before(*s.ValidAfter) {
			sawExpired = true
			continue
		}
		if s.ValidBefore != nil && !now.Before(*s.ValidBefore) {
			sawExpired = true
			continue
		}
		role := strings.ToLower(strings.TrimSpace(s.Role))
		if !AllowedHumanRoles[role] {
			sawRoleErr = true
			continue
		}
		if auth.ExpectedPrincipal != "" && s.Principal != auth.ExpectedPrincipal {
			sawPrincipalMismatch = true
			continue
		}
		matched := s
		matched.KeyID = keyID
		return &matched, nil
	}

	switch {
	case sawRevoked:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "challenge signature matches a revoked key", false, nil)
	case sawNamespaceErr:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("challenge signer not authorized for namespace %q", auth.Namespace), false, nil)
	case sawExpired:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "challenge signer key is outside its validity window", false, nil)
	case sawRoleErr:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "challenge signer role is not an authorized personal human role", false, nil)
	case sawPrincipalMismatch:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "challenge signer principal does not match expected principal", false, nil)
	default:
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "no valid personal SSHSIG signature matched challenge_digest", false, nil)
	}
}

// AuditTheoremClosures computes the exact transitive dependency closure starting
// from each target theorem (and signed spec declaration) and audits transitive
// axioms, generated declarations, and compiler attributes STRICTLY over those
// closures. Executable drivers outside every target closure are audited
// separately without disqualifying pure theorems (R28, SpecOracle.lean#L42-L54).
func AuditTheoremClosures(graph DeclGraph, targets []string, policy LeanPolicy) (*AuditResult, error) {
	if len(targets) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "at least one target theorem is required", false, nil)
	}

	permittedList := policy.PermittedAxioms
	if len(permittedList) == 0 {
		permittedList = DefaultPermittedAxioms()
	}
	permittedAxioms := make(map[string]bool, len(permittedList))
	notes := []string{
		"Lean 4.37+ accuracy: Lean.trustCompiler was removed in Lean 4.35 and is not relied upon.",
	}
	var findings []ClosureFinding

	for _, ax := range permittedList {
		ax = strings.TrimSpace(ax)
		if ax == "" {
			continue
		}
		if ax == AxiomSorry {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonHardFloorViolation, "sorryAx cannot be permitted by policy", false, nil)
		}
		if ax == RemovedAxiomTrustCompiler {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "Lean.trustCompiler was removed in Lean 4.35 and cannot be configured as a permitted axiom", false, nil)
		}
		permittedAxioms[ax] = true
	}

	permittedAttrs := make(map[string]bool, len(policy.PermittedAttributes))
	for _, a := range policy.PermittedAttributes {
		parsed, err := parseAttrList(a)
		if err != nil {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid permitted attribute %q: %v", a, err), false, err)
		}
		for _, norm := range parsed {
			permittedAttrs[norm] = true
		}
	}
	permittedTactics := make(map[string]bool, len(policy.PermittedTacticAssumptions))
	for _, t := range policy.PermittedTacticAssumptions {
		if norm := strings.ToLower(strings.TrimSpace(t)); norm != "" {
			permittedTactics[norm] = true
		}
	}

	// Collect mandatory closure roots: caller-supplied target theorems plus ALL
	// signed spec declarations (node.IsSpecDecl == true) sorted deterministically (R28).
	seenRoots := make(map[string]bool, len(targets))
	roots := make([]string, 0, len(targets))
	for _, rawTarget := range targets {
		target := strings.TrimSpace(rawTarget)
		if target == "" {
			roots = append(roots, rawTarget)
			continue
		}
		if !seenRoots[target] {
			seenRoots[target] = true
			roots = append(roots, target)
		}
	}
	var specDeclRoots []string
	for name, node := range graph.Decls {
		if node.IsSpecDecl {
			normName := strings.TrimSpace(name)
			if normName != "" && !seenRoots[normName] {
				specDeclRoots = append(specDeclRoots, normName)
			}
		}
	}
	sort.Strings(specDeclRoots)
	for _, sr := range specDeclRoots {
		seenRoots[sr] = true
		roots = append(roots, sr)
	}

	minVer := policy.MinToolchainVersion
	if strings.TrimSpace(minVer) == "" {
		minVer = MinLeanVersion
	}
	verOK, verErr := MeetsMinLeanVersion(graph.ToolchainVersion, minVer)
	if verErr != nil || !verOK {
		detail := fmt.Sprintf("toolchain %q does not meet minimum Lean %s", graph.ToolchainVersion, minVer)
		if verErr != nil {
			detail = verErr.Error()
		}
		findings = append(findings, ClosureFinding{
			Target:   roots[0],
			DeclName: "",
			Kind:     "version_unsupported",
			Detail:   detail,
		})
	}

	// Deterministic sorted copy of permitted axioms.
	sortedPermitted := mapKeysSorted(permittedAxioms)

	closureByTarget := make(map[string][]string, len(roots))
	unionClosure := make(map[string]bool)
	observedAxioms := make(map[string]bool)
	observedAttrs := make(map[string]bool)
	observedAssumptions := make(map[string]bool)

	for _, rawTarget := range roots {
		target := strings.TrimSpace(rawTarget)
		if target == "" {
			findings = append(findings, ClosureFinding{
				Target: rawTarget,
				Kind:   "missing_decl",
				Detail: "empty target theorem name",
			})
			continue
		}
		if _, ok := graph.Decls[target]; !ok {
			findings = append(findings, ClosureFinding{
				Target:   target,
				DeclName: target,
				Kind:     "missing_decl",
				Detail:   fmt.Sprintf("target theorem %q not found in declaration graph", target),
			})
			continue
		}

		// Transitive BFS strictly from target.
		visited := make(map[string]bool)
		queue := []string{target}
		visited[target] = true

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			unionClosure[cur] = true

			node, exists := graph.Decls[cur]
			if !exists {
				// Known axiom/reduction constant referenced directly by name without a DeclNode.
				if cur == AxiomSorry {
					observedAxioms[cur] = true
					findings = append(findings, ClosureFinding{
						Target:   target,
						DeclName: cur,
						Kind:     "sorry_ax",
						Detail:   "target closure references sorryAx",
					})
					continue
				}
				if kind, isKnown := knownReductionAxioms[cur]; isKnown {
					observedAxioms[cur] = true
					observedAssumptions[cur] = true
					if cur == RemovedAxiomTrustCompiler {
						findings = append(findings, ClosureFinding{
							Target:   target,
							DeclName: cur,
							Kind:     "removed_axiom_ref",
							Detail:   "reference to Lean.trustCompiler (removed in Lean 4.35)",
						})
					} else if !permittedAxioms[cur] && !permittedTactics[kind] {
						findings = append(findings, ClosureFinding{
							Target:   target,
							DeclName: cur,
							Kind:     kind,
							Detail:   fmt.Sprintf("unapproved tactic/compiler assumption %q in target closure", cur),
						})
					}
					continue
				}
				if permittedAxioms[cur] {
					observedAxioms[cur] = true
					continue
				}
				findings = append(findings, ClosureFinding{
					Target:   target,
					DeclName: cur,
					Kind:     "missing_decl",
					Detail:   fmt.Sprintf("dependency %q missing from declaration graph", cur),
				})
				continue
			}

			// 1. Axiom declarations and direct axiom references.
			if strings.EqualFold(strings.TrimSpace(node.Kind), "axiom") {
				observedAxioms[cur] = true
				auditAxiom(target, cur, cur, permittedAxioms, permittedTactics, observedAssumptions, &findings)
			}
			for _, ax := range node.Axioms {
				ax = strings.TrimSpace(ax)
				if ax == "" {
					continue
				}
				observedAxioms[ax] = true
				auditAxiom(target, cur, ax, permittedAxioms, permittedTactics, observedAssumptions, &findings)
			}

			// 2. Compiler attributes (@[extern], @[implemented_by], @[csimp], compound/scoped lists, etc.).
			for _, rawAttr := range node.Attributes {
				attrs, attrErr := parseAttrList(rawAttr)
				if attrErr != nil {
					findings = append(findings, ClosureFinding{
						Target:   target,
						DeclName: cur,
						Kind:     "malformed_attribute",
						Detail:   fmt.Sprintf("malformed attribute %q on %q inside target closure: %v", rawAttr, cur, attrErr),
					})
					continue
				}
				for _, norm := range attrs {
					observedAttrs[norm] = true
					if restrictedAttributes[norm] && !permittedAttrs[norm] {
						findings = append(findings, ClosureFinding{
							Target:   target,
							DeclName: cur,
							Kind:     "forbidden_attribute",
							Detail:   fmt.Sprintf("restricted attribute @[%s] on %q inside target closure", norm, cur),
						})
					}
				}
			}

			// 3. Language/compiler constructs: unsafe, partial, opaque.
			trimmedKind := strings.TrimSpace(node.Kind)
			if (node.IsUnsafe || strings.EqualFold(trimmedKind, "unsafe")) && !policy.AllowUnsafeInClosure {
				observedAssumptions["unsafe"] = true
				findings = append(findings, ClosureFinding{
					Target:   target,
					DeclName: cur,
					Kind:     "unsafe_decl",
					Detail:   fmt.Sprintf("unsafe declaration %q inside target closure", cur),
				})
			}
			if (node.IsPartial || strings.EqualFold(trimmedKind, "partial")) && !policy.AllowPartialInClosure {
				observedAssumptions["partial"] = true
				findings = append(findings, ClosureFinding{
					Target:   target,
					DeclName: cur,
					Kind:     "partial_decl",
					Detail:   fmt.Sprintf("partial declaration %q inside target closure", cur),
				})
			}
			if (node.IsOpaque || strings.EqualFold(trimmedKind, "opaque")) && !policy.AllowOpaqueInClosure {
				observedAssumptions["opaque"] = true
				findings = append(findings, ClosureFinding{
					Target:   target,
					DeclName: cur,
					Kind:     "opaque_decl",
					Detail:   fmt.Sprintf("opaque declaration %q inside target closure", cur),
				})
			}

			// 4. Tactic assumptions (native_decide, bv_decide, sorry, admit, etc.).
			if node.UsesNativeDecide {
				observedAssumptions["native_decide"] = true
				if !permittedTactics["native_decide"] {
					findings = append(findings, ClosureFinding{
						Target:   target,
						DeclName: cur,
						Kind:     "native_decide",
						Detail:   fmt.Sprintf("declaration %q inside target closure relies on native_decide", cur),
					})
				}
			}
			if node.UsesBVDecide {
				observedAssumptions["bv_decide"] = true
				if !permittedTactics["bv_decide"] {
					findings = append(findings, ClosureFinding{
						Target:   target,
						DeclName: cur,
						Kind:     "bv_decide",
						Detail:   fmt.Sprintf("declaration %q inside target closure relies on bv_decide", cur),
					})
				}
			}
			for _, tac := range node.TacticsUsed {
				normTac := strings.ToLower(strings.TrimSpace(tac))
				if normTac == "sorry" {
					observedAssumptions["sorry"] = true
					findings = append(findings, ClosureFinding{
						Target:   target,
						DeclName: cur,
						Kind:     "sorry_ax",
						Detail:   fmt.Sprintf("declaration %q inside target closure uses sorry tactic", cur),
					})
				}
				if normTac == "admit" {
					observedAssumptions["admit"] = true
					findings = append(findings, ClosureFinding{
						Target:   target,
						DeclName: cur,
						Kind:     "admit_tactic",
						Detail:   fmt.Sprintf("declaration %q inside target closure uses admit tactic", cur),
					})
				}
				if normTac == "native_decide" && !node.UsesNativeDecide {
					observedAssumptions["native_decide"] = true
					if !permittedTactics["native_decide"] {
						findings = append(findings, ClosureFinding{
							Target:   target,
							DeclName: cur,
							Kind:     "native_decide",
							Detail:   fmt.Sprintf("declaration %q inside target closure uses native_decide", cur),
						})
					}
				}
				if normTac == "bv_decide" && !node.UsesBVDecide {
					observedAssumptions["bv_decide"] = true
					if !permittedTactics["bv_decide"] {
						findings = append(findings, ClosureFinding{
							Target:   target,
							DeclName: cur,
							Kind:     "bv_decide",
							Detail:   fmt.Sprintf("declaration %q inside target closure uses bv_decide", cur),
						})
					}
				}
			}

			// 5. Generated compiler declarations with suspicious suffixes or flags.
			if node.IsGenerated && (strings.Contains(cur, "._unsafe_rec") || strings.Contains(cur, "._cstage")) {
				observedAssumptions["generated_unsafe_or_cstage"] = true
				if !policy.AllowUnsafeInClosure {
					findings = append(findings, ClosureFinding{
						Target:   target,
						DeclName: cur,
						Kind:     "generated_unapproved",
						Detail:   fmt.Sprintf("generated compiler declaration %q inside target closure", cur),
					})
				}
			}

			for _, dep := range node.Dependencies {
				dep = strings.TrimSpace(dep)
				if dep == "" || visited[dep] {
					continue
				}
				visited[dep] = true
				queue = append(queue, dep)
			}
		}

		closureByTarget[target] = mapKeysSorted(visited)
	}

	// Audit executable drivers strictly OUTSIDE target theorem closures separately.
	// They MUST NOT disqualify unrelated pure theorems (R28, SpecOracle.lean#L42-L54).
	var driverAudits []DriverAudit
	declNames := make([]string, 0, len(graph.Decls))
	for name := range graph.Decls {
		declNames = append(declNames, name)
	}
	sort.Strings(declNames)
	for _, name := range declNames {
		if unionClosure[name] {
			continue
		}
		node := graph.Decls[name]
		if !isExecutableDriver(name, node) {
			continue
		}
		var normAttrs []string
		for _, a := range node.Attributes {
			if parsed, err := parseAttrList(a); err == nil {
				normAttrs = append(normAttrs, parsed...)
			} else if t := strings.TrimSpace(a); t != "" {
				normAttrs = append(normAttrs, t)
			}
		}
		sort.Strings(normAttrs)
		driverNotes := []string{"outside target theorem closures; audited strictly for executable role"}
		driverAudits = append(driverAudits, DriverAudit{
			DeclName:             name,
			Module:               node.Module,
			Role:                 "executable_driver",
			Attributes:           normAttrs,
			UsesUnsafe:           node.IsUnsafe,
			UsesPartial:          node.IsPartial,
			UsesOpaque:           node.IsOpaque,
			UsesIO:               node.UsesIO,
			DisqualifiesTheorems: false,
			Notes:                driverNotes,
		})
	}

	return &AuditResult{
		Passed:                 len(findings) == 0,
		ToolchainVersion:       graph.ToolchainVersion,
		Lean437Verified:        verErr == nil && verOK,
		ClosureDecls:           closureByTarget,
		AllClosureDecls:        mapKeysSorted(unionClosure),
		ObservedAxioms:         mapKeysSorted(observedAxioms),
		PermittedAxioms:        sortedPermitted,
		ObservedAttributes:     mapKeysSorted(observedAttrs),
		ObservedAssumptions:    mapKeysSorted(observedAssumptions),
		Findings:               findings,
		ExecutableDriverAudits: driverAudits,
		Notes:                  notes,
	}, nil
}

// Audit executes the complete R28 Lean audit: toolchain pin check, personal
// challenge signature verification, leanchecker completeness, comparator
// signature matching, theorem-closure audit, and VerifierOutcome emission.
func Audit(spec AuditSpec) (*AuditReport, error) {
	report := &AuditReport{
		SchemaVersion: SchemaVersionAuditReport,
		ReasonCode:    oath.ReasonOK,
	}

	var errs []string
	var execErr oath.NullableError = oath.NullExecutionError()

	// 1. Validate required pinned fields & digests.
	if spec.SchemaVersion != "" && spec.SchemaVersion != SchemaVersionAuditSpec {
		errs = append(errs, fmt.Sprintf("invalid schema_version %q", spec.SchemaVersion))
	}
	if strings.TrimSpace(spec.ProjectID) == "" ||
		strings.TrimSpace(spec.StatementID) == "" ||
		len(spec.PinnedImports) == 0 ||
		len(spec.TargetTheorems) == 0 {
		errs = append(errs, "project_id, statement_id, pinned_imports, and target_theorems are required")
	}
	if !isLowerHex64(spec.SpecDigest) || !isLowerHex64(spec.ChallengeDigest) {
		errs = append(errs, "spec_digest and challenge_digest must be valid 64-hex sha256 digests")
	}
	if !isLowerHex64(spec.ProofEnvDigest) {
		errs = append(errs, "proof_env_digest must be a valid 64-hex sha256 digest")
	}
	if len(spec.ProofEnvBytes) > 0 && isLowerHex64(spec.ProofEnvDigest) {
		sum := sha256.Sum256(spec.ProofEnvBytes)
		if actual := hex.EncodeToString(sum[:]); actual != spec.ProofEnvDigest {
			errs = append(errs, fmt.Sprintf("proof_env_bytes sha256 %s does not match proof_env_digest %s", actual, spec.ProofEnvDigest))
		}
	}
	if spec.ActualIsolationTier < oath.Tier2 || !spec.ActualIsolationProps.VerifiedTier2() {
		errs = append(errs, "actual_isolation_tier must be >= Tier2 with verified Tier2 isolation properties")
	}
	if strings.TrimSpace(spec.Salt) == "" || strings.TrimSpace(spec.ObservableInputsDigest) == "" {
		errs = append(errs, "salt and observable_inputs_digest are required")
	}

	// 2. Toolchain version pin & agreement with extracted graph.
	minVer := spec.Policy.MinToolchainVersion
	if strings.TrimSpace(minVer) == "" {
		minVer = MinLeanVersion
	}
	verOK, verErr := MeetsMinLeanVersion(spec.ToolchainVersion, minVer)
	if verErr != nil || !verOK {
		msg := fmt.Sprintf("pinned toolchain %q does not meet minimum Lean %s", spec.ToolchainVersion, minVer)
		if verErr != nil {
			msg = verErr.Error()
		}
		errs = append(errs, msg)
	}
	if spec.Graph.ToolchainVersion != spec.ToolchainVersion {
		errs = append(errs, fmt.Sprintf("graph toolchain_version %q does not match pinned toolchain %q", spec.Graph.ToolchainVersion, spec.ToolchainVersion))
	}

	// 3. Challenge digest + required personal human SSHSIG verification.
	signer, sigErr := VerifyChallengeSignature(spec.ChallengeDigest, spec.ChallengeAuth)
	if sigErr != nil {
		errs = append(errs, fmt.Sprintf("challenge authorization failed: %v", sigErr))
	} else {
		report.ChallengeVerified = true
		report.ChallengeSigner = signer.Principal
		report.ChallengeRole = signer.Role
	}

	// 4. leanchecker replay verification.
	lc := spec.LeanChecker
	lcOK := lc.Ran && lc.Passed && lc.ExitCode == 0 && lc.Complete &&
		isLowerHex64(lc.BinaryDigest) &&
		isLowerHex64(lc.EnvironmentDigest) &&
		isLowerHex64(lc.TranscriptDigest)
	if lcOK && len(lc.TranscriptBytes) > 0 {
		sum := sha256.Sum256(lc.TranscriptBytes)
		if hex.EncodeToString(sum[:]) != lc.TranscriptDigest {
			lcOK = false
			errs = append(errs, "leanchecker transcript bytes do not match transcript_digest")
		}
	}
	if !lcOK {
		if !lc.Ran || !lc.Complete {
			execErr = oath.SomeExecutionError("leanchecker_incomplete")
			errs = append(errs, "leanchecker replay incomplete or not run")
		} else {
			execErr = oath.SomeExecutionError("leanchecker_failed")
			errs = append(errs, fmt.Sprintf("leanchecker replay failed (exit=%d, passed=%v)", lc.ExitCode, lc.Passed))
		}
	}
	report.LeanCheckerPassed = lcOK

	// 5. lean4export / comparator signature match against signed spec & challenge.
	cmp := spec.Comparator
	cmpOK := AllowedComparatorTools[cmp.Tool] &&
		cmp.Ran && cmp.Passed && cmp.SignatureMatched &&
		cmp.SpecDigest == spec.SpecDigest &&
		cmp.ChallengeDigest == spec.ChallengeDigest &&
		isLowerHex64(cmp.ToolDigest) &&
		isLowerHex64(cmp.TranscriptDigest)
	if !cmpOK {
		errs = append(errs, fmt.Sprintf("comparator check failed (tool=%q, ran=%v, passed=%v, sig_matched=%v)", cmp.Tool, cmp.Ran, cmp.Passed, cmp.SignatureMatched))
	}
	report.ComparatorPassed = cmpOK

	// 6. Theorem-closure-scoped dependency & attribute audit.
	closureRes, closureErr := AuditTheoremClosures(spec.Graph, spec.TargetTheorems, spec.Policy)
	if closureErr != nil {
		errs = append(errs, fmt.Sprintf("closure audit error: %v", closureErr))
	} else {
		report.ClosureResult = closureRes
		if !closureRes.Passed {
			for _, f := range closureRes.Findings {
				errs = append(errs, fmt.Sprintf("closure finding [%s] %s: %s", f.Kind, f.DeclName, f.Detail))
			}
		}
	}

	allPassed := len(errs) == 0 &&
		report.ChallengeVerified &&
		report.LeanCheckerPassed &&
		report.ComparatorPassed &&
		closureRes != nil &&
		closureRes.Passed

	replayStatus := "unreplayed"
	domainVerdict := oath.VerdictFail
	reasonCode := oath.ReasonPolicyViolation
	if allPassed {
		replayStatus = "replayed"
		domainVerdict = oath.VerdictPass
		reasonCode = oath.ReasonOK
	} else if !lcOK && (!lc.Ran || !lc.Complete) {
		domainVerdict = oath.VerdictUnknown
		reasonCode = oath.ReasonIncompleteExecution
	} else if !report.ChallengeVerified {
		reasonCode = oath.ReasonInvalidSignatureOrSchema
	}

	report.Passed = allPassed
	report.ReasonCode = reasonCode
	report.Errors = errs

	manifestDigest, err := computeSpecManifestDigest(spec)
	if err != nil {
		return nil, err
	}

	var transitiveDeps []string
	var obsAxioms, permAxioms, obsAssumptions []string
	if closureRes != nil {
		transitiveDeps = append([]string(nil), closureRes.AllClosureDecls...)
		obsAxioms = append([]string(nil), closureRes.ObservedAxioms...)
		permAxioms = append([]string(nil), closureRes.PermittedAxioms...)
		obsAssumptions = append([]string(nil), closureRes.ObservedAssumptions...)
	} else {
		permAxioms = DefaultPermittedAxioms()
	}

	checkerID := cmp.Tool
	if checkerID == "" {
		checkerID = "lean4export"
	}
	checkerDigest := cmp.ToolDigest
	if checkerDigest == "" {
		checkerDigest = lc.BinaryDigest
	}
	depDigest := manifestDigest
	if isLowerHex64(spec.ProofEnvDigest) {
		depDigest = spec.ProofEnvDigest
	}

	report.Outcome = &oath.VerifierOutcome{
		SchemaVersion:            oath.SchemaVersionVerifierOutcome,
		ProjectID:                spec.ProjectID,
		SubjectKind:              oath.SubjectKindDesign,
		ManifestDigest:           manifestDigest,
		Purpose:                  defaultStr(spec.Purpose, "lean_design_proof"),
		Group:                    defaultStr(spec.Group, "formal"),
		ObligationRevision:       defaultStr(spec.ObligationRevision, "v1"),
		DependencyManifestDigest: depDigest,
		PolicyDigest:             spec.PolicyDigest,
		SpecIdentity:             spec.SpecDigest,
		TrustEpoch:               spec.TrustEpoch,
		Salt:                     spec.Salt,
		ObservableInputsDigest:   spec.ObservableInputsDigest,
		RunID:                    spec.RunID,
		ShardID:                  defaultStr(spec.ShardID, "0"),
		VerifierID:               defaultStr(spec.VerifierID, "oath-lean-auditor"),
		VerifierBinaryDigest:     defaultStr(spec.VerifierBinaryDigest, lc.BinaryDigest),
		CheckerID:                checkerID,
		CheckerDigest:            checkerDigest,
		InvocationDigest:         spec.InvocationDigest,
		EnvironmentDigest:        defaultStr(spec.EnvironmentDigest, lc.EnvironmentDigest),
		Platform:                 spec.Platform,
		Profile:                  defaultStr(spec.Profile, "formal-design"),
		ActualIsolationTier:      spec.ActualIsolationTier,
		ActualIsolationProps:     spec.ActualIsolationProps,
		TrustDomain:              defaultStr(spec.TrustDomain, "verifier"),
		EvidenceKind:             EvidenceKindLeanProof,
		CoverageMode:             "enumerated",
		ToolchainConstraint:      "lean>=" + minVer,
		ProofFormat:              "lean4",
		OracleIndependence:       "proof_replay",
		IndependentObserver:      true,
		Complete:                 lc.Complete && cmp.Ran,
		Bounds:                   oath.Counter(len(transitiveDeps)),
		ReplayStatus:             replayStatus,
		ObservedAssumptions:      obsAssumptions,
		PermittedAssumptions:     append([]string(nil), spec.Policy.PermittedTacticAssumptions...),
		ObservedAxioms:           obsAxioms,
		PermittedAxioms:          permAxioms,
		DomainVerdict:            domainVerdict,
		ExecutionError:           execErr,
		Design: &oath.DesignOutcomePayload{
			StatementID:         spec.StatementID,
			TargetDigest:        defaultStr(spec.TargetDigest, spec.ChallengeDigest),
			DomainDigest:        defaultStr(spec.DomainDigest, spec.SpecDigest),
			TransitiveDeps:      transitiveDeps,
			QualificationDigest: defaultStr(spec.QualificationDigest, spec.ChallengeDigest),
			ProofOrModelDigest:  spec.ProofEnvDigest,
		},
	}

	// Self-validate emitted VerifierOutcome before claiming passed/replayed (P1-09).
	if allPassed {
		rawOutcome, marshalErr := json.Marshal(report.Outcome)
		if marshalErr != nil {
			allPassed = false
			reasonCode = oath.ReasonInvalidSignatureOrSchema
			errs = append(errs, fmt.Sprintf("marshal verifier outcome: %v", marshalErr))
		} else if _, valErr := receipt.ValidateVerifierOutcome(rawOutcome, spec.Salt, spec.ObservableInputsDigest); valErr != nil {
			allPassed = false
			reasonCode = oath.ReasonInvalidSignatureOrSchema
			if ge, ok := valErr.(*oath.GateError); ok && ge.ReasonCode != "" {
				reasonCode = ge.ReasonCode
			}
			errs = append(errs, fmt.Sprintf("emitted verifier outcome failed validation: %v", valErr))
		}
		if !allPassed {
			report.Passed = false
			report.ReasonCode = reasonCode
			report.Errors = errs
			report.Outcome.ReplayStatus = "unreplayed"
			report.Outcome.DomainVerdict = oath.VerdictFail
		}
	}

	if !allPassed {
		return report, oath.NewGateError(statusForReason(reasonCode), reasonCode, strings.Join(errs, "; "), false, nil)
	}
	return report, nil
}

func auditAxiom(
	target, declName, ax string,
	permittedAxioms, permittedTactics, observedAssumptions map[string]bool,
	findings *[]ClosureFinding,
) {
	if ax == AxiomSorry {
		*findings = append(*findings, ClosureFinding{
			Target:   target,
			DeclName: declName,
			Kind:     "sorry_ax",
			Detail:   fmt.Sprintf("declaration %q depends on sorryAx", declName),
		})
		return
	}
	if ax == RemovedAxiomTrustCompiler {
		observedAssumptions[ax] = true
		*findings = append(*findings, ClosureFinding{
			Target:   target,
			DeclName: declName,
			Kind:     "removed_axiom_ref",
			Detail:   fmt.Sprintf("declaration %q references %s (removed in Lean 4.35)", declName, RemovedAxiomTrustCompiler),
		})
		return
	}
	if kind, isReduction := knownReductionAxioms[ax]; isReduction {
		observedAssumptions[ax] = true
		if !permittedAxioms[ax] && !permittedTactics[kind] {
			*findings = append(*findings, ClosureFinding{
				Target:   target,
				DeclName: declName,
				Kind:     kind,
				Detail:   fmt.Sprintf("declaration %q relies on unapproved axiom %q (%s)", declName, ax, kind),
			})
		}
		return
	}
	if !permittedAxioms[ax] {
		*findings = append(*findings, ClosureFinding{
			Target:   target,
			DeclName: declName,
			Kind:     "unapproved_axiom",
			Detail:   fmt.Sprintf("declaration %q depends on unapproved axiom %q", declName, ax),
		})
	}
}

func isExecutableDriver(name string, node DeclNode) bool {
	if node.ExecutableRole {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(node.Kind), "driver") {
		return true
	}
	if strings.HasSuffix(name, ".main") && (node.UsesIO || node.IsPartial || node.IsUnsafe || len(node.Attributes) > 0) {
		return true
	}
	return false
}

// parseAttrList parses a Lean 4 attribute declaration such as "@[inline, extern \"c_evil\"]",
// "@[scoped implemented_by foo]", or bare "csimp". It strips leading Lean visibility
// modifiers (local, scoped, global), extracts EVERY attribute head token in lowercase,
// and fails closed on malformed or unparseable syntax.
func parseAttrList(raw string) ([]string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if strings.HasPrefix(s, "@[") {
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("unterminated attribute list")
		}
		s = strings.TrimSpace(s[2 : len(s)-1])
		if s == "" {
			return nil, fmt.Errorf("empty attribute list")
		}
	} else {
		if strings.HasPrefix(s, "@") {
			return nil, fmt.Errorf("malformed attribute prefix")
		}
		if strings.Contains(s, "@[") || strings.ContainsAny(s, "[]") {
			return nil, fmt.Errorf("unexpected bracket syntax in attribute")
		}
	}

	segments, err := splitAttrTopLevelCommas(s)
	if err != nil {
		return nil, err
	}

	attrs := make([]string, 0, len(segments))
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return nil, fmt.Errorf("empty entry in attribute list")
		}
		// Strip leading Lean visibility modifiers: local, scoped, global.
		for {
			idx := strings.IndexAny(seg, " \t\r\n")
			if idx < 0 {
				break
			}
			first := strings.ToLower(seg[:idx])
			if first != "local" && first != "scoped" && first != "global" {
				break
			}
			seg = strings.TrimSpace(seg[idx+1:])
			if seg == "" {
				return nil, fmt.Errorf("visibility modifier %q without attribute name", first)
			}
		}
		// Check bare visibility modifier with no attribute name.
		if low := strings.ToLower(seg); low == "local" || low == "scoped" || low == "global" {
			return nil, fmt.Errorf("visibility modifier %q without attribute name", low)
		}
		// Extract attribute head token.
		end := len(seg)
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '(' || c == ')' || c == '[' || c == ']' || c == '"' || c == '=' || c == ',' {
				end = i
				break
			}
		}
		head := strings.ToLower(strings.TrimSpace(seg[:end]))
		if head == "" {
			return nil, fmt.Errorf("missing attribute name in %q", seg)
		}
		for i := 0; i < len(head); i++ {
			c := head[i]
			valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '\'' || c == '-'
			if !valid {
				return nil, fmt.Errorf("invalid character %q in attribute name %q", c, head)
			}
		}
		attrs = append(attrs, head)
	}
	return attrs, nil
}

func splitAttrTopLevelCommas(s string) ([]string, error) {
	var parts []string
	start := 0
	parenDepth := 0
	bracketDepth := 0
	inString := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '(':
			parenDepth++
		case ')':
			parenDepth--
			if parenDepth < 0 {
				return nil, fmt.Errorf("unbalanced ')' in attribute list")
			}
		case '[':
			bracketDepth++
		case ']':
			bracketDepth--
			if bracketDepth < 0 {
				return nil, fmt.Errorf("unbalanced ']' in attribute list")
			}
		case ',':
			if parenDepth == 0 && bracketDepth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	if inString {
		return nil, fmt.Errorf("unterminated string literal in attribute list")
	}
	if parenDepth != 0 {
		return nil, fmt.Errorf("unbalanced '(' in attribute list")
	}
	if bracketDepth != 0 {
		return nil, fmt.Errorf("unbalanced '[' in attribute list")
	}
	parts = append(parts, s[start:])
	return parts, nil
}

func computeSpecManifestDigest(spec AuditSpec) (string, error) {
	sortedImports := append([]string(nil), spec.PinnedImports...)
	sort.Strings(sortedImports)
	sortedTargets := append([]string(nil), spec.TargetTheorems...)
	sort.Strings(sortedTargets)
	payload := struct {
		ProjectID       string   `json:"project_id"`
		StatementID     string   `json:"statement_id"`
		SpecDigest      string   `json:"spec_digest"`
		ChallengeDigest string   `json:"challenge_digest"`
		Toolchain       string   `json:"toolchain_version"`
		Imports         []string `json:"pinned_imports"`
		Targets         []string `json:"target_theorems"`
		ProofEnvDigest  string   `json:"proof_env_digest,omitempty"`
	}{
		ProjectID:       spec.ProjectID,
		StatementID:     spec.StatementID,
		SpecDigest:      spec.SpecDigest,
		ChallengeDigest: spec.ChallengeDigest,
		Toolchain:       spec.ToolchainVersion,
		Imports:         sortedImports,
		Targets:         sortedTargets,
		ProofEnvDigest:  spec.ProofEnvDigest,
	}
	return receipt.SHA256Canonical(payload)
}

func statusForReason(code string) oath.GateStatus {
	switch code {
	case oath.ReasonIncompleteExecution:
		return oath.StatusInconclusive
	case oath.ReasonRequiredCaseFailed, oath.ReasonRequiredCaseMissing:
		return oath.StatusFailed
	default:
		return oath.StatusPolicyViolation
	}
}

func isLowerHex64(s string) bool {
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

func mapKeysSorted(m map[string]bool) []string {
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

func containsString(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

func defaultStr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
