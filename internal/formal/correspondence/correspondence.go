// Package correspondence implements R30 model-to-implementation correspondence
// verification and release binary attestations (release.yml).
//
// Model theorems are strictly scoped to the model and NEVER approve an
// implementation whose corresponding formal_fixtures or differential fixtures
// are missing or failed, or whose build tags / config flags diverge.
// For release binary attestations, BOTH the checked-out Git release tag commit
// AND the embedded GITHUB_SHA AND exact build tags must match.
package correspondence

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/Code000-211/oath/pkg/oath"
)

// DefaultAllowedWorkflowPaths lists the default approved protected release workflow paths (R30).
var DefaultAllowedWorkflowPaths = []string{
	".github/workflows/release.yml",
}

// AllowedFixtureKinds defines the strict allowlist of correspondence fixture kinds.
var AllowedFixtureKinds = map[string]bool{
	"formal_fixtures":       true,
	"differential_fixtures": true,
}

// FixtureResult captures one formal or differential fixture execution outcome.
type FixtureResult struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // "formal_fixtures" or "differential_fixtures"
	Executed bool   `json:"executed"`
	Passed   bool   `json:"passed"`
	Reason   string `json:"reason,omitempty"`
}

// ModelTheoremRef references a verified model theorem and the exact scope,
// build tags, and config flags under which it holds.
type ModelTheoremRef struct {
	TheoremID     string            `json:"theorem_id"`
	Scope         string            `json:"scope"` // must be "model"
	Passed        bool              `json:"passed"`
	BuildTags     []string          `json:"build_tags,omitempty"`
	ConfigFlags   map[string]string `json:"config_flags,omitempty"`
	OutcomeDigest string            `json:"outcome_digest"`
	FixtureIDs    []string          `json:"fixture_ids,omitempty"`
}

// ReleaseAttestation binds a shipped release binary (e.g. from release.yml)
// to its checked-out Git tag commit, embedded GITHUB_SHA, and exact build tags.
type ReleaseAttestation struct {
	Required     bool     `json:"required"`
	TagName      string   `json:"tag_name"`
	TagCommitOID string   `json:"tag_commit_oid"`
	EmbeddedSHA  string   `json:"embedded_sha"` // GITHUB_SHA embedded in binary
	BuildTags    []string `json:"build_tags,omitempty"`
	BinaryDigest string   `json:"binary_digest"`
	WorkflowPath string   `json:"workflow_path,omitempty"`
}

// CorrespondenceRequest supplies all model, fixture, flag, and optional release
// attestation inputs for VerifyCorrespondence (R30).
type CorrespondenceRequest struct {
	CandidateCommit           string              `json:"candidate_commit"`
	ModelTheorems             []ModelTheoremRef   `json:"model_theorems"`
	Fixtures                  []FixtureResult     `json:"fixtures"`
	RequiredFixtureIDs        []string            `json:"required_fixture_ids,omitempty"`
	AllowedWorkflowPaths      []string            `json:"allowed_workflow_paths,omitempty"`
	ImplementationBuildTags   []string            `json:"implementation_build_tags,omitempty"`
	ImplementationConfigFlags map[string]string   `json:"implementation_config_flags,omitempty"`
	Release                   *ReleaseAttestation `json:"release,omitempty"`
}

// CorrespondenceResult reports the scoped verification decision.
// ModelScopeOnly is always true: model theorems prove the model only.
type CorrespondenceResult struct {
	Passed                    bool     `json:"passed"`
	ModelScopeOnly            bool     `json:"model_scope_only"`
	ApprovedForImplementation bool     `json:"approved_for_implementation"`
	ReasonCode                string   `json:"reason_code"`
	FailedFixtures            []string `json:"failed_fixtures,omitempty"`
	MissingFixtures           []string `json:"missing_fixtures,omitempty"`
	FlagMismatches            []string `json:"flag_mismatches,omitempty"`
	ReleaseMismatches         []string `json:"release_mismatches,omitempty"`
	Errors                    []string `json:"errors,omitempty"`
}

// VerifyCorrespondence enforces R30 correspondence and release binary checks:
//   - Model theorems stay strictly scoped to "model" and never approve an
//     implementation alone.
//   - Every formal_fixtures / differential_fixtures result (and every declared
//     RequiredFixtureID) must be executed and passing.
//   - Build tags and config flags must match exactly between every model
//     theorem scope and the shipped implementation.
//   - When Release is supplied, tag commit OID, embedded GITHUB_SHA, and build
//     tags must all match CandidateCommit and ImplementationBuildTags.
func VerifyCorrespondence(req CorrespondenceRequest) (*CorrespondenceResult, error) {
	res := &CorrespondenceResult{
		ModelScopeOnly: true,
		ReasonCode:     oath.ReasonOK,
	}

	if !isCommitOID(req.CandidateCommit) {
		msg := fmt.Sprintf("invalid candidate_commit %q", req.CandidateCommit)
		res.ReasonCode = oath.ReasonInvalidSignatureOrSchema
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, nil)
	}

	if len(req.ModelTheorems) == 0 {
		msg := "at least one model theorem reference is required"
		res.ReasonCode = oath.ReasonRequiredCaseMissing
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseMissing, msg, false, nil)
	}

	implTags := normalizeTags(req.ImplementationBuildTags)
	implFlags := normalizeFlags(req.ImplementationConfigFlags)

	// 1. Validate model theorems (strictly model-scoped) and check flag/tag parity.
	hasFailedTheorem := false
	for _, thm := range req.ModelTheorems {
		if strings.TrimSpace(thm.TheoremID) == "" {
			res.Errors = append(res.Errors, "model theorem missing theorem_id")
			continue
		}
		if strings.ToLower(strings.TrimSpace(thm.Scope)) != "model" {
			res.Errors = append(res.Errors, fmt.Sprintf("theorem %q scope %q rejected (must be strictly \"model\")", thm.TheoremID, thm.Scope))
		}
		if !thm.Passed {
			hasFailedTheorem = true
			res.Errors = append(res.Errors, fmt.Sprintf("model theorem %q did not pass", thm.TheoremID))
		}
		if !isLowerHex64(thm.OutcomeDigest) {
			res.Errors = append(res.Errors, fmt.Sprintf("model theorem %q missing valid 64-hex outcome_digest", thm.TheoremID))
		}

		modelTags := normalizeTags(thm.BuildTags)
		if !equalStringSlices(modelTags, implTags) {
			msg := fmt.Sprintf("theorem %q build_tags %v != implementation build_tags %v", thm.TheoremID, modelTags, implTags)
			res.FlagMismatches = append(res.FlagMismatches, msg)
			res.Errors = append(res.Errors, msg)
		}

		modelFlags := normalizeFlags(thm.ConfigFlags)
		if diffs := diffFlags(modelFlags, implFlags); len(diffs) > 0 {
			for _, d := range diffs {
				msg := fmt.Sprintf("theorem %q config_flag mismatch: %s", thm.TheoremID, d)
				res.FlagMismatches = append(res.FlagMismatches, msg)
				res.Errors = append(res.Errors, msg)
			}
		}
	}

	// 2. Validate fixtures (a passing model theorem NEVER discharges missing or failed fixtures).
	if len(req.Fixtures) == 0 {
		msg := "missing implementation fixtures: model theorem alone cannot approve implementation"
		res.MissingFixtures = append(res.MissingFixtures, "<none_provided>")
		res.Errors = append(res.Errors, msg)
	}
	seenFixtures := make(map[string]FixtureResult, len(req.Fixtures))
	for _, fx := range req.Fixtures {
		id := strings.TrimSpace(fx.ID)
		if id == "" {
			res.Errors = append(res.Errors, "fixture missing id")
			continue
		}
		if !AllowedFixtureKinds[strings.ToLower(strings.TrimSpace(fx.Kind))] {
			res.Errors = append(res.Errors, fmt.Sprintf("fixture %q has unsupported kind %q", id, fx.Kind))
			continue
		}
		if _, dup := seenFixtures[id]; dup {
			res.Errors = append(res.Errors, fmt.Sprintf("duplicate fixture id %q", id))
			continue
		}
		seenFixtures[id] = fx
		if !fx.Executed {
			res.MissingFixtures = append(res.MissingFixtures, id)
			res.Errors = append(res.Errors, fmt.Sprintf("fixture %q was not executed", id))
			continue
		}
		if !fx.Passed {
			res.FailedFixtures = append(res.FailedFixtures, id)
			res.Errors = append(res.Errors, fmt.Sprintf("fixture %q failed: %s", id, fx.Reason))
		}
	}
	for _, reqID := range req.RequiredFixtureIDs {
		reqID = strings.TrimSpace(reqID)
		if reqID == "" {
			res.Errors = append(res.Errors, "empty entry in required_fixture_ids")
			continue
		}
		fx, ok := seenFixtures[reqID]
		if !ok || !fx.Executed {
			if !containsString(res.MissingFixtures, reqID) {
				res.MissingFixtures = append(res.MissingFixtures, reqID)
				res.Errors = append(res.Errors, fmt.Sprintf("required fixture %q missing or not executed", reqID))
			}
		}
	}

	// Enforce explicit theorem-to-fixture bindings (P1-12):
	//   - When multiple theorems are present, every theorem must declare explicit FixtureIDs.
	//   - When a single theorem has no explicit FixtureIDs, RequiredFixtureIDs must be non-empty.
	allHaveExplicitBindings := true
	for _, thm := range req.ModelTheorems {
		if len(thm.FixtureIDs) == 0 {
			allHaveExplicitBindings = false
			if len(req.ModelTheorems) > 1 {
				msg := fmt.Sprintf("theorem %q missing explicit fixture_ids binding (required when multiple theorems are verified)", thm.TheoremID)
				res.MissingFixtures = append(res.MissingFixtures, thm.TheoremID+":<unbound>")
				res.Errors = append(res.Errors, msg)
			}
			continue
		}
		for _, fxID := range thm.FixtureIDs {
			fxID = strings.TrimSpace(fxID)
			if fxID == "" {
				res.Errors = append(res.Errors, fmt.Sprintf("theorem %q has empty fixture_id binding", thm.TheoremID))
				continue
			}
			fx, ok := seenFixtures[fxID]
			if !ok || !fx.Executed {
				if !containsString(res.MissingFixtures, fxID) {
					res.MissingFixtures = append(res.MissingFixtures, fxID)
				}
				res.Errors = append(res.Errors, fmt.Sprintf("theorem %q bound fixture %q missing or not executed", thm.TheoremID, fxID))
			} else if !fx.Passed {
				if !containsString(res.FailedFixtures, fxID) {
					res.FailedFixtures = append(res.FailedFixtures, fxID)
				}
			}
		}
	}
	if !allHaveExplicitBindings && len(req.ModelTheorems) == 1 {
		hasNonEmptyReq := false
		for _, r := range req.RequiredFixtureIDs {
			if strings.TrimSpace(r) != "" {
				hasNonEmptyReq = true
				break
			}
		}
		if !hasNonEmptyReq {
			msg := "missing required_fixture_ids or explicit theorem fixture_ids binding"
			res.MissingFixtures = append(res.MissingFixtures, "<unbound_required_fixtures>")
			res.Errors = append(res.Errors, msg)
		}
	}

	// 3. Validate release binary attestation (release.yml: tag commit, embedded GITHUB_SHA, build tags, workflow path).
	if req.Release != nil && releaseHasContent(req.Release) {
		rel := req.Release
		allowedWorkflows := normalizeTags(req.AllowedWorkflowPaths)
		if len(allowedWorkflows) == 0 {
			allowedWorkflows = DefaultAllowedWorkflowPaths
		}
		if err := validateWorkflowPath(rel.WorkflowPath, allowedWorkflows); err != nil {
			msg := err.Error()
			res.ReleaseMismatches = append(res.ReleaseMismatches, msg)
			res.Errors = append(res.Errors, msg)
		}
		if strings.TrimSpace(rel.TagName) == "" {
			msg := "release attestation missing tag_name"
			res.ReleaseMismatches = append(res.ReleaseMismatches, msg)
			res.Errors = append(res.Errors, msg)
		}
		if !isCommitOID(rel.TagCommitOID) || rel.TagCommitOID != req.CandidateCommit {
			msg := fmt.Sprintf("release tag commit %q does not match candidate_commit %q", rel.TagCommitOID, req.CandidateCommit)
			res.ReleaseMismatches = append(res.ReleaseMismatches, msg)
			res.Errors = append(res.Errors, msg)
		}
		if !isCommitOID(rel.EmbeddedSHA) || rel.EmbeddedSHA != req.CandidateCommit {
			msg := fmt.Sprintf("release embedded GITHUB_SHA %q does not match candidate_commit %q", rel.EmbeddedSHA, req.CandidateCommit)
			res.ReleaseMismatches = append(res.ReleaseMismatches, msg)
			res.Errors = append(res.Errors, msg)
		}
		relTags := normalizeTags(rel.BuildTags)
		if !equalStringSlices(relTags, implTags) {
			msg := fmt.Sprintf("release build_tags %v != implementation build_tags %v", relTags, implTags)
			res.ReleaseMismatches = append(res.ReleaseMismatches, msg)
			res.Errors = append(res.Errors, msg)
		}
		if !isLowerHex64(rel.BinaryDigest) {
			msg := "release attestation missing valid 64-hex binary_digest"
			res.ReleaseMismatches = append(res.ReleaseMismatches, msg)
			res.Errors = append(res.Errors, msg)
		}
	}

	sort.Strings(res.FailedFixtures)
	sort.Strings(res.MissingFixtures)

	if len(res.Errors) > 0 {
		status := oath.StatusPolicyViolation
		reason := oath.ReasonPolicyViolation
		switch {
		case len(res.FailedFixtures) > 0 || hasFailedTheorem:
			status = oath.StatusFailed
			reason = oath.ReasonRequiredCaseFailed
		case len(res.MissingFixtures) > 0:
			status = oath.StatusFailed
			reason = oath.ReasonRequiredCaseMissing
		case len(res.FlagMismatches) > 0 || len(res.ReleaseMismatches) > 0:
			status = oath.StatusPolicyViolation
			reason = oath.ReasonPolicyViolation
		}
		res.Passed = false
		res.ApprovedForImplementation = false
		res.ReasonCode = reason
		return res, oath.NewGateError(status, reason, strings.Join(res.Errors, "; "), false, nil)
	}

	res.Passed = true
	res.ApprovedForImplementation = true
	res.ReasonCode = oath.ReasonOK
	return res, nil
}

func validateWorkflowPath(raw string, allowed []string) error {
	wf := strings.TrimSpace(raw)
	if wf == "" {
		return fmt.Errorf("release attestation missing workflow_path (expected one of %v)", allowed)
	}
	if strings.Contains(wf, `\`) || strings.HasPrefix(wf, "/") || strings.Contains(wf, "..") || path.Clean(wf) != wf {
		return fmt.Errorf("release workflow_path %q is not a clean relative path", raw)
	}
	for _, okPath := range allowed {
		if wf == okPath {
			return nil
		}
	}
	return fmt.Errorf("release workflow_path %q is not in approved protected workflow allowlist %v", wf, allowed)
}

func releaseHasContent(rel *ReleaseAttestation) bool {
	return rel.Required ||
		rel.TagName != "" ||
		rel.TagCommitOID != "" ||
		rel.EmbeddedSHA != "" ||
		len(rel.BuildTags) > 0 ||
		rel.BinaryDigest != "" ||
		rel.WorkflowPath != ""
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	m := make(map[string]bool, len(tags))
	for _, t := range tags {
		if norm := strings.TrimSpace(t); norm != "" {
			m[norm] = true
		}
	}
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

func normalizeFlags(flags map[string]string) map[string]string {
	if len(flags) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(flags))
	for k, v := range flags {
		if nk := strings.TrimSpace(k); nk != "" {
			out[nk] = strings.TrimSpace(v)
		}
	}
	return out
}

func diffFlags(modelFlags, implFlags map[string]string) []string {
	keys := make(map[string]bool, len(modelFlags)+len(implFlags))
	for k := range modelFlags {
		keys[k] = true
	}
	for k := range implFlags {
		keys[k] = true
	}
	sortedKeys := make([]string, 0, len(keys))
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)
	var diffs []string
	for _, k := range sortedKeys {
		mv, mok := modelFlags[k]
		iv, iok := implFlags[k]
		switch {
		case mok && !iok:
			diffs = append(diffs, fmt.Sprintf("flag %q=%q present in model but missing in implementation", k, mv))
		case !mok && iok:
			diffs = append(diffs, fmt.Sprintf("flag %q=%q present in implementation but absent in model", k, iv))
		case mv != iv:
			diffs = append(diffs, fmt.Sprintf("flag %q model=%q vs implementation=%q", k, mv, iv))
		}
	}
	return diffs
}

func equalStringSlices(a, b []string) bool {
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

func containsString(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

func isCommitOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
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
