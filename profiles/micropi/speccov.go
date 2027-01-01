package micropi

import (
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// Documented `µPi` spec-oracle comparison scope (docs/SPEC.md §4, R59):
// 30 direct Go comparisons + 5 non-direct Hub Go behavioral fixtures.
const (
	PurposeSpecCovPartial = "spec_cov_partial"
	PurposeSpecCovFull    = "spec_cov_full"

	ExpectedDirectGoFixtureCount     = 30
	ExpectedHubBehavioralFixtureCount = 5

	ReasonRequiredClaimMappingMissing = "required_claim_mapping_missing"
	ReasonRequiredFixtureMissing      = "required_fixture_missing"
)

// StaticSpecIndex is built ONCE from immutable inputs and shared across both
// partial (`spec_cov_partial`) and full (`spec_cov_full` / `SPEC_COV_FULL_SUITE=1`)
// reconciliation runs (R58).
type StaticSpecIndex struct {
	IndexDigest             string   `json:"index_digest"`
	FileCount               int      `json:"file_count"`
	ScanCount               int32    `json:"scan_count"`
	RequiredClaims          []string `json:"required_claims"`
	RequiredDirectFixtures  []string `json:"required_direct_fixtures"`
	RequiredHubFixtures     []string `json:"required_hub_fixtures"`
	RequiredSubtests        []string `json:"required_subtests"`
}

// DynamicCatalog is rebuilt freshly on every run with actual observed outcomes (R58, R59).
type DynamicCatalog struct {
	RunID                string              `json:"run_id"`
	Purpose              string              `json:"purpose"` // PurposeSpecCovPartial or PurposeSpecCovFull
	OuterTestPassed      bool                `json:"outer_test_passed"`
	ObservedSubtests     map[string]bool     `json:"observed_subtests"`            // subtestID -> passed
	ClaimMappings        map[string]string   `json:"claim_mappings"`               // claimID -> subtestID
	MultiClaimMappings   map[string][]string `json:"multi_claim_mappings,omitempty"` // claimID -> []subtestID (P2-07)
	DirectFixtureResults map[string]bool     `json:"direct_fixture_results"`       // fixtureID -> passed
	HubBehavioralResults map[string]bool     `json:"hub_behavioral_results"`       // hubFixtureID -> passed
}

// ReconcileReport captures joint subtest/claim/fixture verification results (R58, R59).
type ReconcileReport struct {
	Purpose                   string   `json:"purpose"`
	Passed                    bool     `json:"passed"`
	DischargesFullSuite       bool     `json:"discharges_full_suite"`
	SharedStaticIndexDigest   string   `json:"shared_static_index_digest"`
	RebuiltDynamicCatalog     bool     `json:"rebuilt_dynamic_catalog"`
	MissingSubtests           []string `json:"missing_subtests,omitempty"`
	MissingClaimMappings      []string `json:"missing_claim_mappings,omitempty"`
	MissingDirectFixtures     []string `json:"missing_direct_fixtures,omitempty"`
	MissingHubFixtures        []string `json:"missing_hub_fixtures,omitempty"`
	ReasonCode                string   `json:"reason_code"`
	Detail                    string   `json:"detail,omitempty"`
}

// SpecCoverageReconciler shares ONE immutable StaticSpecIndex across both partial
// and full reconciliation runs while rebuilding DynamicCatalog freshly each run (R58, R59).
type SpecCoverageReconciler struct {
	staticIndex *StaticSpecIndex
	scanCalls   atomic.Int32
}

// BuildStaticSpecIndex builds the single immutable StaticSpecIndex once,
// deduplicating and trimming entries BEFORE enforcing required counts (P1-16).
func BuildStaticSpecIndex(fileCount int, requiredClaims, requiredSubtests, requiredDirectFixtures, requiredHubFixtures []string) (*StaticSpecIndex, error) {
	if fileCount <= 0 {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("static spec index file_count must be > 0, got %d", fileCount),
			false,
			nil,
		)
	}
	claims := dedupSortedCopy(requiredClaims)
	subtests := dedupSortedCopy(requiredSubtests)
	direct := dedupSortedCopy(requiredDirectFixtures)
	hub := dedupSortedCopy(requiredHubFixtures)

	if len(claims) == 0 {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"static spec index requires at least one non-empty claim",
			false,
			nil,
		)
	}
	if len(subtests) == 0 {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"static spec index requires at least one non-empty subtest",
			false,
			nil,
		)
	}
	if len(direct) != ExpectedDirectGoFixtureCount {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("documented unique direct Go fixture count must be %d, got %d", ExpectedDirectGoFixtureCount, len(direct)),
			false,
			nil,
		)
	}
	if len(hub) != ExpectedHubBehavioralFixtureCount {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("documented unique Hub behavioral fixture count must be %d, got %d", ExpectedHubBehavioralFixtureCount, len(hub)),
			false,
			nil,
		)
	}
	idx := &StaticSpecIndex{
		FileCount:              fileCount,
		ScanCount:              1,
		RequiredClaims:         claims,
		RequiredSubtests:       subtests,
		RequiredDirectFixtures: direct,
		RequiredHubFixtures:    hub,
	}
	digest, err := receipt.SHA256Canonical(idx)
	if err != nil {
		return nil, err
	}
	idx.IndexDigest = digest
	return idx, nil
}

// NewSpecCoverageReconciler creates a reconciler holding ONE shared immutable StaticSpecIndex.
func NewSpecCoverageReconciler(idx *StaticSpecIndex) (*SpecCoverageReconciler, error) {
	if idx == nil || idx.IndexDigest == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "static spec index must be initialized", false, nil)
	}
	r := &SpecCoverageReconciler{
		staticIndex: idx,
	}
	r.scanCalls.Store(idx.ScanCount)
	return r, nil
}

// StaticIndex returns a deep copy of the shared immutable index (P1-16).
func (r *SpecCoverageReconciler) StaticIndex() StaticSpecIndex {
	cp := *r.staticIndex
	if r.staticIndex.RequiredClaims != nil {
		cp.RequiredClaims = append([]string(nil), r.staticIndex.RequiredClaims...)
	}
	if r.staticIndex.RequiredSubtests != nil {
		cp.RequiredSubtests = append([]string(nil), r.staticIndex.RequiredSubtests...)
	}
	if r.staticIndex.RequiredDirectFixtures != nil {
		cp.RequiredDirectFixtures = append([]string(nil), r.staticIndex.RequiredDirectFixtures...)
	}
	if r.staticIndex.RequiredHubFixtures != nil {
		cp.RequiredHubFixtures = append([]string(nil), r.staticIndex.RequiredHubFixtures...)
	}
	return cp
}

// StaticScanCount returns how many times the static index was built (must remain 1 across partial + full!).
func (r *SpecCoverageReconciler) StaticScanCount() int32 {
	return r.scanCalls.Load()
}

// ReconcilePartial evaluates a package-run (`purpose: "spec_cov_partial"`).
// A partial pass NEVER discharges `SPEC_COV_FULL_SUITE=1` full reconciliation (R58).
func (r *SpecCoverageReconciler) ReconcilePartial(catalog DynamicCatalog) (*ReconcileReport, error) {
	if catalog.Purpose != PurposeSpecCovPartial {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, fmt.Sprintf("partial reconcile requires purpose %q, got %q", PurposeSpecCovPartial, catalog.Purpose), false, nil)
	}
	rep := r.evaluate(catalog)
	rep.DischargesFullSuite = false // Partial run NEVER discharges full reconciliation (R58).
	return rep, nil
}

// ReconcileFull evaluates full reconciliation (`purpose: "spec_cov_full"`, `SPEC_COV_FULL_SUITE=1`).
// Partial catalogs cannot discharge full reconciliation (R58).
func (r *SpecCoverageReconciler) ReconcileFull(env map[string]string, catalog DynamicCatalog) (*ReconcileReport, error) {
	if env["SPEC_COV_FULL_SUITE"] != "1" {
		return nil, oath.NewGateError(oath.StatusFailed, oath.ReasonIncompleteExecution, "full reconciliation requires SPEC_COV_FULL_SUITE=1", false, nil)
	}
	if catalog.Purpose != PurposeSpecCovFull {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, fmt.Sprintf("partial/wrong purpose %q cannot discharge SPEC_COV_FULL_SUITE=1 full reconciliation", catalog.Purpose), false, nil)
	}
	rep := r.evaluate(catalog)
	rep.DischargesFullSuite = rep.Passed
	return rep, nil
}

func (r *SpecCoverageReconciler) evaluate(cat DynamicCatalog) *ReconcileReport {
	rep := &ReconcileReport{
		Purpose:                 cat.Purpose,
		SharedStaticIndexDigest: r.staticIndex.IndexDigest,
		RebuiltDynamicCatalog:   strings.TrimSpace(cat.RunID) != "",
		ReasonCode:              oath.ReasonOK,
	}

	// Check observed subtests.
	for _, st := range r.staticIndex.RequiredSubtests {
		if !cat.ObservedSubtests[st] {
			rep.MissingSubtests = append(rep.MissingSubtests, st)
		}
	}

	// Negative condition (1) per R59 Freeze-Review §4:
	// Missing required claim mapping blocks even with green outer Go test!
	// Supports both single (ClaimMappings) and multi-subtest (MultiClaimMappings) mappings (P2-07).
	for _, claim := range r.staticIndex.RequiredClaims {
		var mapped []string
		if single, ok := cat.ClaimMappings[claim]; ok && strings.TrimSpace(single) != "" {
			mapped = append(mapped, strings.TrimSpace(single))
		}
		for _, sub := range cat.MultiClaimMappings[claim] {
			if t := strings.TrimSpace(sub); t != "" {
				mapped = append(mapped, t)
			}
		}
		mapped = dedupSortedCopy(mapped)
		if len(mapped) == 0 {
			rep.MissingClaimMappings = append(rep.MissingClaimMappings, claim)
			continue
		}
		allPassed := true
		for _, sub := range mapped {
			if !cat.ObservedSubtests[sub] {
				allPassed = false
				break
			}
		}
		if !allPassed {
			rep.MissingClaimMappings = append(rep.MissingClaimMappings, claim)
		}
	}

	// Negative condition (2) per R59 Freeze-Review §4:
	// Missing required fixture comparison (30 direct Go comparisons OR 5 non-direct Hub behavioral fixtures)
	// blocks even with green outer Go test!
	for _, fx := range r.staticIndex.RequiredDirectFixtures {
		if !cat.DirectFixtureResults[fx] {
			rep.MissingDirectFixtures = append(rep.MissingDirectFixtures, fx)
		}
	}
	for _, hfx := range r.staticIndex.RequiredHubFixtures {
		if !cat.HubBehavioralResults[hfx] {
			rep.MissingHubFixtures = append(rep.MissingHubFixtures, hfx)
		}
	}

	switch {
	case !cat.OuterTestPassed:
		rep.Passed = false
		rep.ReasonCode = oath.ReasonRequiredCaseFailed
		rep.Detail = "outer Go test did not pass"
	case !rep.RebuiltDynamicCatalog:
		rep.Passed = false
		rep.ReasonCode = oath.ReasonIncompleteExecution
		rep.Detail = "dynamic per-run catalog missing run_id"
	case len(rep.MissingClaimMappings) > 0:
		rep.Passed = false
		rep.ReasonCode = ReasonRequiredClaimMappingMissing
		rep.Detail = fmt.Sprintf("missing required claim mapping(s): %v", rep.MissingClaimMappings)
	case len(rep.MissingDirectFixtures) > 0 || len(rep.MissingHubFixtures) > 0:
		rep.Passed = false
		rep.ReasonCode = ReasonRequiredFixtureMissing
		rep.Detail = fmt.Sprintf("missing fixture comparison(s): direct=%v hub=%v", rep.MissingDirectFixtures, rep.MissingHubFixtures)
	case len(rep.MissingSubtests) > 0:
		rep.Passed = false
		rep.ReasonCode = oath.ReasonRequiredCaseMissing
		rep.Detail = fmt.Sprintf("missing required subtest(s): %v", rep.MissingSubtests)
	default:
		rep.Passed = true
		rep.ReasonCode = oath.ReasonOK
	}
	return rep
}

func dedupSortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}
