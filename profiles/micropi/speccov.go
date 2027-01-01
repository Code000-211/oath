package micropi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const maxStaticSpecTestFileBytes = 16 << 20 // 16 MiB per scanned *_test.go file

// Documented `µPi` spec-oracle comparison scope (docs/SPEC.md §4, R59):
// 35 total fixtures split accurately across three distinct evidence classes:
//   - 30 direct Go comparisons
//   - 4 Hub behavioral fixtures (hub-incident-post-fix, hub-bug-a, hub-bug-b, hub-f5-reporter-blocked)
//   - 1 gate-record-approve runtime persistence fixture (team_gate_record state transition & persistence)
const (
	PurposeSpecCovPartial = "spec_cov_partial"
	PurposeSpecCovFull    = "spec_cov_full"

	ExpectedDirectGoFixtureCount          = 30
	ExpectedHubBehavioralFixtureCount     = 4
	ExpectedGateRecordRuntimeFixtureCount = 1
	ExpectedNonDirectFixtureCount         = ExpectedHubBehavioralFixtureCount + ExpectedGateRecordRuntimeFixtureCount
	ExpectedTotalSpecFixtureCount         = ExpectedDirectGoFixtureCount + ExpectedNonDirectFixtureCount

	ReasonRequiredClaimMappingMissing = "required_claim_mapping_missing"
	ReasonRequiredFixtureMissing      = "required_fixture_missing"
)

// StaticSpecIndex is built ONCE from immutable inputs and shared across both
// partial (`spec_cov_partial`) and full (`spec_cov_full` / `SPEC_COV_FULL_SUITE=1`)
// reconciliation runs (R58).
type StaticSpecIndex struct {
	IndexDigest                string   `json:"index_digest"`
	FileCount                  int      `json:"file_count"`
	FilesScanned               int      `json:"files_scanned"`
	ScannedFilesDigest         string   `json:"scanned_files_digest,omitempty"`
	ScanCount                  int32    `json:"scan_count"`
	RequiredClaims             []string `json:"required_claims"`
	RequiredDirectFixtures     []string `json:"required_direct_fixtures"`
	RequiredHubFixtures        []string `json:"required_hub_fixtures"`
	RequiredGateRecordFixtures []string `json:"required_gate_record_fixtures"`
	RequiredSubtests           []string `json:"required_subtests"`
}

// StaticIndexScanner performs real filesystem traversal and file reads over a
// test tree so ScanCount and FilesRead measure genuine I/O rather than hardcoded
// placeholder counters (R58).
type StaticIndexScanner struct {
	scanCount atomic.Int32
	filesRead atomic.Int64
}

// NewStaticIndexScanner returns a fresh filesystem scanner with zeroed atomic counters.
func NewStaticIndexScanner() *StaticIndexScanner {
	return &StaticIndexScanner{}
}

// ScanCount returns the actual number of completed directory scan passes.
func (s *StaticIndexScanner) ScanCount() int32 {
	return s.scanCount.Load()
}

// FilesRead returns the actual number of `*_test.go` files read from disk across all scans.
func (s *StaticIndexScanner) FilesRead() int64 {
	return s.filesRead.Load()
}

// ScanDir walks rootDir once, rejects symlinks, reads every `*_test.go` file to
// compute a canonical digest of the scanned test files, increments the real
// atomic FilesRead and ScanCount counters, and returns the single immutable
// StaticSpecIndex enforcing the 30 + 4 + 1 fixture taxonomy (R58, R59).
func (s *StaticIndexScanner) ScanDir(
	rootDir string,
	requiredClaims, requiredSubtests, requiredDirectFixtures, requiredHubFixtures, requiredGateRecordFixtures []string,
) (*StaticSpecIndex, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "static spec scan rootDir must be non-empty", false, nil)
	}
	info, err := os.Lstat(rootDir)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat scan root %q: %v", rootDir, err), false, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("scan root %q must be a real non-symlink directory", rootDir), false, nil)
	}

	type fileDigest struct {
		RelPath string `json:"rel_path"`
		SHA256  string `json:"sha256"`
	}
	var entries []fileDigest

	err = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("symlink %q rejected during static spec scan", path), false, nil)
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		if !d.Type().IsRegular() {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("non-regular file %q rejected during static spec scan", path), false, nil)
		}
		f, oErr := os.Open(path)
		if oErr != nil {
			return oErr
		}
		raw, rErr := io.ReadAll(io.LimitReader(f, maxStaticSpecTestFileBytes+1))
		_ = f.Close()
		if rErr != nil {
			return rErr
		}
		if len(raw) > maxStaticSpecTestFileBytes {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("test file %q exceeds %d-byte static scan cap", path, maxStaticSpecTestFileBytes), false, nil)
		}
		s.filesRead.Add(1)
		rel, relErr := filepath.Rel(rootDir, path)
		if relErr != nil {
			rel = path
		}
		h := sha256.Sum256(raw)
		entries = append(entries, fileDigest{
			RelPath: filepath.ToSlash(rel),
			SHA256:  hex.EncodeToString(h[:]),
		})
		return nil
	})
	if err != nil {
		var ge *oath.GateError
		if errors.As(err, &ge) {
			return nil, ge
		}
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("walk static spec dir %q: %v", rootDir, err), false, err)
	}

	if len(entries) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("static spec scan found zero *_test.go files under %q", rootDir), false, nil)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].RelPath < entries[j].RelPath })
	filesDigest, err := receipt.SHA256Canonical(entries)
	if err != nil {
		return nil, err
	}

	scans := s.scanCount.Add(1)
	idx, err := buildStaticSpecIndexInternal(len(entries), len(entries), filesDigest, scans, requiredClaims, requiredSubtests, requiredDirectFixtures, requiredHubFixtures, requiredGateRecordFixtures)
	if err != nil {
		return nil, err
	}
	return idx, nil
}

// DynamicCatalog is rebuilt freshly on every run with actual observed outcomes (R58, R59).
type DynamicCatalog struct {
	RunID                    string              `json:"run_id"`
	Purpose                  string              `json:"purpose"` // PurposeSpecCovPartial or PurposeSpecCovFull
	OuterTestPassed          bool                `json:"outer_test_passed"`
	ObservedSubtests         map[string]bool     `json:"observed_subtests"`               // subtestID -> passed
	ClaimMappings            map[string]string   `json:"claim_mappings"`                  // claimID -> subtestID
	MultiClaimMappings       map[string][]string `json:"multi_claim_mappings,omitempty"`  // claimID -> []subtestID (P2-07)
	DirectFixtureResults     map[string]bool     `json:"direct_fixture_results"`          // 30 direct Go comparisons
	HubBehavioralResults     map[string]bool     `json:"hub_behavioral_results"`          // 4 Hub behavioral fixtures
	GateRecordRuntimeResults map[string]bool     `json:"gate_record_runtime_results"`     // 1 gate-record-approve runtime fixture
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
	MissingGateRecordFixtures []string `json:"missing_gate_record_fixtures,omitempty"`
	ReasonCode                string   `json:"reason_code"`
	Detail                    string   `json:"detail,omitempty"`
}

// SpecCoverageReconciler shares ONE immutable StaticSpecIndex across both partial
// and full reconciliation runs while rebuilding DynamicCatalog freshly each run (R58, R59).
type SpecCoverageReconciler struct {
	staticIndex *StaticSpecIndex
	scanner     *StaticIndexScanner
	scanCalls   atomic.Int32
}

// BuildStaticSpecIndex builds the single immutable StaticSpecIndex once,
// deduplicating and trimming entries BEFORE enforcing the exact 30 direct +
// 4 Hub behavioral + 1 gate-record-approve runtime fixture counts (P1-16, R59).
func BuildStaticSpecIndex(
	fileCount int,
	requiredClaims, requiredSubtests, requiredDirectFixtures, requiredHubFixtures, requiredGateRecordFixtures []string,
) (*StaticSpecIndex, error) {
	return buildStaticSpecIndexInternal(fileCount, fileCount, "", 1, requiredClaims, requiredSubtests, requiredDirectFixtures, requiredHubFixtures, requiredGateRecordFixtures)
}

func buildStaticSpecIndexInternal(
	fileCount, filesScanned int,
	scannedFilesDigest string,
	scanCount int32,
	requiredClaims, requiredSubtests, requiredDirectFixtures, requiredHubFixtures, requiredGateRecordFixtures []string,
) (*StaticSpecIndex, error) {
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
	gateRec := dedupSortedCopy(requiredGateRecordFixtures)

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
	if len(gateRec) != ExpectedGateRecordRuntimeFixtureCount {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("documented unique gate-record runtime fixture count must be %d, got %d", ExpectedGateRecordRuntimeFixtureCount, len(gateRec)),
			false,
			nil,
		)
	}
	// Ensure no fixture ID is double-counted across the three disjoint buckets (30 + 4 + 1 = 35).
	allFixtures := make(map[string]bool, ExpectedTotalSpecFixtureCount)
	for _, f := range direct {
		allFixtures[f] = true
	}
	for _, f := range hub {
		if allFixtures[f] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("fixture %q duplicated across direct and Hub buckets", f), false, nil)
		}
		allFixtures[f] = true
	}
	for _, f := range gateRec {
		if allFixtures[f] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("fixture %q duplicated across gate-record and other fixture buckets", f), false, nil)
		}
		allFixtures[f] = true
	}

	idx := &StaticSpecIndex{
		FileCount:                  fileCount,
		FilesScanned:               filesScanned,
		ScannedFilesDigest:         scannedFilesDigest,
		ScanCount:                  scanCount,
		RequiredClaims:             claims,
		RequiredSubtests:           subtests,
		RequiredDirectFixtures:     direct,
		RequiredHubFixtures:        hub,
		RequiredGateRecordFixtures: gateRec,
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
	return NewSpecCoverageReconcilerWithScanner(idx, nil)
}

// NewSpecCoverageReconcilerWithScanner creates a reconciler backed by a real StaticIndexScanner
// so StaticScanCount reports the scanner's live atomic scan counter (R58).
func NewSpecCoverageReconcilerWithScanner(idx *StaticSpecIndex, scanner *StaticIndexScanner) (*SpecCoverageReconciler, error) {
	if idx == nil || idx.IndexDigest == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "static spec index must be initialized", false, nil)
	}
	r := &SpecCoverageReconciler{
		staticIndex: idx,
		scanner:     scanner,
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
	if r.staticIndex.RequiredGateRecordFixtures != nil {
		cp.RequiredGateRecordFixtures = append([]string(nil), r.staticIndex.RequiredGateRecordFixtures...)
	}
	return cp
}

// StaticScanCount returns how many times the static index was built/scanned (must remain 1 across partial + full!).
func (r *SpecCoverageReconciler) StaticScanCount() int32 {
	if r.scanner != nil {
		return r.scanner.ScanCount()
	}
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
	// Missing required fixture comparison across ANY of the three documented buckets
	// (30 direct Go comparisons, 4 Hub behavioral fixtures, 1 gate-record-approve runtime fixture)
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
	for _, gfx := range r.staticIndex.RequiredGateRecordFixtures {
		if !cat.GateRecordRuntimeResults[gfx] {
			rep.MissingGateRecordFixtures = append(rep.MissingGateRecordFixtures, gfx)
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
	case len(rep.MissingDirectFixtures) > 0 || len(rep.MissingHubFixtures) > 0 || len(rep.MissingGateRecordFixtures) > 0:
		rep.Passed = false
		rep.ReasonCode = ReasonRequiredFixtureMissing
		rep.Detail = fmt.Sprintf("missing fixture comparison(s): direct=%v hub=%v gate_record=%v", rep.MissingDirectFixtures, rep.MissingHubFixtures, rep.MissingGateRecordFixtures)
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
