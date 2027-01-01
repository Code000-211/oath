package policy

import (
	"encoding/base64"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

var _ oath.PolicyEngine = (*Engine)(nil)

var (
	defaultSpecPrefixes = []string{
		".oath/spec-chain",
		".oath/policy.json",
		".oath/allowed_signers",
		".oath/revocations",
	}
	defaultEvidencePrefixes = []string{
		".oath/evidence",
		".oath/receipts",
		".oath/audit",
	}
	prohibitedBasenames = map[string]bool{
		"conftest.py":      true,
		"sitecustomize.py": true,
		"usercustomize.py": true,
		"build.rs":         true,
	}
	controlBasenames = map[string]bool{
		"go.mod":               true,
		"go.sum":               true,
		"go.work":              true,
		"go.work.sum":          true,
		".go-version":          true,
		"cargo.toml":           true,
		"cargo.lock":           true,
		"pyproject.toml":       true,
		"package.json":         true,
		"makefile":             true,
		"makefile.am":          true,
		"makefile.in":          true,
		"gnumakefile":          true,
		"cmakelists.txt":       true,
		"cmakepresets.json":    true,
		"cmakeuserpresets.json": true,
		"lean-toolchain":       true,
		".gitattributes":       true,
		".gitignore":           true,
		".gitmodules":          true,
		"vitest.e2e.config.ts": true,
	}
)

// Engine implements oath.PolicyEngine with zero external dependencies.
type Engine struct{}

// NewEngine constructs a PolicyEngine implementation.
func NewEngine() *Engine {
	return &Engine{}
}

// ParsePolicy strictly parses `.oath/policy.json`, rejecting duplicate keys,
// case-variant key collisions, unknown fields, and invalid/missing required fields,
// then computes its RFC 8785 canonical digest (P0-02, P1-15).
func (e *Engine) ParsePolicy(raw []byte) (*oath.Policy, error) {
	var pol oath.Policy
	if err := receipt.DecodeStrictJSON(raw, &pol); err != nil {
		return nil, err
	}
	if err := validatePolicy(&pol); err != nil {
		return nil, err
	}
	dup := pol
	dup.Digest = ""
	digest, err := receipt.SHA256Canonical(dup)
	if err != nil {
		return nil, fmt.Errorf("policy: compute canonical digest: %w", err)
	}
	pol.Digest = digest
	return &pol, nil
}

func validatePolicy(pol *oath.Policy) error {
	if pol.SchemaVersion != oath.SchemaVersionPolicy {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("schema_version must be %q, got %q", oath.SchemaVersionPolicy, pol.SchemaVersion), false, nil)
	}
	if strings.TrimSpace(pol.ProjectID) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"project_id is required", false, nil)
	}
	if strings.TrimSpace(pol.TargetRef) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"target_ref is required", false, nil)
	}
	switch pol.Mode {
	case oath.ModeLocal, oath.ModeObserve, oath.ModeEnforced, oath.ModeDedicated:
	default:
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("invalid mode %q", pol.Mode), false, nil)
	}
	if strings.TrimSpace(pol.Salt) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"salt is required", false, nil)
	}
	if strings.TrimSpace(pol.DefaultProfile) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"default_profile is required", false, nil)
	}
	if pol.Mode != oath.ModeLocal {
		if len(pol.RequiredProfiles) == 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				"required_profiles must be non-empty for non-local mode", false, nil)
		}
		if len(pol.RequiredVerifiers) == 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				"required_verifiers must be non-empty for non-local mode", false, nil)
		}
	}
	if pol.HardFloors.OracleIndependence != "" {
		if !isValidOracleIndependence(pol.HardFloors.OracleIndependence) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("unknown hard_floors.oracle_independence %q", pol.HardFloors.OracleIndependence), false, nil)
		}
	}
	if pol.DefaultNewCaseFloor.OracleIndependence != "" {
		if !isValidOracleIndependence(pol.DefaultNewCaseFloor.OracleIndependence) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("unknown default_new_case_floor.oracle_independence %q", pol.DefaultNewCaseFloor.OracleIndependence), false, nil)
		}
	}
	for _, p := range append(append([]string{}, pol.SpecRootPrefixes...), pol.EvidencePrefixes...) {
		norm := normalizePrefix(p)
		if norm == "" || isAmbiguousOrEscapingPath(norm) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonZoneAmbiguous,
				fmt.Sprintf("invalid zone prefix %q", p), false, nil)
		}
	}
	return nil
}

func normalizePrefix(p string) string {
	return strings.TrimSuffix(p, "/")
}

func matchesZonePrefix(foldedPath, prefix string) bool {
	fp := canonicalFoldKey(normalizePrefix(prefix))
	if fp == "" {
		return false
	}
	return foldedPath == fp || strings.HasPrefix(foldedPath, fp+"/")
}

// ClassifyZone maps relPath to spec_root, evidence, code_root, or ambiguous.
func (e *Engine) ClassifyZone(pol *oath.Policy, relPath string) oath.Zone {
	if isAmbiguousOrEscapingPath(relPath) {
		return oath.ZoneAmbiguous
	}
	specPrefixes := defaultSpecPrefixes
	evidencePrefixes := defaultEvidencePrefixes
	if pol != nil {
		if len(pol.SpecRootPrefixes) > 0 {
			specPrefixes = pol.SpecRootPrefixes
		}
		if len(pol.EvidencePrefixes) > 0 {
			evidencePrefixes = pol.EvidencePrefixes
		}
	}
	folded := canonicalFoldKey(relPath)
	inSpec := false
	for _, p := range specPrefixes {
		if matchesZonePrefix(folded, p) {
			inSpec = true
			break
		}
	}
	inEvidence := false
	for _, p := range evidencePrefixes {
		if matchesZonePrefix(folded, p) {
			inEvidence = true
			break
		}
	}
	if inSpec && inEvidence {
		return oath.ZoneAmbiguous
	}
	if inSpec {
		return oath.ZoneSpecRoot
	}
	if inEvidence {
		return oath.ZoneEvidence
	}
	return oath.ZoneCodeRoot
}

func isProhibitedControl(relPath string) bool {
	folded := canonicalFoldKey(relPath)
	base := path.Base(folded)
	if prohibitedBasenames[base] {
		return true
	}
	if strings.HasSuffix(base, ".pth") {
		return true
	}
	// Tool shims or mutations under .git/
	if folded == ".git" || strings.HasPrefix(folded, ".git/") || strings.Contains(folded, "/.git/") || strings.HasSuffix(folded, "/.git") {
		return true
	}
	return false
}

func isSpecChainPath(pol *oath.Policy, folded string) bool {
	// Policy, signers, and revocations are ALWAYS control paths even though they sit in spec_root.
	if folded == ".oath/policy.json" || folded == ".oath/allowed_signers" || folded == ".oath/revocations" {
		return false
	}
	if matchesZonePrefix(folded, ".oath/spec-chain") {
		return true
	}
	if pol != nil {
		for _, p := range pol.SpecRootPrefixes {
			fp := canonicalFoldKey(normalizePrefix(p))
			if fp == ".oath/policy.json" || fp == ".oath/allowed_signers" || fp == ".oath/revocations" || fp == ".oath" {
				continue
			}
			if matchesZonePrefix(folded, p) {
				return true
			}
		}
	}
	return false
}

func isControlPath(pol *oath.Policy, relPath string) bool {
	folded := canonicalFoldKey(relPath)
	base := path.Base(folded)
	if controlBasenames[base] {
		return true
	}
	if strings.HasSuffix(base, ".cmake") || strings.HasSuffix(base, ".mk") {
		return true
	}
	if strings.HasPrefix(base, "ctest") {
		return true
	}
	if strings.HasPrefix(base, "lakefile.") {
		return true
	}
	if folded == ".cargo/config" || folded == ".cargo/config.toml" ||
		strings.HasSuffix(folded, "/.cargo/config") || strings.HasSuffix(folded, "/.cargo/config.toml") {
		return true
	}
	// Routine spec-chain files under .oath/spec-chain/* (and configured non-control spec prefixes)
	// are governed by spec_root handoff approval, NOT control waivers (R04, P1-01).
	if !isSpecChainPath(pol, folded) {
		for _, seg := range strings.Split(folded, "/") {
			if strings.HasPrefix(seg, ".oath") {
				return true
			}
		}
	}
	if strings.HasPrefix(folded, ".github/workflows/") ||
		strings.HasPrefix(folded, ".github/actions/") ||
		strings.HasPrefix(folded, ".forgejo/workflows/") ||
		strings.HasPrefix(folded, ".gitea/workflows/") {
		return true
	}
	if pol != nil {
		for _, pat := range pol.ControlPatterns {
			fp := canonicalFoldKey(pat)
			if matchControlPattern(fp, folded, base) {
				return true
			}
		}
	}
	return false
}

func matchControlPattern(pattern, foldedPath, foldedBase string) bool {
	if pattern == "" {
		return false
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		if foldedPath == prefix || strings.HasPrefix(foldedPath, prefix+"/") {
			return true
		}
	}
	if strings.HasPrefix(pattern, "**/") {
		sub := strings.TrimPrefix(pattern, "**/")
		if matched, _ := path.Match(sub, foldedBase); matched {
			return true
		}
		if matched, _ := path.Match(sub, foldedPath); matched {
			return true
		}
	}
	if strings.ContainsRune(pattern, '/') {
		matched, _ := path.Match(pattern, foldedPath)
		return matched
	}
	if matched, _ := path.Match(pattern, foldedBase); matched {
		return true
	}
	matched, _ := path.Match(pattern, foldedPath)
	return matched
}

// ClassifyDiff performs non-cancellable pre-flight classification over B -> T (R26, R27, R52).
func (e *Engine) ClassifyDiff(pol *oath.Policy, diff []oath.GitDiffEntry, manifest *oath.SourceManifest) (*oath.DiffClassificationResult, error) {
	sortedDiff := make([]oath.GitDiffEntry, len(diff))
	copy(sortedDiff, diff)
	sort.Slice(sortedDiff, func(i, j int) bool {
		if sortedDiff[i].NewPath != sortedDiff[j].NewPath {
			return sortedDiff[i].NewPath < sortedDiff[j].NewPath
		}
		if sortedDiff[i].OldPath != sortedDiff[j].OldPath {
			return sortedDiff[i].OldPath < sortedDiff[j].OldPath
		}
		return sortedDiff[i].Status < sortedDiff[j].Status
	})
	diffDigest, err := receipt.SHA256Canonical(sortedDiff)
	if err != nil {
		return nil, fmt.Errorf("policy: compute diff digest: %w", err)
	}

	res := &oath.DiffClassificationResult{
		Class:      oath.ChangeClassOrdinary,
		DiffDigest: diffDigest,
	}

	zoneSet := make(map[oath.Zone]bool)
	specSet := make(map[string]bool)
	controlSet := make(map[string]bool)
	collisionSet := make(map[string]bool)
	escapeSet := make(map[string]bool)

	allowSubmodules := pol != nil && pol.AllowSubmodules
	allowLFS := pol != nil && pol.AllowLFS

	// Track collision keys and existing symlink paths from manifest and active diff.
	foldedPaths := make(map[string]string)
	dirSet := make(map[string]bool)
	leafSet := make(map[string]bool)
	manifestSymlinks := make(map[string]bool)
	diffSymlinks := make(map[string]string)

	for _, d := range sortedDiff {
		if d.Status != "D" && d.NewMode == "120000" && d.NewPath != "" && !isAmbiguousOrEscapingPath(d.NewPath) {
			diffSymlinks[canonicalFoldKey(d.NewPath)] = d.SymlinkTarget
		}
	}

	recordPathCollision := func(p string) {
		key := canonicalFoldKey(p)
		if prev, ok := foldedPaths[key]; ok && prev != p {
			pair := prev + " <-> " + p
			if prev > p {
				pair = p + " <-> " + prev
			}
			if !collisionSet[pair] {
				collisionSet[pair] = true
				res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
					Path:       p,
				})
			}
		} else {
			foldedPaths[key] = p
		}
		leafSet[p] = true
		parts := strings.Split(p, "/")
		for i := 1; i < len(parts); i++ {
			parent := strings.Join(parts[:i], "/")
			dirSet[parent] = true
			pkey := canonicalFoldKey(parent)
			if prev, ok := foldedPaths[pkey]; ok && prev != parent {
				pair := prev + " <-> " + parent
				if prev > parent {
					pair = parent + " <-> " + prev
				}
				if !collisionSet[pair] {
					collisionSet[pair] = true
					res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
						ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
						Path:       parent,
					})
				}
			} else {
				foldedPaths[pkey] = parent
			}
		}
	}

	if manifest != nil {
		for _, ent := range manifest.Entries {
			rawBytes, decErr := base64.StdEncoding.DecodeString(ent.PathBase64)
			if decErr != nil {
				res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonInvalidSignatureOrSchema,
					Path:       ent.PathBase64,
				})
				continue
			}
			p := string(rawBytes)
			if isAmbiguousOrEscapingPath(p) {
				if !escapeSet[p] {
					escapeSet[p] = true
					res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
						ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
						Path:       p,
					})
				}
				continue
			}
			if ent.GitMode == "160000" && !allowSubmodules {
				res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonProhibitedControlMutation,
					Path:       p,
				})
			}
			if ent.LFSPointer && !allowLFS {
				res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonPolicyViolation,
					Path:       p,
				})
			}
			if ent.GitMode == "120000" {
				manifestSymlinks[canonicalFoldKey(p)] = true
			}
			recordPathCollision(p)
		}
	}

	inspectPath := func(p string, status string) {
		if p == "" {
			return
		}
		if isAmbiguousOrEscapingPath(p) {
			zoneSet[oath.ZoneAmbiguous] = true
			if !escapeSet[p] {
				escapeSet[p] = true
				res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
					Path:       p,
				})
			}
			return
		}
		z := e.ClassifyZone(pol, p)
		zoneSet[z] = true
		if z == oath.ZoneAmbiguous {
			res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonZoneAmbiguous,
				Path:       p,
			})
			return
		}
		if isProhibitedControl(p) {
			res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonProhibitedControlMutation,
				Path:       p,
			})
		}
		if z == oath.ZoneSpecRoot {
			if !specSet[p] {
				specSet[p] = true
				res.ReviewReasons = append(res.ReviewReasons, oath.OpenDecision{
					ID:         "spec:" + p,
					Kind:       "meaning",
					Summary:    "spec_root path modified (" + status + ")",
					Scope:      p,
					ReasonCode: oath.ReasonSpecUnapprovedEdit,
				})
			}
		} else if z == oath.ZoneEvidence {
			if !controlSet[p] {
				controlSet[p] = true
				res.ReviewReasons = append(res.ReviewReasons, oath.OpenDecision{
					ID:         "evidence:" + p,
					Kind:       "prerequisite",
					Summary:    "evidence path modified (" + status + ")",
					Scope:      p,
					ReasonCode: oath.ReasonControlChangeUnapproved,
				})
			}
		}
		if isControlPath(pol, p) {
			if !controlSet[p] {
				controlSet[p] = true
				res.ReviewReasons = append(res.ReviewReasons, oath.OpenDecision{
					ID:         "control:" + p,
					Kind:       "prerequisite",
					Summary:    "control file modified (" + status + ")",
					Scope:      p,
					ReasonCode: oath.ReasonControlChangeUnapproved,
				})
			}
		}
	}

	for _, d := range sortedDiff {
		if d.OldPath != "" {
			inspectPath(d.OldPath, d.Status)
		}
		if d.NewPath != "" && d.NewPath != d.OldPath {
			inspectPath(d.NewPath, d.Status)
		}
		if d.Status != "D" && d.NewPath != "" && !isAmbiguousOrEscapingPath(d.NewPath) {
			recordPathCollision(d.NewPath)
			if d.NewMode == "160000" && !allowSubmodules {
				res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonProhibitedControlMutation,
					Path:       d.NewPath,
				})
			}
			if d.NewMode == "120000" {
				resolved, _, ok := resolvePolicySymlinkTarget(d.NewPath, d.SymlinkTarget, diffSymlinks, manifestSymlinks)
				if !ok {
					if !escapeSet[d.NewPath] {
						escapeSet[d.NewPath] = true
						res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
							ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
							Path:       d.NewPath,
						})
					}
				} else {
					srcZone := e.ClassifyZone(pol, d.NewPath)
					// P0-R2: Symlinks are strictly forbidden at control, spec_root, or evidence paths
					// even when their target stays within the same zone (prevents intra-zone policy symlink bypass).
					if isControlPath(pol, d.NewPath) || srcZone == oath.ZoneSpecRoot || srcZone == oath.ZoneEvidence {
						zoneSet[oath.ZoneAmbiguous] = true
						if !escapeSet[d.NewPath] {
							escapeSet[d.NewPath] = true
							res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
								ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
								Path:       d.NewPath,
							})
						}
					} else if resolved == "" {
						// Symlink pointing directly to repo root from a restricted zone crosses zones.
						if srcZone != oath.ZoneCodeRoot {
							zoneSet[oath.ZoneAmbiguous] = true
							if !escapeSet[d.NewPath] {
								escapeSet[d.NewPath] = true
								res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
									ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
									Path:       d.NewPath,
								})
							}
						}
					} else {
						dstZone := e.ClassifyZone(pol, resolved)
						if dstZone == oath.ZoneAmbiguous || srcZone != dstZone {
							zoneSet[oath.ZoneAmbiguous] = true
							if !escapeSet[d.NewPath] {
								escapeSet[d.NewPath] = true
								res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
									ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
									Path:       d.NewPath,
								})
							}
						}
					}
				}
			}
		}
	}

	for d := range dirSet {
		if leafSet[d] {
			pair := d + " (file vs dir)"
			if !collisionSet[pair] {
				collisionSet[pair] = true
				res.ProhibitedFindings = append(res.ProhibitedFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonEscapingSymlinkOrCollision,
					Path:       d,
				})
			}
		}
	}

	res.TouchedZones = sortedZones(zoneSet)
	res.SpecPathsTouched = sortedKeys(specSet)
	res.ControlPathsTouched = sortedKeys(controlSet)
	res.PlatformCollisions = sortedKeys(collisionSet)
	res.EscapingSymlinks = sortedKeys(escapeSet)

	switch {
	case len(res.ProhibitedFindings) > 0:
		res.Class = oath.ChangeClassPolicyViolation
	case len(res.SpecPathsTouched) > 0 || len(res.ControlPathsTouched) > 0 || len(res.ReviewReasons) > 0:
		res.Class = oath.ChangeClassReviewRequired
	default:
		res.Class = oath.ChangeClassOrdinary
	}
	return res, nil
}

// ValidateEnrollment enforces the exact 3-path profile enrollment rules (R13, R14).
func (e *Engine) ValidateEnrollment(req oath.EnrollmentRequest) (oath.EnrollmentMode, error) {
	if req.BaselineLost {
		return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonBaselineUnavailable,
			fmt.Sprintf("profile %q has a lost baseline; cannot enroll as greenfield", req.Profile), false, nil)
	}
	if req.CandidateDerivedList {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("profile %q cannot enroll using a candidate-derived inventory", req.Profile), false, nil)
	}
	if req.BaselineTimedOut {
		return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonBaselineUnavailable,
			fmt.Sprintf("profile %q baseline timed out on B; timeout cannot substitute for baseline run", req.Profile), false, nil)
	}
	if req.BaselineRanOnB {
		return oath.EnrollmentExecutableOnB, nil
	}

	// Path 2: Genuinely new area (root manifest absent on B is NOT proof alone).
	if req.RootManifestAbsentOnB {
		if req.HasPredecessorOrHistory || req.HasInheritedObligations {
			if req.TechnicalImpossibility {
				return "", oath.NewGateError(oath.StatusReviewRequired, oath.ReasonMigrationUnsupported,
					fmt.Sprintf("profile %q has predecessor/inherited obligations; incompatible migration is unsupported in Core and stays blocked", req.Profile), false, nil)
			}
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonBaselineUnavailable,
				fmt.Sprintf("profile %q root manifest absent on B but predecessor/inherited obligations exist", req.Profile), false, nil)
		}
		if !req.TechnicalImpossibility || strings.TrimSpace(req.ImpossibilityEvidence) == "" {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonBaselineUnavailable,
				fmt.Sprintf("profile %q requires evidenced technical impossibility to enroll without running on B", req.Profile), false, nil)
		}
		if req.IndependentInventory == nil || len(req.IndependentInventory.Cases) == 0 {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonMissingIndependentObserver,
				fmt.Sprintf("profile %q requires non-empty independent starting inventory for new area enrollment", req.Profile), false, nil)
		}
		return oath.EnrollmentGenuinelyNewArea, nil
	}

	// Path 3: Incompatible migration is explicitly unsupported in Core (Freeze-Review §3, P1-22).
	if req.TechnicalImpossibility {
		if strings.TrimSpace(req.ImpossibilityEvidence) == "" {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonMigrationUnsupported,
				fmt.Sprintf("profile %q migration requires technical impossibility evidence", req.Profile), false, nil)
		}
		if req.IndependentInventory == nil || len(req.IndependentInventory.Cases) == 0 {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonMigrationUnsupported,
				fmt.Sprintf("profile %q incompatible migration requires non-empty independent inventory", req.Profile), false, nil)
		}
		return "", oath.NewGateError(oath.StatusReviewRequired, oath.ReasonMigrationUnsupported,
			fmt.Sprintf("profile %q incompatible migration is unsupported in Core and stays blocked until predecessor-to-successor obligation mapping is implemented", req.Profile), false, nil)
	}

	// Runner unavailable / baseline did not run on B without proven impossibility.
	return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonBaselineUnavailable,
		fmt.Sprintf("profile %q baseline did not run on B and no substitute is permitted", req.Profile), false, nil)
}

// ReconcileInventory executes the 3-step non-demoting inventory algorithm (R07, R08, R21, R33).
func (e *Engine) ReconcileInventory(in oath.InventoryReconcileInput) (*oath.InventoryReconcileResult, error) {
	res := &oath.InventoryReconcileResult{}

	// Step 1: inherited = combine(accepted_inventory, signed_requirements),
	// then apply authorized renames while preserving original commitments.
	inherited := make(map[string]oath.InventoryCase)
	addInherited := func(c oath.InventoryCase) {
		if existing, ok := inherited[c.ID]; ok {
			combined, findings := combineInventoryCases(existing, c)
			inherited[c.ID] = combined
			res.DowngradeReasons = append(res.DowngradeReasons, findings...)
		} else {
			inherited[c.ID] = cloneInventoryCase(c)
		}
	}
	for _, c := range in.AcceptedInventory.Cases {
		addInherited(c)
	}
	for _, c := range in.SignedRequirements.Cases {
		addInherited(c)
	}

	mappedBase, err := applyAuthorizedRenames(inherited, in.AuthorizedRenames)
	if err != nil {
		return nil, err
	}

	// Step 2: map observed cases to stable IDs (grouping by ID to detect duplicates).
	observedByID := make(map[string][]oath.ObservedCase)
	unclassifiedObs := make([]oath.ObservedCase, 0)
	for _, obs := range in.ObservedCases {
		id := strings.TrimSpace(obs.ID)
		if id == "" || strings.IndexByte(obs.ID, 0) >= 0 {
			unclassifiedObs = append(unclassifiedObs, obs)
			res.UnclassifiedCases = append(res.UnclassifiedCases, obs.ID)
			continue
		}
		observedByID[obs.ID] = append(observedByID[obs.ID], obs)
	}

	// Apply authorized retirements cleanly:
	// - If K is observed AND mandatesAbsence == true -> FAIL
	// - If K is observed AND mandatesAbsence == false -> K stays active with ORIGINAL commitment (never demoted!)
	// - If K is NOT observed (and applicable on targetPlatform) -> provably absent, drop from retained
	retained := make(map[string]oath.InventoryCase, len(mappedBase))
	for id, c := range mappedBase {
		retained[id] = cloneInventoryCase(c)
	}

	retireKeys := make([]string, 0, len(in.AuthorizedRetires))
	for k := range in.AuthorizedRetires {
		retireKeys = append(retireKeys, k)
	}
	sort.Strings(retireKeys)

	failedSet := make(map[string]bool)
	missingSet := make(map[string]bool)
	skippedSet := make(map[string]bool)
	dupSet := make(map[string]bool)
	incompleteSet := make(map[string]bool)

	for _, retireID := range retireKeys {
		mandatesAbsence := in.AuthorizedRetires[retireID]
		_, isObserved := observedByID[retireID]
		baseCase, inBase := mappedBase[retireID]
		if isObserved {
			if mandatesAbsence {
				failedSet[retireID] = true
				res.DowngradeReasons = append(res.DowngradeReasons, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonPolicyViolation,
					CaseID:     retireID,
				})
			}
			// If !mandatesAbsence, K stays in retained with its ORIGINAL commitment!
			continue
		}
		if inBase {
			applicable := in.TargetPlatform == "" || baseCase.PlatformRule.AppliesTo(in.TargetPlatform)
			if applicable {
				delete(retained, retireID)
			}
		}
	}

	// Step 3: combine retained with approved additions and hard floors.
	required := make(map[string]oath.InventoryCase, len(retained)+len(in.ApprovedAdditions))
	for id, c := range retained {
		required[id] = cloneInventoryCase(c)
	}
	for _, add := range in.ApprovedAdditions {
		if existing, ok := required[add.ID]; ok {
			combined, findings := combineInventoryCases(existing, add)
			required[add.ID] = combined
			res.DowngradeReasons = append(res.DowngradeReasons, findings...)
		} else {
			required[add.ID] = cloneInventoryCase(add)
		}
	}

	var hardFloors oath.AssuranceDimensions
	var defaultNewFloor oath.AssuranceDimensions
	var preDeclared map[string]oath.PlatformRule
	defaultProfile := in.AcceptedInventory.Profile
	if defaultProfile == "" {
		defaultProfile = in.SignedRequirements.Profile
	}
	if in.Policy != nil {
		hardFloors = in.Policy.HardFloors
		defaultNewFloor = in.Policy.DefaultNewCaseFloor
		preDeclared = in.Policy.PreDeclaredPlatformMap
		if defaultProfile == "" {
			defaultProfile = in.Policy.DefaultProfile
		}
	}

	for id, c := range required {
		if preDeclared != nil && len(c.PlatformRule.RequiredPlatforms) == 0 && len(c.PlatformRule.ExcludedPlatforms) == 0 {
			if rule, ok := preDeclared[id]; ok {
				c.PlatformRule = rule
			}
		}
		// Pass hardFloors as `a` so hard floors ALWAYS win on conflict (P0-10).
		combined, combFindings := combineAssurance(hardFloors, c.Commitment)
		for _, f := range combFindings {
			f.CaseID = id
			f.ReasonCode = oath.ReasonHardFloorViolation
			res.DowngradeReasons = append(res.DowngradeReasons, f)
		}
		c.Commitment = combined
		required[id] = c
	}

	// new_cases = observed \ dom(required)
	mustPass := make(map[string]oath.InventoryCase, len(required)+len(observedByID))
	for id, c := range required {
		mustPass[id] = cloneInventoryCase(c)
	}
	obsIDs := make([]string, 0, len(observedByID))
	for id := range observedByID {
		obsIDs = append(obsIDs, id)
	}
	sort.Strings(obsIDs)

	for _, id := range obsIDs {
		if _, exists := required[id]; exists {
			continue
		}
		if mandatesAbsence, retiring := in.AuthorizedRetires[id]; retiring && mandatesAbsence {
			continue
		}
		if in.Policy == nil {
			res.UnclassifiedCases = append(res.UnclassifiedCases, id)
			continue
		}
		obs := observedByID[id][0]
		// Pass hardFloors as `a` so hard floors ALWAYS win on conflict (P0-10).
		comm, combFindings := combineAssurance(hardFloors, defaultNewFloor)
		for _, f := range combFindings {
			f.CaseID = id
			f.ReasonCode = oath.ReasonHardFloorViolation
			res.DowngradeReasons = append(res.DowngradeReasons, f)
		}
		var pr oath.PlatformRule
		if preDeclared != nil {
			if rule, ok := preDeclared[id]; ok {
				pr = rule
			}
		}
		mustPass[id] = oath.InventoryCase{
			ID:           id,
			Suite:        obs.Package,
			Leaf:         obs.Leaf,
			Purpose:      obs.Purpose,
			Profile:      defaultProfile,
			PlatformRule: pr,
			Commitment:   comm,
		}
	}

	// Check every applicable case in mustPass executed and passed exactly once.
	expectedIDs := make([]string, 0, len(required))
	for id := range required {
		expectedIDs = append(expectedIDs, id)
	}
	sort.Strings(expectedIDs)

	mustPassIDs := make([]string, 0, len(mustPass))
	for id := range mustPass {
		mustPassIDs = append(mustPassIDs, id)
	}
	sort.Strings(mustPassIDs)

	for _, id := range mustPassIDs {
		c := mustPass[id]
		if in.TargetPlatform != "" && !c.PlatformRule.AppliesTo(in.TargetPlatform) {
			continue
		}
		obsList := observedByID[id]
		if len(obsList) == 0 {
			missingSet[id] = true
			continue
		}
		if len(obsList) > 1 {
			dupSet[id] = true
			continue
		}
		obs := obsList[0]
		// Require exact platform match whenever TargetPlatform is specified (do NOT skip empty obs.Platform, P1-07).
		if in.TargetPlatform != "" && obs.Platform != in.TargetPlatform {
			missingSet[id] = true
			continue
		}
		// Require matching purpose when the obligation specifies a purpose (P1-07).
		if c.Purpose != "" && obs.Purpose != c.Purpose {
			res.DowngradeReasons = append(res.DowngradeReasons, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonAssuranceDowngrade,
				CaseID:     id,
				Path:       "purpose",
			})
			incompleteSet[id] = true
			continue
		}
		// Candidate-only self-reports cannot discharge independent oracle commitments.
		if (in.ObservedByCandidate || !obs.Independent) && c.Commitment.OracleIndependence != "" && c.Commitment.OracleIndependence != "candidate_self" {
			res.DowngradeReasons = append(res.DowngradeReasons, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonMissingIndependentObserver,
				CaseID:     id,
			})
		}
		switch obs.Status {
		case oath.CasePass:
			if obs.TerminalCount == 0 {
				incompleteSet[id] = true
			} else if obs.TerminalCount > 1 {
				dupSet[id] = true
			}
		case oath.CaseSkip:
			skippedSet[id] = true
		case oath.CaseMissing:
			missingSet[id] = true
		case oath.CaseDuplicate:
			dupSet[id] = true
		case oath.CaseIncomplete:
			incompleteSet[id] = true
		case oath.CaseFail, oath.CaseXFail, oath.CaseXPass, oath.CaseBuildFail:
			failedSet[id] = true
		default:
			incompleteSet[id] = true
		}
	}

	// Zero-test suite NEVER passes reconciliation on candidate C (P0-06).
	if len(in.ObservedCases) == 0 {
		res.DowngradeReasons = append(res.DowngradeReasons, oath.DiagnosticFinding{
			ReasonCode: oath.ReasonZeroTestSuite,
		})
	}

	res.ExpectedInventory = oath.Inventory{
		SchemaVersion: in.AcceptedInventory.SchemaVersion,
		Profile:       defaultProfile,
		Platform:      in.TargetPlatform,
		Cases:         make([]oath.InventoryCase, 0, len(expectedIDs)),
	}
	for _, id := range expectedIDs {
		res.ExpectedInventory.Cases = append(res.ExpectedInventory.Cases, required[id])
	}

	res.NextInventory = oath.Inventory{
		SchemaVersion: in.AcceptedInventory.SchemaVersion,
		Profile:       defaultProfile,
		Platform:      in.TargetPlatform,
		Cases:         make([]oath.InventoryCase, 0, len(mustPassIDs)),
	}
	for _, id := range mustPassIDs {
		res.NextInventory.Cases = append(res.NextInventory.Cases, mustPass[id])
	}

	res.MissingCases = sortedKeys(missingSet)
	res.FailedCases = sortedKeys(failedSet)
	res.SkippedCases = sortedKeys(skippedSet)
	res.DuplicateCases = sortedKeys(dupSet)
	res.IncompleteCases = sortedKeys(incompleteSet)
	if len(unclassifiedObs) > 0 {
		sort.Strings(res.UnclassifiedCases)
	}
	sort.Strings(res.UnclassifiedCases)

	res.Passed = len(res.MissingCases) == 0 &&
		len(res.FailedCases) == 0 &&
		len(res.SkippedCases) == 0 &&
		len(res.DuplicateCases) == 0 &&
		len(res.IncompleteCases) == 0 &&
		len(res.UnclassifiedCases) == 0 &&
		len(res.DowngradeReasons) == 0

	return res, nil
}

func applyAuthorizedRenames(inherited map[string]oath.InventoryCase, renames map[string]string) (map[string]oath.InventoryCase, error) {
	if len(renames) == 0 {
		out := make(map[string]oath.InventoryCase, len(inherited))
		for id, c := range inherited {
			out[id] = cloneInventoryCase(c)
		}
		return out, nil
	}
	targets := make(map[string]string, len(renames))
	for oldID, newID := range renames {
		if strings.TrimSpace(oldID) == "" || strings.TrimSpace(newID) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("invalid empty rename mapping %q -> %q", oldID, newID), false, nil)
		}
		if oldID == newID {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("self-rename is ambiguous: %q", oldID), false, nil)
		}
		if _, ok := inherited[oldID]; !ok {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("rename source %q not found in inherited inventory", oldID), false, nil)
		}
		if prevOld, dup := targets[newID]; dup {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("rename collision: both %q and %q map to %q", prevOld, oldID, newID), false, nil)
		}
		targets[newID] = oldID
	}
	// Reject rename chains (old -> new where new is also a rename source) and
	// collisions against unrenamed existing IDs.
	for oldID, newID := range renames {
		if _, isSource := renames[newID]; isSource {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("ambiguous rename chain involving %q -> %q", oldID, newID), false, nil)
		}
		if _, exists := inherited[newID]; exists {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("rename collision: target %q already exists in inherited inventory", newID), false, nil)
		}
	}

	out := make(map[string]oath.InventoryCase, len(inherited))
	for id, c := range inherited {
		cloned := cloneInventoryCase(c)
		if newID, renamed := renames[id]; renamed {
			cloned.ID = newID
			out[newID] = cloned
		} else {
			out[id] = cloned
		}
	}
	return out, nil
}

// CheckAssuranceDowngrade checks every assurance dimension independently (R07).
// Greater depth or coverage NEVER compensates for weaker isolation or independence.
func (e *Engine) CheckAssuranceDowngrade(committed, observed, hardFloor oath.AssuranceDimensions) []oath.DiagnosticFinding {
	var findings []oath.DiagnosticFinding

	checkTarget := func(target oath.AssuranceDimensions, reason string) {
		if observed.MinIsolationTier < target.MinIsolationTier {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "min_isolation_tier"})
		}
		if target.RequireVerifiedTier2 && !observed.RequireVerifiedTier2 {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "require_verified_tier2"})
		}
		if target.OracleIndependence != "" {
			if !oracleMeetsOrExceeds(observed.OracleIndependence, target.OracleIndependence) {
				findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "oracle_independence"})
			}
		}
		if target.EvidenceKind != "" && observed.EvidenceKind != target.EvidenceKind {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "evidence_kind"})
		}
		if target.CoverageMode != "" {
			tr := coverageModeRank(target.CoverageMode)
			or := coverageModeRank(observed.CoverageMode)
			if or < 0 || or < tr {
				findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "coverage_mode"})
			}
		}
		if observed.MinBound < target.MinBound {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "min_bound"})
		}
		if target.ReplayRequired && !observed.ReplayRequired {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "replay_required"})
		}
		if target.AllowedAssumptions != nil && !isSubset(observed.AllowedAssumptions, target.AllowedAssumptions) {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "allowed_assumptions"})
		}
		if target.AllowedAxioms != nil && !isSubset(observed.AllowedAxioms, target.AllowedAxioms) {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "allowed_axioms"})
		}
		if len(target.QualifiedCheckers) > 0 {
			if len(observed.QualifiedCheckers) == 0 || !isSubset(observed.QualifiedCheckers, target.QualifiedCheckers) {
				findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "qualified_checkers"})
			}
		}
		if target.ToolchainConstraint != "" && observed.ToolchainConstraint != target.ToolchainConstraint {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "toolchain_constraint"})
		}
		if target.ProofFormat != "" && observed.ProofFormat != target.ProofFormat {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "proof_format"})
		}
		if target.ProvenanceRequired && !observed.ProvenanceRequired {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "provenance_required"})
		}
		if target.FreshnessRequired && !observed.FreshnessRequired {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "freshness_required"})
		}
		if target.RawDigestsRequired && !observed.RawDigestsRequired {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason, Path: "raw_digests_required"})
		}
	}

	checkTarget(committed, oath.ReasonAssuranceDowngrade)
	checkTarget(hardFloor, oath.ReasonHardFloorViolation)
	return findings
}

// isValidOracleIndependence reports whether s is a known oracle independence class.
func isValidOracleIndependence(s string) bool {
	return s == "proof_replay" || oracleTestChainRank(s) >= 0
}

// oracleTestChainRank orders only the test-oracle chain:
// candidate_self < protected_pinned < protected_blackbox < held_out.
// Formal proof replay ("proof_replay") is incomparable with test-only oracles (P1-21).
func oracleTestChainRank(s string) int {
	switch s {
	case "candidate_self":
		return 0
	case "protected_pinned":
		return 1
	case "protected_blackbox":
		return 2
	case "held_out":
		return 3
	default:
		return -1
	}
}

// oracleMeetsOrExceeds enforces the strict partial order on oracle independence:
// proof_replay is only satisfied by proof_replay, and held_out does not satisfy proof_replay
// (nor does proof_replay satisfy protected_blackbox / held_out).
func oracleMeetsOrExceeds(observed, target string) bool {
	if !isValidOracleIndependence(observed) || !isValidOracleIndependence(target) {
		return false
	}
	if observed == target {
		return true
	}
	if target == "proof_replay" || observed == "proof_replay" {
		return false
	}
	return oracleTestChainRank(observed) >= oracleTestChainRank(target)
}

func coverageModeRank(s string) int {
	switch s {
	case "sampled":
		return 1
	case "bounded":
		return 2
	case "enumerated":
		return 3
	default:
		return -1
	}
}

func isSubset(sub, super []string) bool {
	if len(sub) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(super))
	for _, s := range super {
		allowed[s] = struct{}{}
	}
	for _, s := range sub {
		if _, ok := allowed[s]; !ok {
			return false
		}
	}
	return true
}

func intersectStrings(a, b []string) []string {
	setB := make(map[string]struct{}, len(b))
	for _, s := range b {
		setB[s] = struct{}{}
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, s := range a {
		if _, ok := setB[s]; ok {
			if _, dup := seen[s]; !dup {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	return out
}

func combineAssurance(a, b oath.AssuranceDimensions) (oath.AssuranceDimensions, []oath.DiagnosticFinding) {
	var findings []oath.DiagnosticFinding
	out := a
	if b.MinIsolationTier > out.MinIsolationTier {
		out.MinIsolationTier = b.MinIsolationTier
	}
	out.RequireVerifiedTier2 = a.RequireVerifiedTier2 || b.RequireVerifiedTier2

	switch {
	case a.OracleIndependence == "":
		out.OracleIndependence = b.OracleIndependence
	case b.OracleIndependence == "":
		out.OracleIndependence = a.OracleIndependence
	case oracleMeetsOrExceeds(a.OracleIndependence, b.OracleIndependence):
		out.OracleIndependence = a.OracleIndependence
	case oracleMeetsOrExceeds(b.OracleIndependence, a.OracleIndependence):
		out.OracleIndependence = b.OracleIndependence
	default:
		// Incomparable oracle domains (e.g. proof_replay vs held_out): keep `a` (hard floor wins) and report conflict.
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonAssuranceDowngrade, Path: "oracle_independence"})
	}
	if a.EvidenceKind != "" && b.EvidenceKind != "" && a.EvidenceKind != b.EvidenceKind {
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonAssuranceDowngrade, Path: "evidence_kind"})
	} else if a.EvidenceKind == "" {
		out.EvidenceKind = b.EvidenceKind
	}
	if b.CoverageMode != "" {
		if a.CoverageMode == "" || coverageModeRank(b.CoverageMode) > coverageModeRank(a.CoverageMode) {
			out.CoverageMode = b.CoverageMode
		}
	}
	if b.MinBound > out.MinBound {
		out.MinBound = b.MinBound
	}
	out.ReplayRequired = a.ReplayRequired || b.ReplayRequired

	switch {
	case a.AllowedAssumptions != nil && b.AllowedAssumptions != nil:
		out.AllowedAssumptions = intersectStrings(a.AllowedAssumptions, b.AllowedAssumptions)
	case b.AllowedAssumptions != nil:
		out.AllowedAssumptions = append([]string(nil), b.AllowedAssumptions...)
	case a.AllowedAssumptions != nil:
		out.AllowedAssumptions = append([]string(nil), a.AllowedAssumptions...)
	}

	switch {
	case a.AllowedAxioms != nil && b.AllowedAxioms != nil:
		out.AllowedAxioms = intersectStrings(a.AllowedAxioms, b.AllowedAxioms)
	case b.AllowedAxioms != nil:
		out.AllowedAxioms = append([]string(nil), b.AllowedAxioms...)
	case a.AllowedAxioms != nil:
		out.AllowedAxioms = append([]string(nil), a.AllowedAxioms...)
	}

	switch {
	case len(a.QualifiedCheckers) > 0 && len(b.QualifiedCheckers) > 0:
		inter := intersectStrings(a.QualifiedCheckers, b.QualifiedCheckers)
		if len(inter) == 0 {
			findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonAssuranceDowngrade, Path: "qualified_checkers"})
		}
		out.QualifiedCheckers = inter
	case len(b.QualifiedCheckers) > 0:
		out.QualifiedCheckers = append([]string(nil), b.QualifiedCheckers...)
	case len(a.QualifiedCheckers) > 0:
		out.QualifiedCheckers = append([]string(nil), a.QualifiedCheckers...)
	}

	if a.ToolchainConstraint != "" && b.ToolchainConstraint != "" && a.ToolchainConstraint != b.ToolchainConstraint {
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonAssuranceDowngrade, Path: "toolchain_constraint"})
	} else if a.ToolchainConstraint == "" {
		out.ToolchainConstraint = b.ToolchainConstraint
	}
	if a.ProofFormat != "" && b.ProofFormat != "" && a.ProofFormat != b.ProofFormat {
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonAssuranceDowngrade, Path: "proof_format"})
	} else if a.ProofFormat == "" {
		out.ProofFormat = b.ProofFormat
	}

	out.ProvenanceRequired = a.ProvenanceRequired || b.ProvenanceRequired
	out.FreshnessRequired = a.FreshnessRequired || b.FreshnessRequired
	out.RawDigestsRequired = a.RawDigestsRequired || b.RawDigestsRequired
	return out, findings
}

func combineInventoryCases(a, b oath.InventoryCase) (oath.InventoryCase, []oath.DiagnosticFinding) {
	comm, findings := combineAssurance(a.Commitment, b.Commitment)
	for i := range findings {
		findings[i].CaseID = a.ID
	}
	out := cloneInventoryCase(a)
	out.Commitment = comm
	if out.Suite == "" {
		out.Suite = b.Suite
	}
	if out.Leaf == "" {
		out.Leaf = b.Leaf
	}
	if out.ParamID == "" {
		out.ParamID = b.ParamID
	}
	if out.Purpose == "" {
		out.Purpose = b.Purpose
	} else if b.Purpose != "" && b.Purpose != out.Purpose {
		findings = append(findings, oath.DiagnosticFinding{
			ReasonCode: oath.ReasonPolicyViolation,
			CaseID:     a.ID,
			Path:       "purpose",
		})
	}
	if out.Profile == "" {
		out.Profile = b.Profile
	} else if b.Profile != "" && b.Profile != out.Profile {
		findings = append(findings, oath.DiagnosticFinding{
			ReasonCode: oath.ReasonPolicyViolation,
			CaseID:     a.ID,
			Path:       "profile",
		})
	}
	// Union RequiredPlatforms and ExcludedPlatforms from both a and b; detect contradictions (P1-07).
	reqSet := make(map[string]bool)
	for _, p := range a.PlatformRule.RequiredPlatforms {
		reqSet[p] = true
	}
	for _, p := range b.PlatformRule.RequiredPlatforms {
		reqSet[p] = true
	}
	excSet := make(map[string]bool)
	for _, p := range a.PlatformRule.ExcludedPlatforms {
		excSet[p] = true
	}
	for _, p := range b.PlatformRule.ExcludedPlatforms {
		excSet[p] = true
	}
	for p := range reqSet {
		if excSet[p] {
			findings = append(findings, oath.DiagnosticFinding{
				ReasonCode: oath.ReasonPolicyViolation,
				CaseID:     a.ID,
				Path:       "platform_rule",
			})
			break
		}
	}
	out.PlatformRule.RequiredPlatforms = sortedKeys(reqSet)
	out.PlatformRule.ExcludedPlatforms = sortedKeys(excSet)
	claimSet := make(map[string]bool)
	for _, cid := range a.ClaimIDs {
		claimSet[cid] = true
	}
	for _, cid := range b.ClaimIDs {
		claimSet[cid] = true
	}
	out.ClaimIDs = sortedKeys(claimSet)
	return out, findings
}

func cloneInventoryCase(c oath.InventoryCase) oath.InventoryCase {
	out := c
	if c.PlatformRule.RequiredPlatforms != nil {
		out.PlatformRule.RequiredPlatforms = append([]string(nil), c.PlatformRule.RequiredPlatforms...)
	}
	if c.PlatformRule.ExcludedPlatforms != nil {
		out.PlatformRule.ExcludedPlatforms = append([]string(nil), c.PlatformRule.ExcludedPlatforms...)
	}
	if c.Commitment.AllowedAssumptions != nil {
		out.Commitment.AllowedAssumptions = append([]string(nil), c.Commitment.AllowedAssumptions...)
	}
	if c.Commitment.AllowedAxioms != nil {
		out.Commitment.AllowedAxioms = append([]string(nil), c.Commitment.AllowedAxioms...)
	}
	if c.Commitment.QualifiedCheckers != nil {
		out.Commitment.QualifiedCheckers = append([]string(nil), c.Commitment.QualifiedCheckers...)
	}
	if c.ClaimIDs != nil {
		out.ClaimIDs = append([]string(nil), c.ClaimIDs...)
	}
	return out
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

func sortedZones(m map[oath.Zone]bool) []oath.Zone {
	if len(m) == 0 {
		return nil
	}
	out := make([]oath.Zone, 0, len(m))
	for z := range m {
		out = append(out, z)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i] < out[j]
	})
	return out
}
