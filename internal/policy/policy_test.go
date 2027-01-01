package policy_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"testing"

	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/pkg/oath"
)

func validPolicyJSON() string {
	return `{
		"schema_version": "oath.policy/v1",
		"project_id": "github.com/example/proj",
		"target_ref": "refs/heads/main",
		"mode": "B1",
		"strict_mode": false,
		"trust_epoch": "1",
		"salt": "epoch-1-salt",
		"spec_root_prefixes": [".oath/spec-chain/", ".oath/policy.json"],
		"evidence_prefixes": [".oath/evidence/"],
		"default_profile": "go-core",
		"required_profiles": ["go-core"],
		"required_verifiers": ["gotest"],
		"hard_floors": {
			"min_isolation_tier": 2,
			"require_verified_tier2": true,
			"oracle_independence": "protected_blackbox",
			"evidence_kind": "go_test_json",
			"coverage_mode": "enumerated",
			"min_bound": "1",
			"replay_required": false,
			"provenance_required": true,
			"freshness_required": true,
			"raw_digests_required": true
		},
		"default_new_case_floor": {
			"min_isolation_tier": 2,
			"require_verified_tier2": true,
			"oracle_independence": "protected_pinned",
			"coverage_mode": "enumerated",
			"min_bound": "1"
		},
		"required_review_quorum": "1",
		"max_infra_retries": "2",
		"global_worker_budget": "4"
	}`
}

func mustParsePolicy(t *testing.T, eng *policy.Engine) *oath.Policy {
	t.Helper()
	pol, err := eng.ParsePolicy([]byte(validPolicyJSON()))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	return pol
}

func TestParsePolicyStrict(t *testing.T) {
	eng := policy.NewEngine()
	p1 := mustParsePolicy(t, eng)
	if p1.Digest == "" || len(p1.Digest) != 64 {
		t.Fatalf("expected 64-char SHA-256 policy digest, got %q", p1.Digest)
	}

	// Reordered keys MUST yield the exact same canonical digest.
	reordered := `{
		"default_profile": "go-core",
		"global_worker_budget": "4",
		"max_infra_retries": "2",
		"required_review_quorum": "1",
		"salt": "epoch-1-salt",
		"trust_epoch": "1",
		"strict_mode": false,
		"mode": "B1",
		"target_ref": "refs/heads/main",
		"project_id": "github.com/example/proj",
		"schema_version": "oath.policy/v1",
		"spec_root_prefixes": [".oath/spec-chain/", ".oath/policy.json"],
		"evidence_prefixes": [".oath/evidence/"],
		"required_profiles": ["go-core"],
		"required_verifiers": ["gotest"],
		"hard_floors": {
			"raw_digests_required": true,
			"freshness_required": true,
			"provenance_required": true,
			"replay_required": false,
			"min_bound": "1",
			"coverage_mode": "enumerated",
			"evidence_kind": "go_test_json",
			"oracle_independence": "protected_blackbox",
			"require_verified_tier2": true,
			"min_isolation_tier": 2
		},
		"default_new_case_floor": {
			"min_bound": "1",
			"coverage_mode": "enumerated",
			"oracle_independence": "protected_pinned",
			"require_verified_tier2": true,
			"min_isolation_tier": 2
		}
	}`
	p2, err := eng.ParsePolicy([]byte(reordered))
	if err != nil {
		t.Fatalf("reordered ParsePolicy: %v", err)
	}
	if p1.Digest != p2.Digest {
		t.Fatalf("canonical digest mismatch: %s != %s", p1.Digest, p2.Digest)
	}

	// Duplicate top-level key rejected.
	dupTop := `{"schema_version":"oath.policy/v1","project_id":"a","project_id":"b","target_ref":"refs/heads/main","mode":"B1","salt":"s","default_profile":"p"}`
	if _, err := eng.ParsePolicy([]byte(dupTop)); err == nil {
		t.Fatal("expected duplicate top-level key rejection")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonDuplicateJSONKey {
			t.Fatalf("expected ReasonDuplicateJSONKey, got %v", err)
		}
	}

	// Duplicate nested key rejected.
	dupNested := `{"schema_version":"oath.policy/v1","project_id":"a","target_ref":"refs/heads/main","mode":"B1","salt":"s","default_profile":"p","hard_floors":{"min_bound":"1","min_bound":"2"}}`
	if _, err := eng.ParsePolicy([]byte(dupNested)); err == nil {
		t.Fatal("expected duplicate nested key rejection")
	}

	// Unknown field rejected.
	unknown := `{"schema_version":"oath.policy/v1","project_id":"a","target_ref":"refs/heads/main","mode":"B1","salt":"s","default_profile":"p","bogus":1}`
	if _, err := eng.ParsePolicy([]byte(unknown)); err == nil {
		t.Fatal("expected unknown field rejection")
	}

	// Trailing garbage rejected.
	if _, err := eng.ParsePolicy([]byte(validPolicyJSON() + ` {}`)); err == nil {
		t.Fatal("expected trailing JSON rejection")
	}

	// Missing required fields rejected.
	missingSalt := `{"schema_version":"oath.policy/v1","project_id":"a","target_ref":"refs/heads/main","mode":"B1","default_profile":"p"}`
	if _, err := eng.ParsePolicy([]byte(missingSalt)); err == nil {
		t.Fatal("expected missing salt rejection")
	}
}

func TestClassifyZone(t *testing.T) {
	eng := policy.NewEngine()
	pol := mustParsePolicy(t, eng)

	cases := []struct {
		path string
		want oath.Zone
	}{
		{"internal/foo/bar.go", oath.ZoneCodeRoot},
		{".oath/spec-chain/001.json", oath.ZoneSpecRoot},
		{".OATH/SPEC-CHAIN/001.json", oath.ZoneSpecRoot},
		{".oath/policy.json", oath.ZoneSpecRoot},
		{".oath/evidence/r1.json", oath.ZoneEvidence},
		{"../escape.go", oath.ZoneAmbiguous},
		{"a/../b.go", oath.ZoneAmbiguous},
		{"a/./b.go", oath.ZoneAmbiguous},
		{"/abs/path.go", oath.ZoneAmbiguous},
		{`win\path.go`, oath.ZoneAmbiguous},
		{"C:/Windows/System32", oath.ZoneAmbiguous},
		{"a//b.go", oath.ZoneAmbiguous},
		{"bad\x00path", oath.ZoneAmbiguous},
		{"", oath.ZoneAmbiguous},
	}
	for _, tc := range cases {
		if got := eng.ClassifyZone(pol, tc.path); got != tc.want {
			t.Errorf("ClassifyZone(%q) = %s, want %s", tc.path, got, tc.want)
		}
	}

	// Overlapping spec_root & evidence prefixes -> ZoneAmbiguous.
	overlap := *pol
	overlap.SpecRootPrefixes = []string{".oath/shared/"}
	overlap.EvidencePrefixes = []string{".oath/shared/"}
	if got := eng.ClassifyZone(&overlap, ".oath/shared/x.json"); got != oath.ZoneAmbiguous {
		t.Fatalf("overlapping prefix must yield ZoneAmbiguous, got %s", got)
	}
}

func TestClassifyDiffR26R27R52(t *testing.T) {
	eng := policy.NewEngine()
	pol := mustParsePolicy(t, eng)
	pol.ControlPatterns = []string{"infra/*.tf"}

	// Ordinary app code & additive test.
	res, err := eng.ClassifyDiff(pol, []oath.GitDiffEntry{
		{Status: "M", OldPath: "pkg/calc/add.go", NewPath: "pkg/calc/add.go", NewMode: "100644"},
		{Status: "A", NewPath: "pkg/calc/add_test.go", NewMode: "100644"},
		{Status: "A", NewPath: "pkg/calc/link.go", NewMode: "120000", SymlinkTarget: "add.go"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Class != oath.ChangeClassOrdinary {
		t.Fatalf("expected ChangeClassOrdinary, got %s (%+v)", res.Class, res)
	}

	// Prohibited auto-loaded controls.
	prohibited := []string{
		"conftest.py",
		"tests/sub/CONFTEST.PY",
		"sitecustomize.py",
		"lib/usercustomize.py",
		"site-packages/evil.pth",
		"crates/core/build.rs",
		".git/hooks/pre-commit",
	}
	for _, p := range prohibited {
		r, err := eng.ClassifyDiff(pol, []oath.GitDiffEntry{
			{Status: "A", NewPath: p, NewMode: "100644"},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Class != oath.ChangeClassPolicyViolation {
			t.Errorf("prohibited %q: got %s, want policy_violation", p, r.Class)
		}
	}

	// Escaping symlinks.
	for _, tgt := range []string{"/etc/passwd", "../../secret", `C:\foo`} {
		r, err := eng.ClassifyDiff(pol, []oath.GitDiffEntry{
			{Status: "A", NewPath: "sub/link", NewMode: "120000", SymlinkTarget: tgt},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Class != oath.ChangeClassPolicyViolation || len(r.EscapingSymlinks) == 0 {
			t.Errorf("escaping symlink %q: got %s (%+v)", tgt, r.Class, r)
		}
	}

	// Case-folding and Unicode NFC/NFD collisions in manifest.
	manifest := &oath.SourceManifest{
		SchemaVersion: oath.SchemaVersionSourceManifest,
		TreeOID:       "tree1",
		Entries: []oath.SourceManifestEntry{
			{PathBase64: base64.StdEncoding.EncodeToString([]byte("Config.go")), GitMode: "100644", ObjectType: "blob"},
			{PathBase64: base64.StdEncoding.EncodeToString([]byte("config.go")), GitMode: "100644", ObjectType: "blob"},
		},
	}
	rColl, err := eng.ClassifyDiff(pol, nil, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if rColl.Class != oath.ChangeClassPolicyViolation || len(rColl.PlatformCollisions) == 0 {
		t.Fatalf("expected case-folding collision violation, got %+v", rColl)
	}

	manifestUni := &oath.SourceManifest{
		SchemaVersion: oath.SchemaVersionSourceManifest,
		TreeOID:       "tree2",
		Entries: []oath.SourceManifestEntry{
			{PathBase64: base64.StdEncoding.EncodeToString([]byte("caf\u00e9.go")), GitMode: "100644", ObjectType: "blob"},
			{PathBase64: base64.StdEncoding.EncodeToString([]byte("cafe\u0301.go")), GitMode: "100644", ObjectType: "blob"},
		},
	}
	rUni, err := eng.ClassifyDiff(pol, nil, manifestUni)
	if err != nil {
		t.Fatal(err)
	}
	if rUni.Class != oath.ChangeClassPolicyViolation || len(rUni.PlatformCollisions) == 0 {
		t.Fatalf("expected Unicode NFC/NFD collision violation, got %+v", rUni)
	}

	// Control files & spec_root -> ChangeClassReviewRequired.
	controls := []string{
		"go.mod", "go.sum", "go.work", "go.work.sum", ".go-version",
		"Cargo.toml", "Cargo.lock", "pyproject.toml", "package.json",
		"Makefile", "CMakeLists.txt", "cmake/FindFoo.cmake", "CTestConfig.cmake",
		"lakefile.lean", "lean-toolchain", ".gitattributes", ".gitignore",
		".github/workflows/ci.yml", ".forgejo/workflows/gate.yml",
		".oath/policy.json", ".oathrc", "vitest.e2e.config.ts",
		"infra/main.tf", "GO.MOD",
	}
	for _, cp := range controls {
		r, err := eng.ClassifyDiff(pol, []oath.GitDiffEntry{
			{Status: "M", OldPath: cp, NewPath: cp, NewMode: "100644"},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Class != oath.ChangeClassReviewRequired {
			t.Errorf("control %q: got %s, want review_required", cp, r.Class)
		}
	}

	// Rename of control file away still triggers review_required.
	rRen, err := eng.ClassifyDiff(pol, []oath.GitDiffEntry{
		{Status: "R", OldPath: "go.work", NewPath: "notes.txt", NewMode: "100644"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rRen.Class != oath.ChangeClassReviewRequired {
		t.Fatalf("renaming control file must require review, got %s", rRen.Class)
	}

	// Precedence: policy_violation beats review_required.
	rMix, err := eng.ClassifyDiff(pol, []oath.GitDiffEntry{
		{Status: "M", OldPath: "go.mod", NewPath: "go.mod", NewMode: "100644"},
		{Status: "A", NewPath: "conftest.py", NewMode: "100644"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rMix.Class != oath.ChangeClassPolicyViolation {
		t.Fatalf("policy_violation must override review_required, got %s", rMix.Class)
	}
}

func TestValidateEnrollmentR13R14(t *testing.T) {
	eng := policy.NewEngine()
	inv := &oath.Inventory{Profile: "p"}

	// Path 1: executable on B.
	mode, err := eng.ValidateEnrollment(oath.EnrollmentRequest{Profile: "p", BaselineRanOnB: true})
	if err != nil || mode != oath.EnrollmentExecutableOnB {
		t.Fatalf("expected executable_on_b, got %s %v", mode, err)
	}
	// Timeout cannot substitute (R13).
	if _, err := eng.ValidateEnrollment(oath.EnrollmentRequest{Profile: "p", BaselineRanOnB: true, BaselineTimedOut: true}); err == nil {
		t.Fatal("timeout must fail enrollment")
	}
	// Unavailable runner cannot substitute (R13).
	if _, err := eng.ValidateEnrollment(oath.EnrollmentRequest{Profile: "p"}); err == nil {
		t.Fatal("unavailable runner must fail enrollment")
	}

	// Lost baseline rejected (R14).
	if _, err := eng.ValidateEnrollment(oath.EnrollmentRequest{Profile: "p", RootManifestAbsentOnB: true, BaselineLost: true}); err == nil {
		t.Fatal("lost baseline must fail enrollment")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonBaselineUnavailable {
			t.Fatalf("expected baseline_unavailable, got %v", err)
		}
	}

	// Path 2: absent manifest alone is NOT proof.
	if _, err := eng.ValidateEnrollment(oath.EnrollmentRequest{Profile: "p", RootManifestAbsentOnB: true}); err == nil {
		t.Fatal("root manifest absent alone must NOT enroll")
	}
	// Predecessor/inherited blocks greenfield.
	if _, err := eng.ValidateEnrollment(oath.EnrollmentRequest{
		Profile: "p", RootManifestAbsentOnB: true, HasInheritedObligations: true,
		TechnicalImpossibility: true, ImpossibilityEvidence: "ev", IndependentInventory: inv,
	}); err == nil {
		t.Fatal("inherited obligations must block greenfield without migration auth")
	}
	// Candidate-derived list rejected.
	if _, err := eng.ValidateEnrollment(oath.EnrollmentRequest{
		Profile: "p", RootManifestAbsentOnB: true, TechnicalImpossibility: true,
		ImpossibilityEvidence: "ev", IndependentInventory: inv, CandidateDerivedList: true,
	}); err == nil {
		t.Fatal("candidate-derived list must be rejected")
	}
	// Valid Path 2.
	mode, err = eng.ValidateEnrollment(oath.EnrollmentRequest{
		Profile: "p", RootManifestAbsentOnB: true, TechnicalImpossibility: true,
		ImpossibilityEvidence: "new crate directory absent on B", IndependentInventory: inv,
	})
	if err != nil || mode != oath.EnrollmentGenuinelyNewArea {
		t.Fatalf("expected genuinely_new_area, got %s %v", mode, err)
	}

	// Path 3: incompatible migration.
	if _, err := eng.ValidateEnrollment(oath.EnrollmentRequest{
		Profile: "p", TechnicalImpossibility: true, ImpossibilityEvidence: "go1.27 syntax",
		IndependentInventory: inv, MigrationMappedAndAuth: false,
	}); err == nil {
		t.Fatal("unmapped migration must fail")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonMigrationUnsupported {
			t.Fatalf("expected migration_unsupported, got %v", err)
		}
	}
	mode, err = eng.ValidateEnrollment(oath.EnrollmentRequest{
		Profile: "p", TechnicalImpossibility: true, ImpossibilityEvidence: "go1.27 syntax",
		IndependentInventory: inv, MigrationMappedAndAuth: true,
	})
	if err != nil || mode != oath.EnrollmentMigration {
		t.Fatalf("expected incompatible_migration, got %s %v", mode, err)
	}
}

func TestReconcileInventoryNonDemotingR07R08R21R33(t *testing.T) {
	eng := policy.NewEngine()
	pol := mustParsePolicy(t, eng)

	highCommit := oath.AssuranceDimensions{
		MinIsolationTier:     oath.Tier3,
		RequireVerifiedTier2: true,
		OracleIndependence:   "held_out",
		EvidenceKind:         "go_test_json",
		CoverageMode:         "enumerated",
		MinBound:             100,
		ReplayRequired:       true,
		ProvenanceRequired:   true,
		FreshnessRequired:    true,
		RawDigestsRequired:   true,
	}

	baseInv := oath.Inventory{
		SchemaVersion: "oath.inv/v1",
		Profile:       "go-core",
		Platform:      "linux/amd64",
		Cases: []oath.InventoryCase{
			{ID: "pkg/TestKeep", Commitment: highCommit},
			{ID: "pkg/TestOldName", Commitment: highCommit},
			{ID: "pkg/TestRetireAbsent", Commitment: highCommit},
			{ID: "pkg/TestWinOnly", PlatformRule: oath.PlatformRule{RequiredPlatforms: []string{"windows/amd64"}}, Commitment: highCommit},
		},
	}

	// Active retired case with mandatesAbsence=false MUST keep its ORIGINAL high commitment (NEVER demoted!).
	// Absent retired case TestRetireAbsent is dropped.
	// Renamed TestOldName -> TestNewName keeps its ORIGINAL high commitment.
	// Windows-only case skipped/omitted on linux/amd64 is permitted via pre-declared rule.
	// True new case pkg/TestNewAdded is admitted with DefaultNewCaseFloor + HardFloors.
	res, err := eng.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            pol,
		TargetPlatform:    "linux/amd64",
		AcceptedInventory: baseInv,
		AuthorizedRenames: map[string]string{"pkg/TestOldName": "pkg/TestNewName"},
		AuthorizedRetires: map[string]bool{
			"pkg/TestKeep":         false, // still observed -> stays active with highCommit!
			"pkg/TestRetireAbsent": false, // absent -> cleanly dropped!
		},
		ObservedCases: []oath.ObservedCase{
			{ID: "pkg/TestKeep", Status: oath.CasePass, TerminalCount: 1, Platform: "linux/amd64", Independent: true},
			{ID: "pkg/TestNewName", Status: oath.CasePass, TerminalCount: 1, Platform: "linux/amd64", Independent: true},
			{ID: "pkg/TestNewAdded", Status: oath.CasePass, TerminalCount: 1, Platform: "linux/amd64", Independent: true},
		},
	})
	if err != nil {
		t.Fatalf("ReconcileInventory: %v", err)
	}
	if !res.Passed {
		t.Fatalf("expected Passed=true, got %+v", res)
	}

	nextByID := make(map[string]oath.InventoryCase)
	for _, c := range res.NextInventory.Cases {
		nextByID[c.ID] = c
	}
	if _, dropped := nextByID["pkg/TestRetireAbsent"]; dropped {
		t.Fatal("provably absent retired case should be removed from NextInventory")
	}
	if got := nextByID["pkg/TestKeep"].Commitment; got.MinIsolationTier != oath.Tier3 || got.MinBound != 100 || got.OracleIndependence != "held_out" {
		t.Fatalf("R08 violation: active retired case was demoted! got %+v", got)
	}
	if got := nextByID["pkg/TestNewName"].Commitment; got.MinIsolationTier != oath.Tier3 || got.MinBound != 100 {
		t.Fatalf("rename must preserve original commitment, got %+v", got)
	}
	if got := nextByID["pkg/TestNewAdded"].Commitment; got.MinIsolationTier != oath.Tier2 || got.OracleIndependence != "protected_blackbox" {
		t.Fatalf("new case should receive DefaultNewCaseFloor combined with HardFloors, got %+v", got)
	}

	// mandatesAbsence=true while case still observed MUST FAIL.
	resAbs, err := eng.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            pol,
		TargetPlatform:    "linux/amd64",
		AcceptedInventory: baseInv,
		AuthorizedRenames: map[string]string{"pkg/TestOldName": "pkg/TestNewName"},
		AuthorizedRetires: map[string]bool{"pkg/TestKeep": true},
		ObservedCases: []oath.ObservedCase{
			{ID: "pkg/TestKeep", Status: oath.CasePass, TerminalCount: 1, Platform: "linux/amd64", Independent: true},
			{ID: "pkg/TestNewName", Status: oath.CasePass, TerminalCount: 1, Platform: "linux/amd64", Independent: true},
			{ID: "pkg/TestRetireAbsent", Status: oath.CasePass, TerminalCount: 1, Platform: "linux/amd64", Independent: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resAbs.Passed || len(resAbs.FailedCases) == 0 {
		t.Fatalf("expected failure when mandatesAbsence=true case is still observed: %+v", resAbs)
	}

	// Rename collision rejected.
	if _, err := eng.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            pol,
		AcceptedInventory: baseInv,
		AuthorizedRenames: map[string]string{"pkg/TestOldName": "pkg/TestKeep"},
	}); err == nil {
		t.Fatal("expected rename collision error")
	}

	// Skip, duplicate, zero-case, and candidate-only self-report all fail.
	resBad, err := eng.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:              pol,
		TargetPlatform:      "linux/amd64",
		AcceptedInventory:   oath.Inventory{Cases: []oath.InventoryCase{{ID: "a", Commitment: highCommit}, {ID: "b", Commitment: highCommit}}},
		ObservedByCandidate: true,
		ObservedCases: []oath.ObservedCase{
			{ID: "a", Status: oath.CaseSkip, TerminalCount: 1, Independent: false},
			{ID: "b", Status: oath.CasePass, TerminalCount: 2, Independent: false},
			{ID: "", Status: oath.CasePass, TerminalCount: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resBad.Passed || len(resBad.SkippedCases) != 1 || len(resBad.DuplicateCases) != 1 || len(resBad.UnclassifiedCases) != 1 || len(resBad.DowngradeReasons) == 0 {
		t.Fatalf("expected skip+dup+unclassified+observer failures, got %+v", resBad)
	}

	// Zero-case suite when expected fails.
	resZero, err := eng.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:            pol,
		TargetPlatform:    "linux/amd64",
		AcceptedInventory: oath.Inventory{Cases: []oath.InventoryCase{{ID: "a", Commitment: highCommit}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resZero.Passed || len(resZero.MissingCases) != 1 {
		t.Fatalf("expected zero-case failure, got %+v", resZero)
	}
}

func TestCheckAssuranceDowngradeR07(t *testing.T) {
	eng := policy.NewEngine()
	committed := oath.AssuranceDimensions{
		MinIsolationTier:     oath.Tier2,
		RequireVerifiedTier2: true,
		OracleIndependence:   "protected_blackbox",
		EvidenceKind:         "go_test_json",
		CoverageMode:         "enumerated",
		MinBound:             10,
		ReplayRequired:       true,
		AllowedAssumptions:   []string{"a1"},
		AllowedAxioms:        []string{"propext", "Quot.sound"},
		QualifiedCheckers:    []string{"gotest-v1"},
		ToolchainConstraint:  "go1.27.5",
		ProofFormat:          "alethe",
		ProvenanceRequired:   true,
		FreshnessRequired:    true,
		RawDigestsRequired:   true,
	}
	hardFloor := oath.AssuranceDimensions{
		MinIsolationTier:     oath.Tier2,
		RequireVerifiedTier2: true,
		OracleIndependence:   "protected_pinned",
		MinBound:             5,
	}

	// Exact match passes.
	if f := eng.CheckAssuranceDowngrade(committed, committed, hardFloor); len(f) != 0 {
		t.Fatalf("expected no downgrade, got %+v", f)
	}

	// Greater depth/bound NEVER compensates for weaker isolation (R07).
	weakIso := committed
	weakIso.MinIsolationTier = oath.Tier1
	weakIso.MinBound = 999999
	f := eng.CheckAssuranceDowngrade(committed, weakIso, hardFloor)
	if len(f) < 2 {
		t.Fatalf("expected both committed downgrade and hard floor violation for weaker isolation, got %+v", f)
	}

	// Extra assumption / extra axiom / downgraded checker / missing replay.
	weakMulti := committed
	weakMulti.AllowedAssumptions = []string{"a1", "unapproved"}
	weakMulti.AllowedAxioms = []string{"propext", "sorryAx"}
	weakMulti.QualifiedCheckers = []string{"rogue"}
	weakMulti.ReplayRequired = false
	weakMulti.OracleIndependence = "candidate_self"
	weakMulti.CoverageMode = "sampled"
	weakMulti.ProvenanceRequired = false
	weakMulti.FreshnessRequired = false
	weakMulti.RawDigestsRequired = false
	weakMulti.ToolchainConstraint = "go1.20"
	weakMulti.ProofFormat = "none"
	weakMulti.EvidenceKind = "stdout"
	fm := eng.CheckAssuranceDowngrade(committed, weakMulti, hardFloor)
	if len(fm) < 12 {
		t.Fatalf("expected all downgraded dimensions reported, got %d: %+v", len(fm), fm)
	}
}

func TestPropertyNonDemotingInventory(t *testing.T) {
	eng := policy.NewEngine()
	pol := mustParsePolicy(t, eng)
	rng := rand.New(rand.NewSource(42))

	for iter := 0; iter < 50; iter++ {
		n := 1 + rng.Intn(8)
		cases := make([]oath.InventoryCase, n)
		obs := make([]oath.ObservedCase, 0, n+2)
		retires := make(map[string]bool)
		origTier := make(map[string]oath.IsolationTier)
		origBound := make(map[string]oath.Counter)

		for i := 0; i < n; i++ {
			id := fmt.Sprintf("pkg/Test_%d_%d", iter, i)
			tier := oath.IsolationTier(2 + rng.Intn(2))
			bound := oath.Counter(10 + rng.Intn(90))
			cases[i] = oath.InventoryCase{
				ID: id,
				Commitment: oath.AssuranceDimensions{
					MinIsolationTier:     tier,
					RequireVerifiedTier2: true,
					OracleIndependence:   "protected_blackbox",
					CoverageMode:         "enumerated",
					MinBound:             bound,
				},
			}
			origTier[id] = tier
			origBound[id] = bound
			if rng.Intn(3) == 0 {
				// Attempt non-mandating retirement while case still executes.
				retires[id] = false
			}
			obs = append(obs, oath.ObservedCase{
				ID: id, Status: oath.CasePass, TerminalCount: 1, Independent: true,
			})
		}

		res, err := eng.ReconcileInventory(oath.InventoryReconcileInput{
			Policy:            pol,
			AcceptedInventory: oath.Inventory{Cases: cases},
			AuthorizedRetires: retires,
			ObservedCases:     obs,
		})
		if err != nil {
			t.Fatalf("iter %d err: %v", iter, err)
		}
		if !res.Passed {
			t.Fatalf("iter %d expected pass, got %+v", iter, res)
		}
		for _, c := range res.NextInventory.Cases {
			if c.Commitment.MinIsolationTier < origTier[c.ID] {
				t.Fatalf("iter %d case %s isolation demoted: %d < %d", iter, c.ID, c.Commitment.MinIsolationTier, origTier[c.ID])
			}
			if c.Commitment.MinBound < origBound[c.ID] {
				t.Fatalf("iter %d case %s bound demoted: %d < %d", iter, c.ID, c.Commitment.MinBound, origBound[c.ID])
			}
		}
	}
}
