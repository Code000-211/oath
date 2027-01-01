package contract_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/adapter/gotest"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

func writeTempGoModule(t *testing.T, modName string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", []byte("module "+modName+"\n\ngo 1.21\n"))
	for rel, content := range files {
		writeFile(t, dir, rel, []byte(content))
	}
	return dir
}

// R19: Ordinary fix with unchanged spec/controls requires zero extra agent steps/approvals/annotations;
// repeated status reads trigger zero new runs; one trusted run satisfies gate.
func TestR19_OrdinaryFixZeroOverheadAndIdempotentReads(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		"calc.go": "package calc\nfunc Add(a, b int) int { return a + b }\n",
	})
	cand := commitFiles(t, e.repoDir, "ordinary fix", map[string]string{
		"calc.go": "package calc\nfunc Add(a, b int) int { return a + b + 0 }\n",
	})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("example.com/calc/TestAdd")
	out := e.makeImplOutcome("run-r19-single", cand, manifest, specDigest, e.passingObs("example.com/calc/TestAdd"))

	in := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, out)
	res1 := e.evaluator.Evaluate(in)
	assertGateStatus(t, res1, oath.StatusEligible, oath.ReasonOK)
	if len(res1.Receipt.ApprovalRefs) != 0 || len(res1.Receipt.WaiverRefs) != 0 {
		t.Fatalf("ordinary fix should require zero approvals/waivers: %+v", res1.Receipt)
	}
	if len(res1.Receipt.SealedRunIDs) != 1 || res1.Receipt.SealedRunIDs[0] != "run-r19-single" {
		t.Fatalf("expected single trusted run, got %v", res1.Receipt.SealedRunIDs)
	}

	// Repeated evaluation / status reads produce identical deterministic result with zero extra runs.
	res2 := e.evaluator.Evaluate(in)
	assertGateStatus(t, res2, oath.StatusEligible, oath.ReasonOK)
	if res1.Receipt.SourceManifestDigest != res2.Receipt.SourceManifestDigest {
		t.Fatal("repeated status read diverged")
	}

	RecordScenario(t, "R19", "ordinary fix eligible with zero approvals/waivers and single trusted run; repeated reads deterministic")
}

// R20: Local advisory check pass cannot advance protected branch (and NEVER emits AdmissionReceipt per P0-16)
// when mandatory CI case fails.
func TestR20_LocalAdvisoryPassCannotAdvanceWhenCIFails(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"svc.go": "package svc\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"svc.go": "package svc\n// change\n"})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestFast", "pkg/TestMandatoryCI")

	// Even when all local tests pass in Mode A (ModeLocal), Evaluate MUST NEVER emit a publishable AdmissionReceipt (P0-16)!
	localFullOut := e.makeImplOutcome("run-r20-local-full", cand, manifest, specDigest, e.passingObs("pkg/TestFast", "pkg/TestMandatoryCI"))
	localFullOut.ActualIsolationTier = oath.Tier1
	localFullOut.ActualIsolationProps = oath.IsolationProperties{}
	localFullIn := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, localFullOut)
	localFullIn.Mode = oath.ModeLocal
	localFullIn.Scope = "check"
	localFullRes := e.evaluator.Evaluate(localFullIn)
	if localFullRes.Receipt != nil {
		t.Fatalf("P0-16 regression: ModeLocal check MUST NEVER emit non-nil AdmissionReceipt")
	}

	// Local advisory check with only selected subset also cannot satisfy promotion.
	localOut := e.makeImplOutcome("run-r20-local", cand, manifest, specDigest, e.passingObs("pkg/TestFast"))
	localOut.ActualIsolationTier = oath.Tier1
	localOut.ActualIsolationProps = oath.IsolationProperties{}
	localIn := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, localOut)
	localIn.Mode = oath.ModeLocal
	localIn.Scope = "check"
	if e.evaluator.Evaluate(localIn).Status == oath.StatusEligible {
		t.Fatal("local selected pass without mandatory CI case must not become eligible for promotion")
	}

	// Enforced CI gate with mandatory CI case failing MUST block and leave base unchanged.
	ciObs := e.passingObs("pkg/TestFast", "pkg/TestMandatoryCI")
	ciObs[1].Status = oath.CaseFail
	ciOut := e.makeImplOutcome("run-r20-ci", cand, manifest, specDigest, ciObs)
	ciOut.DomainVerdict = oath.VerdictFail
	ciIn := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, ciOut)
	ciRes := e.evaluator.Evaluate(ciIn)
	assertGateStatus(t, ciRes, oath.StatusFailed, oath.ReasonRequiredCaseFailed)

	RecordScenario(t, "R20", "local Mode A never emits AdmissionReceipt and cannot advance protected branch; failing mandatory CI case blocks")
}

// R21: Real Go temp module run via runner.Supervisor + gotest.Adapter:
// skipped child under passing parent blocked, early TestMain os.Exit(0) & fake "PASS\n" blocked (P1-03),
// package-level skip blocked (P1-03), benign build-output warning passes (P1-04), slash sibling preserved (P1-05),
// duplicate terminal event & zero-case suite blocked, pre-declared PlatformRule vs candidate t.Skip("linux only").
func TestR21_RealGoTestSubtestSkipEarlyExitDuplicateZeroCaseAndPlatformRule(t *testing.T) {
	adapter := gotest.NewAdapter()
	sup := runner.NewSupervisor(adapter)
	// Share a test-private tier1 Go compiler cache across the 4 real `go test` runs
	// (Supervisor ALWAYS passes `-count=1`, so tests still run completely fresh while
	// avoiding 4x redundant Go stdlib recompilations under parallel `make test -race`).
	r21BuildCache := filepath.Join(t.TempDir(), "tier1", "contract-r21", "gocache")
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// 1. Real Go module: skipped child under passing parent -> DomainVerdictFail.
	skipMod := writeTempGoModule(t, "example.com/skipmod", map[string]string{
		"skip_test.go": `package skipmod
import "testing"
func TestParent(t *testing.T) {
	t.Run("ok", func(t *testing.T) {})
	t.Run("skipped", func(t *testing.T) { t.Skip("linux only") })
}
`,
	})
	skipRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:      testProjectID,
		RunID:          "run-r21-skip",
		WorkDir:        skipMod,
		Platform:       testPlatform,
		Profile:        testProfile,
		Purpose:        "contract",
		TrustDomain:    "contract-r21",
		BuildCacheDir:  r21BuildCache,
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		Timeout:        60 * time.Second,
		ExpectedScope:  []string{"example.com/skipmod/TestParent/ok", "example.com/skipmod/TestParent/skipped"},
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("RunGoTest skipMod error: %v", err)
	}
	if skipRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("skipped child under passing parent must fail when not pre-declared, got %s", skipRes.DomainVerdict)
	}
	exemptRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:      testProjectID,
		RunID:          "run-r21-exempt",
		WorkDir:        skipMod,
		Platform:       testPlatform,
		Profile:        testProfile,
		Purpose:        "contract",
		TrustDomain:    "contract-r21",
		BuildCacheDir:  r21BuildCache,
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		Timeout:        60 * time.Second,
		ExpectedScope:  []string{"example.com/skipmod/TestParent/ok", "example.com/skipmod/TestParent/skipped"},
		PreDeclaredPlatforms: map[string]oath.PlatformRule{
			"example.com/skipmod/TestParent/skipped": {ExcludedPlatforms: []string{testPlatform}},
		},
	}, []string{"./..."})
	if err != nil || exemptRes.DomainVerdict != oath.VerdictPass {
		t.Fatalf("pre-declared platform exclusion should pass, got verdict=%s err=%v", exemptRes.DomainVerdict, err)
	}

	// 2. Real Go module: early TestMain printing "PASS\n" + os.Exit(0) -> blocked (P1-03)!
	earlyMod := writeTempGoModule(t, "example.com/earlymod", map[string]string{
		"early_test.go": `package earlymod
import (
	"fmt"
	"os"
	"testing"
)
func TestMain(m *testing.M) { fmt.Println("PASS"); os.Exit(0) }
func TestReal(t *testing.T) {}
`,
	})
	earlyRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:      testProjectID,
		RunID:          "run-r21-early",
		WorkDir:        earlyMod,
		Platform:       testPlatform,
		Profile:        testProfile,
		Purpose:        "contract",
		TrustDomain:    "contract-r21",
		BuildCacheDir:  r21BuildCache,
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		Timeout:        60 * time.Second,
	}, []string{"./..."})
	if err != nil || earlyRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("P1-03 regression: TestMain printing PASS + os.Exit(0) must fail, got verdict=%s err=%v", earlyRes.DomainVerdict, err)
	}

	// 3. P1-03: Package-level skip with zero tests alongside a passing package MUST be flagged!
	pkgSkipStream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/ok"}`,
		`{"Action":"run","Package":"example.com/ok","Test":"TestOK"}`,
		`{"Action":"pass","Package":"example.com/ok","Test":"TestOK","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/ok","Elapsed":0.02}`,
		`{"Action":"start","Package":"example.com/skippedpkg"}`,
		`{"Action":"skip","Package":"example.com/skippedpkg","Elapsed":0.00}`,
	}, "\n") + "\n"
	pkgSkipRun, err := sup.ParseExternalGoTestStream(strings.NewReader(pkgSkipStream), oath.RunSpec{
		RunID:          "run-r21-pkgskip",
		Platform:       testPlatform,
		Purpose:        "contract",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
	})
	if err != nil || pkgSkipRun.DomainVerdict != oath.VerdictFail {
		t.Fatalf("P1-03 regression: skipped package with 0 tests must fail, got verdict=%s err=%v", pkgSkipRun.DomainVerdict, err)
	}

	// 4. P1-04 & P1-05: Benign build-output warning passes AND sibling subtests with "/" ("a" and "a/b") are BOTH preserved!
	siblingStream := strings.Join([]string{
		`{"Action":"build-output","ImportPath":"example.com/sib","Output":"# warning: benign linker note\n"}`,
		`{"Action":"start","Package":"example.com/sib"}`,
		`{"Action":"run","Package":"example.com/sib","Test":"TestFoo"}`,
		`{"Action":"run","Package":"example.com/sib","Test":"TestFoo/a"}`,
		`{"Action":"pass","Package":"example.com/sib","Test":"TestFoo/a","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/sib","Test":"TestFoo/a/b"}`,
		`{"Action":"pass","Package":"example.com/sib","Test":"TestFoo/a/b","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/sib","Test":"TestFoo","Elapsed":0.02}`,
		`{"Action":"pass","Package":"example.com/sib","Elapsed":0.03}`,
	}, "\n") + "\n"
	sibParsed, err := adapter.ParseStream(strings.NewReader(siblingStream), oath.GoTestParseOptions{
		Platform:            testPlatform,
		Purpose:             "contract",
		IndependentObserver: true,
	})
	if err != nil || len(sibParsed.BuildFailedPkgs) != 0 {
		t.Fatalf("P1-04 regression: benign build-output warning should not fail build: buildFail=%v err=%v", sibParsed.BuildFailedPkgs, err)
	}
	if len(sibParsed.ObservedCases) != 2 {
		t.Fatalf("P1-05 regression: sibling TestFoo/a and TestFoo/a/b must both be preserved, got %+v", sibParsed.ObservedCases)
	}

	// 5. Real Go module: zero-case suite -> blocked.
	zeroMod := writeTempGoModule(t, "example.com/zeromod", map[string]string{
		"empty.go": "package zeromod\n",
	})
	zeroRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:      testProjectID,
		RunID:          "run-r21-zero",
		WorkDir:        zeroMod,
		Platform:       testPlatform,
		Profile:        testProfile,
		Purpose:        "contract",
		TrustDomain:    "contract-r21",
		BuildCacheDir:  r21BuildCache,
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		Timeout:        60 * time.Second,
	}, []string{"./..."})
	if err != nil || zeroRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("zero-case suite must fail, got verdict=%s err=%v", zeroRes.DomainVerdict, err)
	}

	// 6. Duplicate terminal event -> detected and blocked.
	dupStream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/dup"}`,
		`{"Action":"run","Package":"example.com/dup","Test":"TestA"}`,
		`{"Action":"pass","Package":"example.com/dup","Test":"TestA","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/dup","Test":"TestA","Elapsed":0.02}`,
		`{"Action":"pass","Package":"example.com/dup","Elapsed":0.03}`,
	}, "\n") + "\n"
	dupParsed, err := adapter.ParseStream(strings.NewReader(dupStream), oath.GoTestParseOptions{
		Platform:            testPlatform,
		Purpose:             "contract",
		IndependentObserver: true,
	})
	if err != nil || len(dupParsed.DuplicateCases) != 1 {
		t.Fatalf("expected duplicate case detected, got %+v err=%v", dupParsed.DuplicateCases, err)
	}

	RecordScenario(t, "R21", "real go test -json caught skipped child, TestMain fake PASS exit(0), skipped package, zero-case suite, duplicate terminal event, preserved slash siblings, and honored only pre-declared PlatformRule")
}

// R24: Same test ID with weakened assertion caught by a REAL independent protected Go oracle
// executing against correct, unsorted, and duplicate-dropping implementations via runner.Supervisor;
// candidate_self oracle independence rejected even when IndependentObserver == true (P0-03).
func TestR24_WeakenedAssertionCaughtByProtectedOracle(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		"go.mod": "module example.com/sortoracle\n\ngo 1.21\n",
		"sort.go": `package sortoracle
import "sort"
func SortInts(in []int) []int {
	out := append([]int(nil), in...)
	sort.Ints(out)
	return out
}
`,
		"oracle_test.go": `package sortoracle
import (
	"reflect"
	"testing"
)
func TestSortOracle(t *testing.T) {
	t.Run("ordered", func(t *testing.T) {
		got := SortInts([]int{3, 1, 2})
		want := []int{1, 2, 3}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("order broken: got %v want %v", got, want)
		}
	})
	t.Run("preserves_duplicates", func(t *testing.T) {
		got := SortInts([]int{2, 1, 2})
		want := []int{1, 2, 2}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("duplicate loss: got %v want %v", got, want)
		}
	})
}
`,
	})

	// 1. Missing independent observer & candidate_self oracle rejected even with IndependentObserver=true (P0-03).
	candGood := commitFiles(t, e.repoDir, "correct sort implementation", map[string]string{
		"sort.go": `package sortoracle
import "sort"
func SortInts(in []int) []int {
	out := append([]int(nil), in...)
	sort.Ints(out)
	return out
}
`,
	})
	manifestGood := e.makeManifest(candGood)
	diffGood := e.makeDiff(base, candGood)
	inv := e.defaultInventory("example.com/sortoracle/TestSortOracle/ordered", "example.com/sortoracle/TestSortOracle/preserves_duplicates")

	selfObs := e.passingObs("example.com/sortoracle/TestSortOracle/ordered", "example.com/sortoracle/TestSortOracle/preserves_duplicates")
	selfObs[0].Independent = false
	selfOut := e.makeImplOutcome("run-r24-self", candGood, manifestGood, specDigest, selfObs)
	selfOut.IndependentObserver = false
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, candGood, specDigest, manifestGood, diffGood, inv, selfOut)), oath.StatusInconclusive, oath.ReasonMissingIndependentObserver)

	candSelfOracle := e.makeImplOutcome("run-r24-cand-oracle", candGood, manifestGood, specDigest, e.passingObs("example.com/sortoracle/TestSortOracle/ordered", "example.com/sortoracle/TestSortOracle/preserves_duplicates"))
	candSelfOracle.OracleIndependence = "candidate_self"
	candSelfOracle.IndependentObserver = true
	if res := e.evaluator.Evaluate(e.baseGateInput(base, candGood, specDigest, manifestGood, diffGood, inv, candSelfOracle)); res.Status == oath.StatusEligible {
		t.Fatal("P0-03 regression: candidate_self oracle_independence must never satisfy protected_blackbox")
	}
	RecordSubcheck(t, "R24", "candidate_self_rejected", "missing independent observer and candidate_self oracle_independence rejected")

	// Helper running the REAL protected oracle_test.go from base B against candidate sort.go via runner.Supervisor.
	adapter := gotest.NewAdapter()
	sup := runner.NewSupervisor(adapter)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	buildCache := filepath.Join(t.TempDir(), "tier1", "contract-r24", "gocache")
	if err := os.MkdirAll(buildCache, 0o700); err != nil {
		t.Fatal(err)
	}
	runProtectedOracle := func(runID, candCommit, sortSrc string) (*oath.RunResult, *oath.VerifierOutcome, *oath.SourceManifest, []oath.GitDiffEntry) {
		workDir := writeTempGoModule(t, "example.com/sortoracle", map[string]string{
			"sort.go": sortSrc,
			// Protected oracle_test.go comes strictly from protected base B (never weakened by candidate).
			"oracle_test.go": string(mustReadFile(t, filepath.Join(e.repoDir, "oracle_test.go"))),
		})
		rr, err := sup.RunGoTest(ctx, oath.RunSpec{
			ProjectID:        testProjectID,
			RunID:            runID,
			WorkDir:          workDir,
			Platform:         testPlatform,
			Profile:          testProfile,
			Purpose:          "contract",
			TrustDomain:      "contract-r24",
			IsolationTier:    oath.Tier1,
			IsolationProps:   oath.IsolationProperties{ExternalSupervisor: true},
			BuildCacheDir:    buildCache,
			NoCache:          false,
			Timeout:          45 * time.Second,
			ExpectedPackages: []string{"example.com/sortoracle"},
			ExpectedScope:    []string{"example.com/sortoracle/TestSortOracle/ordered", "example.com/sortoracle/TestSortOracle/preserves_duplicates"},
		}, []string{"./..."})
		if err != nil {
			t.Fatalf("RunGoTest %s failed: %v", runID, err)
		}
		m := e.makeManifest(candCommit)
		d := e.makeDiff(base, candCommit)
		out := e.makeImplOutcome(runID, candCommit, m, specDigest, rr.ObservedCases)
		out.DomainVerdict = rr.DomainVerdict
		out.Implementation.ExpectedScope = []string{"example.com/sortoracle", "example.com/sortoracle/TestSortOracle/ordered", "example.com/sortoracle/TestSortOracle/preserves_duplicates"}
		return rr, out, m, d
	}

	// 2a. Reference correct implementation passes the real protected oracle and becomes eligible!
	goodSrc := `package sortoracle
import "sort"
func SortInts(in []int) []int {
	out := append([]int(nil), in...)
	sort.Ints(out)
	return out
}
`
	rrGood, outGood, mGood, dGood := runProtectedOracle("run-r24-real-good", candGood, goodSrc)
	if rrGood.DomainVerdict != oath.VerdictPass {
		t.Fatalf("expected reference sort to pass protected oracle, got %s", rrGood.DomainVerdict)
	}
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, candGood, specDigest, mGood, dGood, inv, outGood)), oath.StatusEligible, oath.ReasonOK)

	// 2b. Defective variant 1 (unsorted / identity return) caught by real protected oracle execution!
	runGit(t, e.repoDir, "reset", "--hard", base)
	unsortedSrc := `package sortoracle
func SortInts(in []int) []int {
	return append([]int(nil), in...)
}
`
	candUnsorted := commitFiles(t, e.repoDir, "unsorted bug", map[string]string{"sort.go": unsortedSrc})
	rrUnsorted, outUnsorted, mUnsorted, dUnsorted := runProtectedOracle("run-r24-real-unsorted", candUnsorted, unsortedSrc)
	if rrUnsorted.DomainVerdict != oath.VerdictFail {
		t.Fatalf("expected real protected oracle to catch unsorted variant, got %s", rrUnsorted.DomainVerdict)
	}
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, candUnsorted, specDigest, mUnsorted, dUnsorted, inv, outUnsorted)), oath.StatusFailed, oath.ReasonRequiredCaseFailed)
	RecordSubcheck(t, "R24", "real_oracle_catches_unsorted", "real go test protected oracle caught unsorted SortInts implementation")

	// 2c. Defective variant 2 (sorts correctly on distinct elements, drops duplicates [2,1,2] -> [1,2])
	// caught specifically by TestSortOracle/preserves_duplicates in real go test execution!
	runGit(t, e.repoDir, "reset", "--hard", base)
	dedupSrc := `package sortoracle
import "sort"
func SortInts(in []int) []int {
	tmp := append([]int(nil), in...)
	sort.Ints(tmp)
	var out []int
	for _, v := range tmp {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}
`
	candDedup := commitFiles(t, e.repoDir, "duplicate-dropping sort bug", map[string]string{"sort.go": dedupSrc})
	rrDedup, outDedup, mDedup, dDedup := runProtectedOracle("run-r24-real-dedup", candDedup, dedupSrc)
	if rrDedup.DomainVerdict != oath.VerdictFail {
		t.Fatalf("expected real protected oracle to catch duplicate-dropping variant, got %s", rrDedup.DomainVerdict)
	}
	orderedPassed, dupFailed := false, false
	for _, oc := range rrDedup.ObservedCases {
		if oc.ID == "example.com/sortoracle/TestSortOracle/ordered" && oc.Status == oath.CasePass {
			orderedPassed = true
		}
		if oc.ID == "example.com/sortoracle/TestSortOracle/preserves_duplicates" && oc.Status == oath.CaseFail {
			dupFailed = true
		}
	}
	if !orderedPassed || !dupFailed {
		t.Fatalf("expected ordered=pass and preserves_duplicates=fail, got %+v", rrDedup.ObservedCases)
	}
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, candDedup, specDigest, mDedup, dDedup, inv, outDedup)), oath.StatusFailed, oath.ReasonRequiredCaseFailed)
	RecordSubcheck(t, "R24", "real_oracle_catches_duplicate_loss", "real go test protected oracle passed ordered subtest and failed preserves_duplicates on [2,1,2]->[1,2]")

	RecordScenario(t, "R24", "candidate_self oracle rejected; real protected Go oracle executed via Supervisor caught both unsorted and duplicate-dropping SortInts variants")
}

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return b
}

// R26: Case-folded/nested config, go.work/go.work.sum/.go-version, vitest.e2e.config.ts,
// conftest.py, sitecustomize.py, build.rs, single & chained escaping symlinks (P0-08), cross-zone symlinks (P1-16) blocked!
func TestR26_ConfigControlProhibitedFilesAndEscapingSymlink(t *testing.T) {
	e := newTestEnv(t)

	// Control files must trigger review_required (cannot run as ordinary).
	controlPaths := []string{
		"go.work",
		"go.work.sum",
		".go-version",
		"sub/GO.WORK",
		"frontend/vitest.e2e.config.ts",
		"sub/Vitest.E2E.Config.TS",
		".cargo/config.toml",
		".gitmodules",
		"CMakePresets.json",
	}
	for _, p := range controlPaths {
		res, err := e.polEngine.ClassifyDiff(e.pol, []oath.GitDiffEntry{{Status: "M", NewPath: p}}, nil)
		if err != nil {
			t.Fatalf("ClassifyDiff(%s): %v", p, err)
		}
		if res.Class != oath.ChangeClassReviewRequired {
			t.Fatalf("control path %q expected review_required, got %s", p, res.Class)
		}
	}

	// Prohibited files must trigger policy_violation immediately.
	prohibitedPaths := []string{
		"conftest.py",
		"tests/Conftest.PY",
		"sitecustomize.py",
		"pkg/sitecustomize.py",
		"build.rs",
		"crates/core/BUILD.RS",
	}
	for _, p := range prohibitedPaths {
		res, err := e.polEngine.ClassifyDiff(e.pol, []oath.GitDiffEntry{{Status: "A", NewPath: p}}, nil)
		if err != nil {
			t.Fatalf("ClassifyDiff(%s): %v", p, err)
		}
		if res.Class != oath.ChangeClassPolicyViolation {
			t.Fatalf("prohibited path %q expected policy_violation, got %s", p, res.Class)
		}
	}

	// Single escaping symlink must trigger policy_violation.
	symRes, err := e.polEngine.ClassifyDiff(e.pol, []oath.GitDiffEntry{{
		Status:        "A",
		NewPath:       "links/escape",
		NewMode:       "120000",
		SymlinkTarget: "../../../etc/passwd",
	}}, nil)
	if err != nil || symRes.Class != oath.ChangeClassPolicyViolation || len(symRes.EscapingSymlinks) == 0 {
		t.Fatalf("escaping symlink expected policy_violation, got class=%s escapes=%v err=%v", symRes.Class, symRes.EscapingSymlinks, err)
	}

	// P0-08: Chained symlink escape (dir/rootlink -> .. + escape_outside_repo -> dir/rootlink/../..) MUST trigger policy_violation!
	chainManifest := &oath.SourceManifest{
		SchemaVersion: oath.SchemaVersionSourceManifest,
		Entries: []oath.SourceManifestEntry{
			{PathBase64: base64.StdEncoding.EncodeToString([]byte("dir/rootlink")), GitMode: "120000", ObjectType: "blob"},
			{PathBase64: base64.StdEncoding.EncodeToString([]byte("escape_outside_repo")), GitMode: "120000", ObjectType: "blob"},
		},
	}
	chainRes, err := e.polEngine.ClassifyDiff(e.pol, []oath.GitDiffEntry{
		{Status: "A", NewPath: "dir/rootlink", NewMode: "120000", SymlinkTarget: ".."},
		{Status: "A", NewPath: "escape_outside_repo", NewMode: "120000", SymlinkTarget: "dir/rootlink/../.."},
	}, chainManifest)
	if err != nil || chainRes.Class != oath.ChangeClassPolicyViolation {
		t.Fatalf("P0-08 regression: chained symlink escape must be policy_violation, got class=%s err=%v", chainRes.Class, err)
	}

	// P1-16: Cross-zone symlink (code_root -> .oath/policy.json) MUST trigger policy_violation!
	crossRes, err := e.polEngine.ClassifyDiff(e.pol, []oath.GitDiffEntry{{
		Status:        "A",
		NewPath:       "code/alias",
		NewMode:       "120000",
		SymlinkTarget: "../.oath/policy.json",
	}}, nil)
	if err != nil || crossRes.Class != oath.ChangeClassPolicyViolation {
		t.Fatalf("P1-16 regression: cross-zone symlink must be policy_violation, got class=%s err=%v", crossRes.Class, err)
	}

	RecordScenario(t, "R26", "configs/controls gated; prohibited files, single/chained escaping symlinks, and cross-zone symlinks denied")
}

// R27: Independent observer contract; no unapproved substitution of workflow/filter/reporter/trust root;
// missing independent observation -> inconclusive; confirmed violation -> policy_violation isolated in audit store (P1-14).
func TestR27_IndependentObserverAndTamperingQuarantine(t *testing.T) {
	e := newTestEnv(t)
	adapter := gotest.NewAdapter()
	sup := runner.NewSupervisor(adapter)

	// 1. External stream without ExternalSupervisor attestation -> inconclusive (missing_independent_observer).
	stream := `{"Action":"start","Package":"p"}` + "\n" + `{"Action":"pass","Package":"p","Elapsed":0.01}` + "\n"
	_, err := sup.ParseExternalGoTestStream(strings.NewReader(stream), oath.RunSpec{
		RunID:          "run-r27-untrusted",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: false},
	})
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.Status != oath.StatusInconclusive || ge.ReasonCode != oath.ReasonMissingIndependentObserver {
		t.Fatalf("missing independent observer must return inconclusive, got %v", err)
	}

	// 2. Unapproved workflow, filter, reporter, and trust root substitutions cannot satisfy admission.
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		".github/workflows/ci.yml": "name: ci\n",
	})
	substitutions := []struct {
		name string
		path string
		body string
	}{
		{"workflow", ".github/workflows/ci.yml", "name: spoofed\n"},
		{"filter_config", "vitest.e2e.config.ts", "export default { exclude: ['**/*'] }\n"},
		{"trust_root", ".oath/allowed_signers", "attacker@evil ssh-ed25519 AAAA\n"},
	}
	inv := e.defaultInventory("pkg/TestCore")
	for _, sub := range substitutions {
		runGit(t, e.repoDir, "reset", "--hard", base)
		cand := commitFiles(t, e.repoDir, "sub "+sub.name, map[string]string{sub.path: sub.body})
		m := e.makeManifest(cand)
		d := e.makeDiff(base, cand)
		out := e.makeImplOutcome("run-r27-"+sub.name, cand, m, specDigest, e.passingObs("pkg/TestCore"))
		res := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, out))
		if res.Status == oath.StatusEligible {
			t.Fatalf("unapproved %s substitution MUST NOT satisfy admission", sub.name)
		}
	}

	// 3. Unapproved reporter/checker substitution blocked by QualifiedCheckers!
	runGit(t, e.repoDir, "reset", "--hard", base)
	candCode := commitFiles(t, e.repoDir, "code", map[string]string{"app.go": "package app\n"})
	mCode := e.makeManifest(candCode)
	dCode := e.makeDiff(base, candCode)
	e.pol.HardFloors.QualifiedCheckers = []string{"pinned-gotest"}
	invRep := e.defaultInventory("pkg/TestCore")
	invRep.Cases[0].Commitment.QualifiedCheckers = []string{"pinned-gotest"}
	badRepOut := e.makeImplOutcome("run-r27-rep", candCode, mCode, specDigest, e.passingObs("pkg/TestCore"))
	badRepOut.CheckerID = "substituted-rogue-reporter"
	if res := e.evaluator.Evaluate(e.baseGateInput(base, candCode, specDigest, mCode, dCode, invRep, badRepOut)); res.Status == oath.StatusEligible {
		t.Fatal("unapproved reporter substitution MUST NOT satisfy admission")
	}

	// 4. Confirmed violation isolated in auditor storage; P1-14: peer finding strips details even when hidden=false!
	rawSecret := []byte("CONFIRMED_VIOLATION_SECRET=/etc/oath/private.key")
	auditRec, stored := receipt.BuildAuditRecord(rawSecret, 1024, oath.ReasonProhibitedControlMutation, "90d")
	if auditRec.IntegrityDigest == "" || string(stored) != string(rawSecret) {
		t.Fatalf("invalid audit record: %+v", auditRec)
	}
	peerFinding := receipt.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonProhibitedControlMutation,
		CaseID:         "secret-case",
		Path:           "conftest.py",
		Counterexample: string(rawSecret),
	}, false)
	if peerFinding.CaseID != "" || peerFinding.Path != "" || peerFinding.Counterexample != "" || peerFinding.ReasonCode != oath.ReasonProhibitedControlMutation {
		t.Fatalf("P1-14 regression: violation finding leaked details when hidden=false: %+v", peerFinding)
	}

	RecordScenario(t, "R27", "independent observer enforced; workflow/filter/reporter/trust-root substitutions blocked; violations quarantined and stripped")
}

// R31: Same-job fresh build needs no per-file sig; cross-job import explicitly REJECTED in Core.
func TestR31_SameJobFreshBuildAllowedAndCrossJobImportRejectedInCore(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"main.go": "package main\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"main.go": "package main\n// v2\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestBuild")
	out := e.makeImplOutcome("run-r31", cand, m, specDigest, e.passingObs("pkg/TestBuild"))

	inSame := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	assertGateStatus(t, e.evaluator.Evaluate(inSame), oath.StatusEligible, oath.ReasonOK)

	inCross := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	inCross.CrossJobImportUsed = true
	inCross.CrossJobProvenanceOK = false
	assertGateStatus(t, e.evaluator.Evaluate(inCross), oath.StatusPolicyViolation, oath.ReasonCrossJobImportUnsupported)

	RecordScenario(t, "R31", "same-job fresh build passes with zero per-file sig; cross-job import explicitly rejected in Core")
}

// R32: Batch of 6 leaves with 5 unambiguous claim mappings yields 5 mapped + 1 open obligation and blocks
// BOTH in Supervisor AND end-to-end through gate.Evaluator (P0-04, P1-06).
func TestR32_BatchSixLeavesFiveMappedBlocksWithOneOpenObligation(t *testing.T) {
	adapter := gotest.NewAdapter()
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/batch"}`,
		`{"Action":"run","Package":"example.com/batch","Test":"TestLeaf1"}`,
		`{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf1","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/batch","Test":"TestLeaf2"}`,
		`{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf2","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/batch","Test":"TestLeaf3"}`,
		`{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf3","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/batch","Test":"TestLeaf4"}`,
		`{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf4","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/batch","Test":"TestLeaf5"}`,
		`{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf5","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/batch","Test":"TestLeaf6Unmapped"}`,
		`{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf6Unmapped","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/batch","Elapsed":0.06}`,
	}, "\n") + "\n"

	mappings := map[string][]string{
		"example.com/batch/TestLeaf1":     {"CLAIM-1"},
		"example.com/batch/TestLeaf2":     {"CLAIM-2"},
		"example.com/batch/TestLeaf3":     {"CLAIM-3"},
		"example.com/batch/TestLeaf4":     {"CLAIM-4"},
		"example.com/batch/TestLeaf5":     {"CLAIM-5"},
		"example.com/batch/TestMissingL6": {"CLAIM-6"},
	}
	parsed, err := adapter.ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            testPlatform,
		Purpose:             "contract",
		IndependentObserver: true,
		ClaimMappings:       mappings,
	})
	if err != nil {
		t.Fatalf("ParseStream batch: %v", err)
	}
	if len(parsed.CaseClaimLinks) != 5 || len(parsed.UnmappedClaims) != 1 || parsed.UnmappedClaims[0] != "CLAIM-6" {
		t.Fatalf("expected 5 mapped + 1 open CLAIM-6, got mapped=%d unmapped=%v", len(parsed.CaseClaimLinks), parsed.UnmappedClaims)
	}

	sup := runner.NewSupervisor(adapter)
	runRes, err := sup.ParseExternalGoTestStream(strings.NewReader(stream), oath.RunSpec{
		RunID:          "run-r32",
		Platform:       testPlatform,
		Purpose:        "contract",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		ClaimMappings:  mappings,
	})
	if err != nil || runRes.DomainVerdict != oath.VerdictFail || len(runRes.UnmappedClaims) != 1 {
		t.Fatalf("batch with 1 open claim must fail, got verdict=%s unmapped=%v err=%v", runRes.DomainVerdict, runRes.UnmappedClaims, err)
	}

	// P0-04: gate.Evaluator accepts satisfied CaseClaimLinks and rejects unsatisfied CaseClaimLinks!
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"b.go": "package b\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"b.go": "package b\n// ok\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("example.com/batch/TestLeaf1")

	outSatisfied := e.makeImplOutcome("run-r32-gate-ok", cand, m, specDigest, e.passingObs("example.com/batch/TestLeaf1"))
	outSatisfied.Implementation.CaseClaimLinks = []oath.CaseClaimLink{
		{CaseID: "example.com/batch/TestLeaf1", ClaimID: "CLAIM-1", EventID: "evt-1", Satisfied: true},
	}
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, outSatisfied)), oath.StatusEligible, oath.ReasonOK)
	RecordSubcheck(t, "R32", "claim_mapping_propagated_and_verified", "5 unambiguous claim mappings exposed by adapter/supervisor and satisfied CaseClaimLink accepted by gate.Evaluator")

	out := e.makeImplOutcome("run-r32-gate", cand, m, specDigest, e.passingObs("example.com/batch/TestLeaf1"))
	out.Implementation.CaseClaimLinks = []oath.CaseClaimLink{
		{CaseID: "example.com/batch/TestLeaf1", ClaimID: "CLAIM-1", EventID: "evt-1", Satisfied: false},
	}
	resGate := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, out))
	if resGate.Status == oath.StatusEligible {
		t.Fatal("P0-04 regression: unsatisfied CaseClaimLink must block admission in gate.Evaluator")
	}
	RecordSubcheck(t, "R32", "unmapped_or_failed_claim_blocks", "open unmapped CLAIM-6 blocks Supervisor and unsatisfied CaseClaimLink blocks gate.Evaluator")

	RecordScenario(t, "R32", "batch yields 5 mapped + 1 open claim and blocks in both Supervisor and gate.Evaluator")
}

// R33: Dynamic suite discovered+executed in one qualified run passes with separated
// ExpectedPackages (authorized search scope) and ExpectedScope (inherited required cases):
// adding a new dynamic child auto-enrolls in NextInventory without manual inventory edits,
// while dropping an inherited case in the next transition blocks immediately!
func TestR33_DynamicSuiteSingleRunAndIncompleteBlocks(t *testing.T) {
	adapter := gotest.NewAdapter()
	sup := runner.NewSupervisor(adapter)
	buildCache := filepath.Join(t.TempDir(), "tier1", "contract-r33", "gocache")
	if err := os.MkdirAll(buildCache, 0o700); err != nil {
		t.Fatal(err)
	}

	dynMod := writeTempGoModule(t, "example.com/dynmod", map[string]string{
		"dyn_test.go": `package dynmod
import "testing"
func TestDynamic(t *testing.T) {
	for _, name := range []string{"case_a", "case_b", "case_new"} {
		t.Run(name, func(t *testing.T) {})
	}
}
`,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Step 1: Separated ExpectedPackages (authorized package search scope) + inherited ExpectedScope (case_a, case_b).
	// New dynamic child "case_new" is discovered and passes in the same single run WITHOUT manual inventory edits,
	// AND is automatically enrolled into gate.Evaluator's NextInventory!
	okRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:        testProjectID,
		RunID:            "run-r33-ok",
		WorkDir:          dynMod,
		Platform:         testPlatform,
		Profile:          testProfile,
		Purpose:          "contract",
		TrustDomain:      "contract-r33",
		IsolationTier:    oath.Tier1,
		IsolationProps:   oath.IsolationProperties{ExternalSupervisor: true},
		BuildCacheDir:    buildCache,
		NoCache:          false,
		ExpectedPackages: []string{"example.com/dynmod"},
		ExpectedScope:    []string{"example.com/dynmod/TestDynamic/case_a", "example.com/dynmod/TestDynamic/case_b"},
	}, []string{"./..."})
	if err != nil || okRes.DomainVerdict != oath.VerdictPass {
		t.Fatalf("dynamic suite with newly added child should pass: verdict=%s err=%v", okRes.DomainVerdict, err)
	}

	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"d.go": "package d\n"})
	cand1 := commitFiles(t, e.repoDir, "cand adds dynamic child", map[string]string{"d.go": "package d\n// +case_new\n"})
	m1 := e.makeManifest(cand1)
	d1 := e.makeDiff(base, cand1)
	inv1 := e.defaultInventory("example.com/dynmod/TestDynamic/case_a", "example.com/dynmod/TestDynamic/case_b")
	out1 := e.makeImplOutcome("run-r33-add", cand1, m1, specDigest, okRes.ObservedCases)
	out1.Implementation.ExpectedScope = []string{
		"example.com/dynmod",
		"example.com/dynmod/TestDynamic/case_a",
		"example.com/dynmod/TestDynamic/case_b",
	}
	resAdd := e.evaluator.Evaluate(e.baseGateInput(base, cand1, specDigest, m1, d1, inv1, out1))
	assertGateStatus(t, resAdd, oath.StatusEligible, oath.ReasonOK)
	enrolledNew := false
	for _, c := range resAdd.Receipt.NextInventory.Cases {
		if c.ID == "example.com/dynmod/TestDynamic/case_new" {
			enrolledNew = true
			break
		}
	}
	if !enrolledNew {
		t.Fatalf("expected newly added dynamic child case_new auto-enrolled in NextInventory, got %+v", resAdd.Receipt.NextInventory.Cases)
	}
	RecordSubcheck(t, "R33", "dynamic_child_added_auto_enrolled", "separated ExpectedPackages + ExpectedScope accepted new dynamic child case_new and auto-enrolled it into NextInventory")

	// Step 2: Subsequent candidate drops inherited case_a while keeping case_b & case_new -> blocked in BOTH Supervisor and gate.Evaluator!
	dynDropMod := writeTempGoModule(t, "example.com/dynmod", map[string]string{
		"dyn_test.go": `package dynmod
import "testing"
func TestDynamic(t *testing.T) {
	for _, name := range []string{"case_b", "case_new"} {
		t.Run(name, func(t *testing.T) {})
	}
}
`,
	})
	dropRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:        testProjectID,
		RunID:            "run-r33-drop-inherited",
		WorkDir:          dynDropMod,
		Platform:         testPlatform,
		Profile:          testProfile,
		Purpose:          "contract",
		TrustDomain:      "contract-r33",
		IsolationTier:    oath.Tier1,
		IsolationProps:   oath.IsolationProperties{ExternalSupervisor: true},
		BuildCacheDir:    buildCache,
		NoCache:          false,
		ExpectedPackages: []string{"example.com/dynmod"},
		ExpectedScope:    []string{"example.com/dynmod/TestDynamic/case_a", "example.com/dynmod/TestDynamic/case_b", "example.com/dynmod/TestDynamic/case_new"},
	}, []string{"./..."})
	if err != nil || dropRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("dropping inherited case_a must fail Supervisor: verdict=%s err=%v", dropRes.DomainVerdict, err)
	}
	cand2 := commitFiles(t, e.repoDir, "cand drops case_a", map[string]string{"d.go": "package d\n// -case_a\n"})
	m2 := e.makeManifest(cand2)
	d2 := e.makeDiff(cand1, cand2)
	out2 := e.makeImplOutcome("run-r33-drop-gate", cand2, m2, specDigest, dropRes.ObservedCases)
	// Even if a verifier only declared package scope (claiming pass for what ran), gate.Evaluator catches
	// the dropped inherited case_a against resAdd.Receipt.NextInventory and blocks with required_case_missing!
	out2.DomainVerdict = oath.VerdictPass
	out2.Implementation.ExpectedScope = []string{"example.com/dynmod"}
	resDrop := e.evaluator.Evaluate(e.baseGateInput(cand1, cand2, specDigest, m2, d2, resAdd.Receipt.NextInventory, out2))
	assertGateStatus(t, resDrop, oath.StatusFailed, oath.ReasonRequiredCaseMissing)
	RecordSubcheck(t, "R33", "inherited_case_dropped_blocks", "dropping inherited case_a blocked in both Supervisor (via ExpectedScope) and gate.Evaluator (via NextInventory)")

	// P0-04 / Freeze-Review §3: Absent/empty pre-declared ExpectedScope in VerifierOutcome MUST block gate.Evaluator!
	noScopeOut := e.makeImplOutcome("run-r33-noscope", cand1, m1, specDigest, e.passingObs("example.com/dynmod/TestDynamic/case_a", "example.com/dynmod/TestDynamic/case_b"))
	noScopeOut.Implementation.ExpectedScope = nil
	if res := e.evaluator.Evaluate(e.baseGateInput(base, cand1, specDigest, m1, d1, inv1, noScopeOut)); res.Status == oath.StatusEligible {
		t.Fatal("P0-04/R33 regression: missing/empty pre-declared ExpectedScope must block gate.Evaluator")
	}

	// Missing terminal result / missing partition blocks.
	incompleteStream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/dynmod"}`,
		`{"Action":"run","Package":"example.com/dynmod","Test":"TestDynamic"}`,
		`{"Action":"run","Package":"example.com/dynmod","Test":"TestDynamic/case_a"}`,
	}, "\n") + "\n"
	incParsed, err := adapter.ParseStream(strings.NewReader(incompleteStream), oath.GoTestParseOptions{
		Platform:            testPlatform,
		Purpose:             "contract",
		IndependentObserver: true,
		ExpectedPackages:    []string{"example.com/dynmod", "example.com/dynmod/partition2"},
	})
	if err != nil || len(incParsed.EarlyExitPkgs) < 2 {
		t.Fatalf("expected missing partition and incomplete package flagged, got %v err=%v", incParsed.EarlyExitPkgs, err)
	}

	RecordScenario(t, "R33", "dynamic Go suite auto-enrolled new child via separated ExpectedPackages/ExpectedScope, blocked dropped inherited case, absent ExpectedScope, missing partition, and missing terminal event")
}

// R36: design outcome substituted for implementation rejected; proof lacking domain_verdict/execution_error/salt rejected;
// incomplete legacy schema rejected; complete inventory bound strictly in admission/v1.
func TestR36_SubjectKindSeparationSharedHeaderAndAdmissionBinding(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"x.go": "package x\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"x.go": "package x\n// ok\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestX")

	// 1. Design outcome offered for implementation profile MUST be rejected.
	designOut := e.makeImplOutcome("run-r36-design", cand, m, specDigest, e.passingObs("pkg/TestX"))
	designOut.SubjectKind = oath.SubjectKindDesign
	designOut.Implementation = nil
	designOut.Design = &oath.DesignOutcomePayload{
		StatementID:         "stmt-1",
		TargetDigest:        sha256Hex([]byte("target")),
		DomainDigest:        sha256Hex([]byte("domain")),
		QualificationDigest: sha256Hex([]byte("qual")),
	}
	assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, designOut)), oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch)

	// 2. Outcome lacking domain_verdict, execution_error, salt, or using legacy schema rejected by receipt validator.
	validImpl := e.makeImplOutcome("run-r36-valid", cand, m, specDigest, e.passingObs("pkg/TestX"))
	validBytes, err := json.Marshal(validImpl)
	if err != nil {
		t.Fatalf("marshal valid impl: %v", err)
	}
	if _, err := receipt.ValidateVerifierOutcome(validBytes, e.pol.Salt, validImpl.ObservableInputsDigest); err != nil {
		t.Fatalf("valid impl outcome failed validation: %v", err)
	}

	var obj map[string]any
	_ = json.Unmarshal(validBytes, &obj)
	delete(obj, "execution_error")
	bNoErr, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bNoErr, e.pol.Salt, ""); err == nil {
		t.Fatal("missing execution_error must be rejected")
	}
	obj["execution_error"] = nil
	delete(obj, "salt")
	bNoSalt, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bNoSalt, e.pol.Salt, ""); err == nil {
		t.Fatal("missing salt must be rejected")
	}
	obj["salt"] = e.pol.Salt
	obj["schema_version"] = "oath.verifier/v1.0"
	bLegacy, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bLegacy, e.pol.Salt, ""); err == nil {
		t.Fatal("legacy schema version must be rejected")
	}
	obj["schema_version"] = oath.SchemaVersionVerifierOutcome
	delete(obj, "domain_verdict")
	bNoVerdict, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bNoVerdict, e.pol.Salt, ""); err == nil {
		t.Fatal("missing domain_verdict must be rejected")
	}

	// 3. Complete inventory bound strictly in admission/v1 on eligible decision and passes ValidateAdmissionReceipt!
	resValid := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, validImpl))
	assertGateStatus(t, resValid, oath.StatusEligible, oath.ReasonOK)
	recBytes, _ := json.Marshal(resValid.Receipt)
	if _, err := receipt.ValidateAdmissionReceipt(recBytes); err != nil {
		t.Fatalf("ValidateAdmissionReceipt failed on gate output: %v", err)
	}

	_ = filepath.Join(os.TempDir())
	RecordScenario(t, "R36", "design-for-impl rejected, missing domain_verdict/execution_error/salt/legacy schema rejected, complete inventory bound and validated in admission/v1")
}
