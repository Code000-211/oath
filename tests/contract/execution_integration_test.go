package contract_test

import (
	"context"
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
	// No waivers, no approvals, no annotations.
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

// R20: Local advisory check pass cannot advance protected branch when mandatory CI case fails.
func TestR20_LocalAdvisoryPassCannotAdvanceWhenCIFails(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"svc.go": "package svc\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"svc.go": "package svc\n// change\n"})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestFast", "pkg/TestMandatoryCI")

	// Local advisory check sees only Tier1 run of selected passing test.
	localOut := e.makeImplOutcome("run-r20-local", cand, manifest, specDigest, e.passingObs("pkg/TestFast"))
	localOut.ActualIsolationTier = oath.Tier1
	localOut.ActualIsolationProps = oath.IsolationProperties{}
	localIn := e.baseGateInput(base, cand, specDigest, manifest, diff, inv, localOut)
	localIn.Mode = oath.ModeLocal
	localIn.Scope = "check"
	localRes := e.evaluator.Evaluate(localIn)
	// Even locally, missing mandatory CI case blocks eligibility (advisory only).
	if localRes.Status == oath.StatusEligible {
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

	RecordScenario(t, "R20", "local advisory pass cannot advance protected branch; failing mandatory CI case returns failed")
}

// R21: Real Go temp module run via runner.Supervisor + gotest.Adapter:
// skipped child under passing parent blocked, early TestMain os.Exit(0) blocked,
// duplicate terminal event blocked, zero-case suite blocked, pre-declared PlatformRule vs
// candidate t.Skip("linux only") NOT inferred post-hoc.
func TestR21_RealGoTestSubtestSkipEarlyExitDuplicateZeroCaseAndPlatformRule(t *testing.T) {
	adapter := gotest.NewAdapter()
	sup := runner.NewSupervisor(adapter)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		NoCache:        true,
		Timeout:        30 * time.Second,
		ExpectedScope:  []string{"example.com/skipmod/TestParent/ok", "example.com/skipmod/TestParent/skipped"},
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("RunGoTest skipMod error: %v", err)
	}
	// Candidate t.Skip("linux only") MUST NOT be inferred as platform exemption!
	if skipRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("skipped child under passing parent must fail when not pre-declared, got %s", skipRes.DomainVerdict)
	}
	// With explicit pre-declared PlatformRule excluding current platform, same test is exempt.
	exemptRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:      testProjectID,
		RunID:          "run-r21-exempt",
		WorkDir:        skipMod,
		Platform:       testPlatform,
		Profile:        testProfile,
		Purpose:        "contract",
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		NoCache:        true,
		Timeout:        30 * time.Second,
		ExpectedScope:  []string{"example.com/skipmod/TestParent/ok", "example.com/skipmod/TestParent/skipped"},
		PreDeclaredPlatforms: map[string]oath.PlatformRule{
			"example.com/skipmod/TestParent/skipped": {ExcludedPlatforms: []string{testPlatform}},
		},
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("RunGoTest exempt error: %v", err)
	}
	if exemptRes.DomainVerdict != oath.VerdictPass {
		t.Fatalf("pre-declared platform exclusion should pass, got %s (err=%+v)", exemptRes.DomainVerdict, exemptRes.ExecutionError)
	}

	// 2. Real Go module: early TestMain os.Exit(0) -> blocked as fail / zero-case / early-exit.
	earlyMod := writeTempGoModule(t, "example.com/earlymod", map[string]string{
		"early_test.go": `package earlymod
import (
	"os"
	"testing"
)
func TestMain(m *testing.M) { os.Exit(0) }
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
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		NoCache:        true,
		Timeout:        30 * time.Second,
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("RunGoTest earlyMod error: %v", err)
	}
	if earlyRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("early TestMain os.Exit(0) must fail, got %s", earlyRes.DomainVerdict)
	}

	// 3. Real Go module: zero-case suite -> blocked.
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
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		NoCache:        true,
		Timeout:        30 * time.Second,
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("RunGoTest zeroMod error: %v", err)
	}
	if zeroRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("zero-case suite must fail, got %s", zeroRes.DomainVerdict)
	}

	// 4. Duplicate terminal event -> detected and blocked.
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
	if err != nil {
		t.Fatalf("ParseStream dup: %v", err)
	}
	if len(dupParsed.DuplicateCases) != 1 || dupParsed.DuplicateCases[0] != "example.com/dup/TestA" {
		t.Fatalf("expected duplicate case detected, got %+v", dupParsed.DuplicateCases)
	}

	RecordScenario(t, "R21", "real go test -json caught skipped child, early TestMain exit(0), zero-case suite, duplicate terminal event, and honored only pre-declared PlatformRule")
}

// R24: Same test ID with weakened assertion caught by independent protected oracle.
func TestR24_WeakenedAssertionCaughtByProtectedOracle(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"fn.go": "package fn\n"})
	cand := commitFiles(t, e.repoDir, "weakened", map[string]string{"fn.go": "package fn\n// weakened\n"})
	manifest := e.makeManifest(cand)
	diff := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestBehavior")

	// Candidate self-report claims pass on same ID, which CANNOT satisfy protected_blackbox commitment.
	selfObs := e.passingObs("pkg/TestBehavior")
	selfObs[0].Independent = false
	selfOut := e.makeImplOutcome("run-r24-self", cand, manifest, specDigest, selfObs)
	selfOut.IndependentObserver = false
	selfRes := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, manifest, diff, inv, selfOut))
	assertGateStatus(t, selfRes, oath.StatusInconclusive, oath.ReasonMissingIndependentObserver)

	// Independent protected oracle detects the weakened behavior and fails the gate.
	oracleObs := e.passingObs("pkg/TestBehavior")
	oracleObs[0].Status = oath.CaseFail
	oracleOut := e.makeImplOutcome("run-r24-oracle", cand, manifest, specDigest, oracleObs)
	oracleOut.DomainVerdict = oath.VerdictFail
	oracleRes := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, manifest, diff, inv, oracleOut))
	assertGateStatus(t, oracleRes, oath.StatusFailed, oath.ReasonRequiredCaseFailed)

	RecordScenario(t, "R24", "candidate self-report rejected; independent protected oracle detects weakened assertion on same ID")
}

// R26: Case-folded/nested config, go.work/go.work.sum/.go-version, vitest.e2e.config.ts,
// conftest.py, sitecustomize.py, build.rs, escaping symlink blocked across platforms.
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

	// Escaping symlink must trigger policy_violation with escaping_symlink_or_collision.
	symRes, err := e.polEngine.ClassifyDiff(e.pol, []oath.GitDiffEntry{{
		Status:        "A",
		NewPath:       "links/escape",
		NewMode:       "120000",
		SymlinkTarget: "../../../etc/passwd",
	}}, nil)
	if err != nil {
		t.Fatalf("ClassifyDiff symlink: %v", err)
	}
	if symRes.Class != oath.ChangeClassPolicyViolation || len(symRes.EscapingSymlinks) != 1 {
		t.Fatalf("escaping symlink expected policy_violation, got class=%s escapes=%v", symRes.Class, symRes.EscapingSymlinks)
	}

	RecordScenario(t, "R26", "case-folded/nested go.work/go.work.sum/.go-version/vitest.e2e.config.ts gated; conftest.py/sitecustomize.py/build.rs and escaping symlinks denied")
}

// R27: Independent observer contract; no unapproved substitution of workflow/filter/reporter/trust root;
// missing independent observation -> inconclusive; confirmed violation -> policy_violation isolated in audit store.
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

	// 2. Unapproved workflow substitution (.github/workflows/ci.yml) cannot satisfy admission.
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{
		".github/workflows/ci.yml": "name: ci\n",
	})
	cand := commitFiles(t, e.repoDir, "substitute workflow", map[string]string{
		".github/workflows/ci.yml": "name: spoofed\n",
	})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestCore")
	out := e.makeImplOutcome("run-r27-wf", cand, m, specDigest, e.passingObs("pkg/TestCore"))
	in := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	res := e.evaluator.Evaluate(in)
	assertGateStatus(t, res, oath.StatusReviewRequired, oath.ReasonControlChangeUnapproved)

	// 3. Unapproved trust root (.oath/allowed_signers) substitution blocked.
	candTrust := commitFiles(t, e.repoDir, "substitute trust root", map[string]string{
		".oath/allowed_signers": "attacker@evil ssh-ed25519 AAAA\n",
	})
	mTrust := e.makeManifest(candTrust)
	dTrust := e.makeDiff(base, candTrust)
	outTrust := e.makeImplOutcome("run-r27-tr", candTrust, mTrust, specDigest, e.passingObs("pkg/TestCore"))
	inTrust := e.baseGateInput(base, candTrust, specDigest, mTrust, dTrust, inv, outTrust)
	resTrust := e.evaluator.Evaluate(inTrust)
	if resTrust.Status == oath.StatusEligible {
		t.Fatal("unapproved trust root substitution must not satisfy admission")
	}

	// 4. Confirmed violation isolated in auditor storage; peer finding discloses only allowlisted code.
	rawSecret := []byte("CONFIRMED_VIOLATION_SECRET=/etc/oath/private.key")
	auditRec, stored := receipt.BuildAuditRecord(rawSecret, 1024, oath.ReasonProhibitedControlMutation, "90d")
	if auditRec.IntegrityDigest == "" || string(stored) != string(rawSecret) {
		t.Fatalf("invalid audit record: %+v", auditRec)
	}
	peerFinding := receipt.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonPolicyViolation,
		CaseID:         "secret-case",
		Path:           ".oath/secret",
		Counterexample: string(rawSecret),
	}, true)
	if peerFinding.CaseID != "" || peerFinding.Path != "" || peerFinding.Counterexample != "" || peerFinding.ReasonCode != oath.ReasonPolicyViolation {
		t.Fatalf("policy_violation leaked details to peer: %+v", peerFinding)
	}

	RecordScenario(t, "R27", "independent observer enforced, workflow/trust-root substitutions blocked, confirmed violation quarantined in audit store")
}

// R31: Same-job fresh build needs no per-file sig; cross-job import explicitly REJECTED in Core
// without valid signed provenance.
func TestR31_SameJobFreshBuildAllowedAndCrossJobImportRejectedInCore(t *testing.T) {
	e := newTestEnv(t)
	specDigest := sha256Hex([]byte("spec-v1"))
	base := commitFiles(t, e.repoDir, "base", map[string]string{"main.go": "package main\n"})
	cand := commitFiles(t, e.repoDir, "cand", map[string]string{"main.go": "package main\n// v2\n"})
	m := e.makeManifest(cand)
	d := e.makeDiff(base, cand)
	inv := e.defaultInventory("pkg/TestBuild")
	out := e.makeImplOutcome("run-r31", cand, m, specDigest, e.passingObs("pkg/TestBuild"))

	// Same-job fresh build (CrossJobImportUsed=false) succeeds without per-file sig.
	inSame := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	resSame := e.evaluator.Evaluate(inSame)
	assertGateStatus(t, resSame, oath.StatusEligible, oath.ReasonOK)

	// Cross-job import explicitly REJECTED in Core (even if transport claims provenance OK while policy disallows).
	inCross := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
	inCross.CrossJobImportUsed = true
	inCross.CrossJobProvenanceOK = false
	resCross := e.evaluator.Evaluate(inCross)
	assertGateStatus(t, resCross, oath.StatusPolicyViolation, oath.ReasonCrossJobImportUnsupported)

	RecordScenario(t, "R31", "same-job fresh build passes with zero per-file sig; cross-job import explicitly rejected in Core")
}

// R32: Batch of 6 leaves with 5 unambiguous claim mappings yields 5 mapped + 1 open obligation and blocks without 6x relaunch.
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

	parsed, err := adapter.ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            testPlatform,
		Purpose:             "contract",
		IndependentObserver: true,
		ClaimMappings: map[string][]string{
			"example.com/batch/TestLeaf1":     {"CLAIM-1"},
			"example.com/batch/TestLeaf2":     {"CLAIM-2"},
			"example.com/batch/TestLeaf3":     {"CLAIM-3"},
			"example.com/batch/TestLeaf4":     {"CLAIM-4"},
			"example.com/batch/TestLeaf5":     {"CLAIM-5"},
			"example.com/batch/TestMissingL6": {"CLAIM-6"},
		},
	})
	if err != nil {
		t.Fatalf("ParseStream batch: %v", err)
	}
	if len(parsed.CaseClaimLinks) != 5 {
		t.Fatalf("expected 5 mapped claim links, got %d: %+v", len(parsed.CaseClaimLinks), parsed.CaseClaimLinks)
	}
	if len(parsed.UnmappedClaims) != 1 || parsed.UnmappedClaims[0] != "CLAIM-6" {
		t.Fatalf("expected exactly 1 open obligation CLAIM-6, got %+v", parsed.UnmappedClaims)
	}

	// Single supervisor invocation fails cleanly without 6x relaunch.
	sup := runner.NewSupervisor(adapter)
	runRes, err := sup.ParseExternalGoTestStream(strings.NewReader(stream), oath.RunSpec{
		RunID:          "run-r32",
		Platform:       testPlatform,
		Purpose:        "contract",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		ClaimMappings: map[string][]string{
			"example.com/batch/TestLeaf1":     {"CLAIM-1"},
			"example.com/batch/TestLeaf2":     {"CLAIM-2"},
			"example.com/batch/TestLeaf3":     {"CLAIM-3"},
			"example.com/batch/TestLeaf4":     {"CLAIM-4"},
			"example.com/batch/TestLeaf5":     {"CLAIM-5"},
			"example.com/batch/TestMissingL6": {"CLAIM-6"},
		},
	})
	if err != nil {
		t.Fatalf("ParseExternalGoTestStream: %v", err)
	}
	if runRes.DomainVerdict != oath.VerdictFail || len(runRes.UnmappedClaims) != 1 {
		t.Fatalf("batch with 1 open claim must fail, got verdict=%s unmapped=%v", runRes.DomainVerdict, runRes.UnmappedClaims)
	}

	RecordScenario(t, "R32", "single batch yielded 5 mapped claims + 1 open obligation CLAIM-6 and blocked without relaunching")
}

// R33: Dynamic suite discovered+executed in one qualified run passes;
// missing pre-declared scope, missing partition, missing terminal result, or incomplete discovery blocks.
func TestR33_DynamicSuiteSingleRunAndIncompleteBlocks(t *testing.T) {
	adapter := gotest.NewAdapter()
	sup := runner.NewSupervisor(adapter)

	// Real Go dynamic subtest suite.
	dynMod := writeTempGoModule(t, "example.com/dynmod", map[string]string{
		"dyn_test.go": `package dynmod
import "testing"
func TestDynamic(t *testing.T) {
	for _, name := range []string{"case_a", "case_b"} {
		t.Run(name, func(t *testing.T) {})
	}
}
`,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Complete qualified discovery + execution passes in one run.
	okRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:      testProjectID,
		RunID:          "run-r33-ok",
		WorkDir:        dynMod,
		Platform:       testPlatform,
		Profile:        testProfile,
		Purpose:        "contract",
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		NoCache:        true,
		ExpectedScope:  []string{"example.com/dynmod/TestDynamic/case_a", "example.com/dynmod/TestDynamic/case_b"},
	}, []string{"./..."})
	if err != nil || okRes.DomainVerdict != oath.VerdictPass {
		t.Fatalf("complete dynamic suite should pass: verdict=%s err=%v", okRes.DomainVerdict, err)
	}

	// Missing pre-declared scope case blocks.
	missScopeRes, err := sup.RunGoTest(ctx, oath.RunSpec{
		ProjectID:      testProjectID,
		RunID:          "run-r33-miss-scope",
		WorkDir:        dynMod,
		Platform:       testPlatform,
		Profile:        testProfile,
		Purpose:        "contract",
		IsolationTier:  oath.Tier1,
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		NoCache:        true,
		ExpectedScope:  []string{"example.com/dynmod/TestDynamic/case_a", "example.com/dynmod/TestDynamic/case_c_missing"},
	}, []string{"./..."})
	if err != nil || missScopeRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("missing pre-declared scope must fail: verdict=%s err=%v", missScopeRes.DomainVerdict, err)
	}

	// Missing terminal result / incomplete discovery blocks.
	incompleteStream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/dynmod"}`,
		`{"Action":"run","Package":"example.com/dynmod","Test":"TestDynamic"}`,
		`{"Action":"run","Package":"example.com/dynmod","Test":"TestDynamic/case_a"}`,
		// No pass/fail/skip terminal event emitted!
	}, "\n") + "\n"
	incParsed, err := adapter.ParseStream(strings.NewReader(incompleteStream), oath.GoTestParseOptions{
		Platform:            testPlatform,
		Purpose:             "contract",
		IndependentObserver: true,
		ExpectedPackages:    []string{"example.com/dynmod", "example.com/dynmod/partition2"},
	})
	if err != nil {
		t.Fatalf("ParseStream incomplete: %v", err)
	}
	if len(incParsed.EarlyExitPkgs) < 2 {
		t.Fatalf("expected missing partition and incomplete package flagged, got %v", incParsed.EarlyExitPkgs)
	}
	foundIncomplete := false
	for _, oc := range incParsed.ObservedCases {
		if oc.Status == oath.CaseIncomplete {
			foundIncomplete = true
		}
	}
	if !foundIncomplete {
		t.Fatalf("expected incomplete case status, got %+v", incParsed.ObservedCases)
	}

	RecordScenario(t, "R33", "dynamic Go suite passes in single run; missing scope, missing partition, and missing terminal event all block")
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
	inDesign := e.baseGateInput(base, cand, specDigest, m, d, inv, designOut)
	resDesign := e.evaluator.Evaluate(inDesign)
	assertGateStatus(t, resDesign, oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch)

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
	// Missing execution_error
	delete(obj, "execution_error")
	bNoErr, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bNoErr, e.pol.Salt, ""); err == nil {
		t.Fatal("missing execution_error must be rejected")
	}
	// Restore execution_error, remove salt
	obj["execution_error"] = nil
	delete(obj, "salt")
	bNoSalt, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bNoSalt, e.pol.Salt, ""); err == nil {
		t.Fatal("missing salt must be rejected")
	}
	// Legacy schema version
	obj["salt"] = e.pol.Salt
	obj["schema_version"] = "oath.verifier/v1.0"
	bLegacy, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bLegacy, e.pol.Salt, ""); err == nil {
		t.Fatal("legacy schema version must be rejected")
	}
	// Missing domain_verdict
	obj["schema_version"] = oath.SchemaVersionVerifierOutcome
	delete(obj, "domain_verdict")
	bNoVerdict, _ := json.Marshal(obj)
	if _, err := receipt.ValidateVerifierOutcome(bNoVerdict, e.pol.Salt, ""); err == nil {
		t.Fatal("missing domain_verdict must be rejected")
	}

	// 3. Complete inventory bound strictly in admission/v1 on eligible decision.
	inValid := e.baseGateInput(base, cand, specDigest, m, d, inv, validImpl)
	resValid := e.evaluator.Evaluate(inValid)
	assertGateStatus(t, resValid, oath.StatusEligible, oath.ReasonOK)
	if resValid.Receipt.SchemaVersion != oath.SchemaVersionAdmission ||
		len(resValid.Receipt.ExpectedInventory.Cases) != 1 ||
		len(resValid.Receipt.ObservedCases) != 1 ||
		len(resValid.Receipt.NextInventory.Cases) != 1 {
		t.Fatalf("admission/v1 must bind complete inventory: %+v", resValid.Receipt)
	}

	// Also verify ValidateAdmissionReceipt checks (records finding if evaluator leaves ProposedPolicyDigest empty).
	recBytes, _ := json.Marshal(resValid.Receipt)
	if _, err := receipt.ValidateAdmissionReceipt(recBytes); err != nil {
		// Log explicitly so we can report it as a SMAT finding if evaluator omitted proposed_policy_digest.
		t.Logf("NOTE: ValidateAdmissionReceipt rejected evaluator receipt: %v", err)
		// Check whether adding proposed_policy_digest makes it fully valid.
		var recMap map[string]any
		_ = json.Unmarshal(recBytes, &recMap)
		if _, hasProp := recMap["proposed_policy_digest"]; !hasProp {
			t.Fatalf("BUG in internal/gate/evaluator.go: emitted AdmissionReceipt omits mandatory proposed_policy_digest: %v", err)
		}
		t.Fatalf("ValidateAdmissionReceipt failed: %v", err)
	}

	// Ensure tmp dir unused import guard not needed.
	_ = filepath.Join(os.TempDir())
	RecordScenario(t, "R36", "design-for-impl rejected, missing domain_verdict/execution_error/salt/legacy schema rejected, complete inventory bound in admission/v1")
}
