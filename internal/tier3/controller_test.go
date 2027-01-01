package tier3

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func validDigest() string {
	return strings.Repeat("a", 64)
}

func TestHeldOutController_R03_R52(t *testing.T) {
	base := t.TempDir()
	suiteDir := filepath.Join(base, "heldout")
	candDir := filepath.Join(base, "workspace")
	if err := os.MkdirAll(suiteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(candDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []HiddenCase{
		{ID: "h1", Prompt: "reverse(abc)", ExpectedAnswer: "SECRET_CBA"},
		{ID: "h2", Prompt: "add(2,3)", ExpectedAnswer: "SECRET_5"},
		{ID: "h3", Prompt: "upper(ok)", ExpectedAnswer: "SECRET_OK"},
	}

	// Reject mutable cache / non-cold start.
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            suiteDir,
		CandidateWorkspace:  candDir,
		ColdStart:           false,
		ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("non-cold start must be rejected")
	}
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            suiteDir,
		CandidateWorkspace:  candDir,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
		MutableCachePaths:   []string{"/tmp/cache"},
	}, cases); err == nil {
		t.Fatalf("mutable cache paths must be rejected")
	}

	// Reject suiteDir inside or symlink-aliased into candidate workspace.
	inside := filepath.Join(candDir, "nested-suite")
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            inside,
		CandidateWorkspace:  candDir,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("suite inside candidate workspace must be rejected")
	}
	symSuite := filepath.Join(base, "sym-suite")
	if err := os.Symlink(candDir, symSuite); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            symSuite,
		CandidateWorkspace:  candDir,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("symlink-aliased suite inside candidate workspace must be rejected")
	}

	// Valid isolated controller.
	ctrl, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            suiteDir,
		CandidateWorkspace:  candDir,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases)
	if err != nil {
		t.Fatalf("NewHeldOutController failed: %v", err)
	}

	// Mark h2 exposed to agent -> unconditionally excluded from hidden evidence (R03)!
	ctrl.MarkExposedToAgent("h2")
	if !ctrl.IsExposed("h2") {
		t.Fatalf("expected h2 to be marked exposed")
	}

	// Interaction 1 (h1): verify one-at-a-time enforcement.
	inter1, ok, err := ctrl.NextInteraction("sess-1")
	if err != nil || !ok || inter1.CaseID != "h1" {
		t.Fatalf("expected h1 interaction, got %+v ok=%v err=%v", inter1, ok, err)
	}
	if _, _, err := ctrl.NextInteraction("sess-1"); err == nil {
		t.Fatalf("must not issue second interaction while h1 is awaiting response")
	}

	// Wrong response returns opaque allowlisted reason code ONLY (never leaks SECRET_CBA!).
	res1, err := ctrl.SubmitResponse("sess-1", "h1", "WRONG")
	if err != nil {
		t.Fatalf("SubmitResponse failed: %v", err)
	}
	if res1.Passed || !oath.AllowlistedReasonCodes[res1.ReasonCode] || strings.Contains(res1.ReasonCode, "SECRET") {
		t.Fatalf("failure must emit opaque allowlisted reason code only: %+v", res1)
	}

	// Interaction 2 MUST skip exposed h2 and deliver h3 directly!
	inter2, ok, err := ctrl.NextInteraction("sess-1")
	if err != nil || !ok || inter2.CaseID != "h3" {
		t.Fatalf("expected h3 (skipping exposed h2), got %+v ok=%v err=%v", inter2, ok, err)
	}
	res2, err := ctrl.SubmitResponse("sess-1", "h3", "SECRET_OK")
	if err != nil || !res2.Passed {
		t.Fatalf("expected h3 pass, got %+v err=%v", res2, err)
	}

	// No further interactions remain.
	if _, ok, err := ctrl.NextInteraction("sess-1"); err != nil || ok {
		t.Fatalf("expected suite exhausted, got ok=%v err=%v", ok, err)
	}

	sum := ctrl.Summary()
	if sum.TotalCases != 3 || sum.ExcludedExposed != 1 || sum.EvaluatedHidden != 2 || sum.PassedHidden != 1 || sum.FailedHidden != 1 || sum.AllHiddenPassed {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Persist and reload exposure taint ledger atomically.
	ledgerPath := filepath.Join(suiteDir, "exposure.json")
	if err := ctrl.SaveExposureLedger(ledgerPath); err != nil {
		t.Fatalf("SaveExposureLedger failed: %v", err)
	}
	ctrl2, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            suiteDir,
		CandidateWorkspace:  candDir,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases)
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl2.LoadExposureLedger(ledgerPath); err != nil {
		t.Fatalf("LoadExposureLedger failed: %v", err)
	}
	if !ctrl2.IsExposed("h2") {
		t.Fatalf("reloaded ledger lost exposure taint for h2")
	}

	// Vacuous suite where ALL cases are exposed never passes.
	ctrl2.MarkExposedToAgent("h1")
	ctrl2.MarkExposedToAgent("h3")
	vSum := ctrl2.Summary()
	if vSum.AllHiddenPassed || vSum.ReasonCode != oath.ReasonZeroTestSuite {
		t.Fatalf("all-exposed vacuous suite must not pass: %+v", vSum)
	}

	// P0-30 Regressions: empty SuiteDir / CandidateWorkspace rejected.
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            "",
		CandidateWorkspace:  candDir,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("empty SuiteDir must be rejected")
	}
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            suiteDir,
		CandidateWorkspace:  "",
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("empty CandidateWorkspace must be rejected")
	}

	// P0-30 Regression: nonexistent suite under symlinked parent pointing into CandidateWorkspace rejected!
	symParent := filepath.Join(base, "sym-parent")
	if err := os.Symlink(candDir, symParent); err != nil {
		t.Fatal(err)
	}
	nonexistentNested := filepath.Join(symParent, "new_suite")
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            nonexistentNested,
		CandidateWorkspace:  candDir,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("nonexistent suite under symlinked parent pointing into candidate workspace must be rejected")
	}

	// P0-30 Regression: reverse containment (CandidateWorkspace inside SuiteDir) rejected!
	nestedCand := filepath.Join(suiteDir, "cand-inside")
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir:            suiteDir,
		CandidateWorkspace:  nestedCand,
		ColdStart:           true,
		ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("candidate workspace inside suiteDir must be rejected")
	}

	// P0-30 Regression: SaveExposureLedger MUST monotonically union existing on-disk taints (never erase!).
	monoLedger := filepath.Join(suiteDir, "mono-exposure.json")
	ctrlA, err := NewHeldOutController(ControllerConfig{
		SuiteDir: suiteDir, CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, cases)
	if err != nil {
		t.Fatal(err)
	}
	ctrlB, err := NewHeldOutController(ControllerConfig{
		SuiteDir: suiteDir, CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, cases)
	if err != nil {
		t.Fatal(err)
	}
	ctrlA.MarkExposedToAgent("h1")
	if err := ctrlA.SaveExposureLedger(monoLedger); err != nil {
		t.Fatalf("ctrlA SaveExposureLedger: %v", err)
	}
	ctrlB.MarkExposedToAgent("h3")
	if err := ctrlB.SaveExposureLedger(monoLedger); err != nil {
		t.Fatalf("ctrlB SaveExposureLedger: %v", err)
	}
	if !ctrlB.IsExposed("h1") || !ctrlB.IsExposed("h3") {
		t.Fatalf("SaveExposureLedger must union on-disk taint h1 with in-memory h3")
	}
	ctrlVerify, err := NewHeldOutController(ControllerConfig{
		SuiteDir: suiteDir, CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, cases)
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrlVerify.LoadExposureLedger(monoLedger); err != nil {
		t.Fatal(err)
	}
	if !ctrlVerify.IsExposed("h1") || !ctrlVerify.IsExposed("h3") {
		t.Fatalf("reloaded monotonic ledger lost taints: h1=%v h3=%v", ctrlVerify.IsExposed("h1"), ctrlVerify.IsExposed("h3"))
	}

	// P0-30 Regression: symlinked lockPath rejected!
	symLockLedger := filepath.Join(suiteDir, "symlock-exposure.json")
	if err := os.Symlink(monoLedger, symLockLedger+".lock"); err != nil {
		t.Fatal(err)
	}
	if err := ctrlA.SaveExposureLedger(symLockLedger); err == nil {
		t.Fatalf("SaveExposureLedger must reject symlinked lock file")
	}

	// P1-18 Regressions: empty Prompt/ExpectedAnswer rejected & caseID trimming consistent.
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir: suiteDir, CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, []HiddenCase{{ID: "h-empty", Prompt: "  ", ExpectedAnswer: "ans"}}); err == nil {
		t.Fatalf("empty Prompt must be rejected")
	}
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir: suiteDir, CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, []HiddenCase{{ID: "h-empty", Prompt: "p", ExpectedAnswer: "  "}}); err == nil {
		t.Fatalf("empty ExpectedAnswer must be rejected")
	}
	ctrlTrim, err := NewHeldOutController(ControllerConfig{
		SuiteDir: suiteDir, CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, []HiddenCase{{ID: "  ht1  ", Prompt: "p", ExpectedAnswer: "ans"}})
	if err != nil {
		t.Fatalf("trimmed caseID should succeed: %v", err)
	}
	ctrlTrim.MarkExposedToAgent("  ht1 ")
	if !ctrlTrim.IsExposed("ht1") || !ctrlTrim.IsExposed(" ht1 ") {
		t.Fatalf("caseID trimming must be consistent across MarkExposedToAgent/IsExposed")
	}

	// P0-R2-02 Regressions: dangling symlinks (direct or parent) pointing into CandidateWorkspace
	// or out of SuiteDir MUST be rejected fail-closed!
	dangleRoot := t.TempDir()
	danglingSuite := filepath.Join(dangleRoot, "dangling_suite")
	if err := os.Symlink(filepath.Join(candDir, "future_secret"), danglingSuite); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir: danglingSuite, CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("direct dangling symlink SuiteDir -> candDir/future_secret MUST be rejected")
	}
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir: filepath.Join(danglingSuite, "nested"), CandidateWorkspace: candDir, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("dangling symlink parent SuiteDir/nested MUST be rejected")
	}
	danglingCand := filepath.Join(dangleRoot, "dangling_cand")
	if err := os.Symlink(filepath.Join(suiteDir, "future_work"), danglingCand); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHeldOutController(ControllerConfig{
		SuiteDir: suiteDir, CandidateWorkspace: danglingCand, ColdStart: true, ImmutableBaseDigest: validDigest(),
	}, cases); err == nil {
		t.Fatalf("direct dangling symlink CandidateWorkspace MUST be rejected")
	}
}
