package gotest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func runRealGoTestJSON(t *testing.T, dir string, pkgs ...string) []byte {
	t.Helper()
	args := append([]string{"test", "-json", "-count=1"}, pkgs...)
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	out, _ := cmd.CombinedOutput()
	return out
}

func writeTempModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	all := map[string]string{
		"go.mod": "module example.com/oathtest\n\ngo 1.27.5\n",
	}
	for k, v := range files {
		all[k] = v
	}
	for rel, content := range all {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	return dir
}

func findCase(cases []oath.ObservedCase, id string) (oath.ObservedCase, bool) {
	for _, c := range cases {
		if c.ID == id {
			return c, true
		}
	}
	return oath.ObservedCase{}, false
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func TestNestedSubtestSkipUnderPassingParent_RealGo(t *testing.T) {
	dir := writeTempModule(t, map[string]string{
		"parent_test.go": `package oathtest

import "testing"

func TestParent(t *testing.T) {
	t.Run("sub1", func(t *testing.T) {
		t.Skip("linux only")
	})
	t.Run("sub2", func(t *testing.T) {
		// passes
	})
}
`,
	})

	out := runRealGoTestJSON(t, dir, "./...")
	adapter := NewAdapter()
	res, err := adapter.ParseStream(bytes.NewReader(out), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		Purpose:             "unit",
		IndependentObserver: true,
		ExpectedCases: []string{
			"example.com/oathtest/TestParent/sub1",
			"example.com/oathtest/TestParent/sub2",
		},
	})
	if err != nil {
		t.Fatalf("unexpected parse error: %v\nstream:\n%s", err, string(out))
	}
	if !res.StreamValid {
		t.Fatalf("expected valid stream, got error: %s", res.StreamError)
	}
	if res.ZeroCaseSuite {
		t.Fatalf("expected non-zero case suite")
	}

	// Passing parent container must NOT mask skipped child sub1.
	sub1, ok := findCase(res.ObservedCases, "example.com/oathtest/TestParent/sub1")
	if !ok {
		t.Fatalf("missing sub1 leaf in %+v", res.ObservedCases)
	}
	if sub1.Status != oath.CaseSkip {
		t.Fatalf("expected sub1 status=skip, got %s", sub1.Status)
	}
	if !sub1.Independent {
		t.Fatalf("expected Independent=true")
	}
	if sub1.EventID == "" {
		t.Fatalf("expected non-empty EventID")
	}

	sub2, ok := findCase(res.ObservedCases, "example.com/oathtest/TestParent/sub2")
	if !ok {
		t.Fatalf("missing sub2 leaf in %+v", res.ObservedCases)
	}
	if sub2.Status != oath.CasePass {
		t.Fatalf("expected sub2 status=pass, got %s", sub2.Status)
	}

	// Parent container that merely passed must NOT be emitted as a passing leaf.
	if _, parentFound := findCase(res.ObservedCases, "example.com/oathtest/TestParent"); parentFound {
		t.Fatalf("passing parent container should not be emitted as leaf: %+v", res.ObservedCases)
	}

	// Unauthorized t.Skip("linux only") must NOT be inferred as platform-exempt (R21).
	if IsCasePlatformExempt(sub1.ID, "linux/amd64", nil) {
		t.Fatalf("must never infer platform exemption without pre-declared rule")
	}
}

func TestPreDeclaredPlatformRuleVsUnauthorizedSkip(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestWinOnly"}`,
		`{"Action":"output","Package":"example.com/p","Test":"TestWinOnly","Output":"--- SKIP: TestWinOnly (0.00s)\n"}`,
		`{"Action":"skip","Package":"example.com/p","Test":"TestWinOnly","Elapsed":0.0}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestUnauth"}`,
		`{"Action":"output","Package":"example.com/p","Test":"TestUnauth","Output":"    foo_test.go:10: linux only\n"}`,
		`{"Action":"skip","Package":"example.com/p","Test":"TestUnauth","Elapsed":0.0}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.01}`,
	}, "\n") + "\n"

	rules := map[string]oath.PlatformRule{
		"example.com/p/TestWinOnly": {RequiredPlatforms: []string{"windows/amd64"}},
	}

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:             "linux/amd64",
		IndependentObserver:  true,
		PreDeclaredPlatforms: rules,
		ExpectedCases: []string{
			"example.com/p/TestWinOnly",
			"example.com/p/TestUnauth",
			"example.com/p/TestWinAbsent",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Every observed skip stays visible as CaseSkip!
	winCase, ok := findCase(res.ObservedCases, "example.com/p/TestWinOnly")
	if !ok || winCase.Status != oath.CaseSkip {
		t.Fatalf("expected TestWinOnly visible as skip, got %+v", res.ObservedCases)
	}
	unauthCase, ok := findCase(res.ObservedCases, "example.com/p/TestUnauth")
	if !ok || unauthCase.Status != oath.CaseSkip {
		t.Fatalf("expected TestUnauth visible as skip, got %+v", res.ObservedCases)
	}

	// Only pre-declared inapplicable case is exempted.
	if !IsCasePlatformExempt("example.com/p/TestWinOnly", "linux/amd64", rules) {
		t.Fatalf("expected TestWinOnly exempt on linux/amd64")
	}
	if IsCasePlatformExempt("example.com/p/TestWinOnly", "windows/amd64", rules) {
		t.Fatalf("expected TestWinOnly required on windows/amd64")
	}
	if IsCasePlatformExempt("example.com/p/TestUnauth", "linux/amd64", rules) {
		t.Fatalf("unclassified skip must never be exempt")
	}

	// Non-exempt absent case must appear in MissingCases.
	if !containsStr(res.MissingCases, "example.com/p/TestWinAbsent") {
		t.Fatalf("expected TestWinAbsent in MissingCases, got %v", res.MissingCases)
	}
}

func TestEarlyTestMainExitZero_RealGo(t *testing.T) {
	dir := writeTempModule(t, map[string]string{
		"main_test.go": `package oathtest

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	os.Exit(0)
}

func TestNeverRuns(t *testing.T) {}
`,
	})

	out := runRealGoTestJSON(t, dir, "./...")
	res, err := NewAdapter().ParseStream(bytes.NewReader(out), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ExpectedCases:       []string{"example.com/oathtest/TestNeverRuns"},
	})
	if err != nil {
		t.Fatalf("unexpected parse error: %v\nstream:\n%s", err, string(out))
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true for early TestMain os.Exit(0), stream:\n%s", string(out))
	}
	if !containsStr(res.EarlyExitPkgs, "example.com/oathtest") {
		t.Fatalf("expected EarlyExitPkgs to contain example.com/oathtest, got %v\nstream:\n%s", res.EarlyExitPkgs, string(out))
	}
	if !containsStr(res.MissingCases, "example.com/oathtest/TestNeverRuns") {
		t.Fatalf("expected TestNeverRuns in MissingCases, got %v", res.MissingCases)
	}
}

func TestIncompleteTestOnEarlyExit(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestAborted"}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.01}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c, ok := findCase(res.ObservedCases, "example.com/p/TestAborted")
	if !ok || c.Status != oath.CaseIncomplete {
		t.Fatalf("expected CaseIncomplete, got %+v", res.ObservedCases)
	}
	if !containsStr(res.EarlyExitPkgs, "example.com/p") {
		t.Fatalf("expected early exit pkg, got %v", res.EarlyExitPkgs)
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true when no test emitted terminal event")
	}
}

func TestDuplicateTerminalEvents(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestDup"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestDup","Elapsed":0.01}`,
		`{"Action":"fail","Package":"example.com/p","Test":"TestDup","Elapsed":0.02}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.03}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ClaimMappings: map[string][]string{
			"example.com/p/TestDup": {"CLAIM-DUP"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c, ok := findCase(res.ObservedCases, "example.com/p/TestDup")
	if !ok || c.Status != oath.CaseDuplicate {
		t.Fatalf("expected CaseDuplicate, got %+v", res.ObservedCases)
	}
	if c.TerminalCount != 2 {
		t.Fatalf("expected TerminalCount=2, got %d", c.TerminalCount)
	}
	if !containsStr(res.DuplicateCases, "example.com/p/TestDup") {
		t.Fatalf("expected DuplicateCases to include TestDup, got %v", res.DuplicateCases)
	}
	if !containsStr(res.UnmappedClaims, "CLAIM-DUP") {
		t.Fatalf("duplicate event must leave CLAIM-DUP unmapped/unsatisfied, got %v", res.UnmappedClaims)
	}
}

func TestBuildError_RealGo(t *testing.T) {
	dir := writeTempModule(t, map[string]string{
		"broken.go": `package oathtest

func Broken() int {
	return "not an int"
}
`,
		"broken_test.go": `package oathtest

import "testing"

func TestBroken(t *testing.T) {}
`,
	})

	out := runRealGoTestJSON(t, dir, "./...")
	res, err := NewAdapter().ParseStream(bytes.NewReader(out), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected parse error: %v\nstream:\n%s", err, string(out))
	}
	if len(res.BuildFailedPkgs) == 0 {
		t.Fatalf("expected BuildFailedPkgs non-empty, stream:\n%s", string(out))
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true on build failure")
	}
}

func TestZeroTests_RealGo(t *testing.T) {
	dir := writeTempModule(t, map[string]string{
		"empty.go": `package oathtest

func Add(a, b int) int { return a + b }
`,
	})

	out := runRealGoTestJSON(t, dir, "./...")
	res, err := NewAdapter().ParseStream(bytes.NewReader(out), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected parse error: %v\nstream:\n%s", err, string(out))
	}
	if !res.StreamValid {
		t.Fatalf("expected StreamValid=true, got %s", res.StreamError)
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true")
	}
}

func TestMalformedAndTruncatedStreams(t *testing.T) {
	cases := []struct {
		name   string
		stream string
	}{
		{"empty", ""},
		{"garbage_line", "not json at all\n"},
		{"truncated_json", `{"Action":"start","Package":"p"`},
		{"missing_action", `{"Package":"p"}` + "\n"},
		{"duplicate_key", `{"Action":"start","Action":"pass","Package":"p"}` + "\n"},
		{"trailing_tokens", `{"Action":"start","Package":"p"} {}` + "\n"},
		{"unknown_action", `{"Action":"bogus","Package":"p"}` + "\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := NewAdapter().ParseStream(strings.NewReader(tc.stream), oath.GoTestParseOptions{
				Platform:            "linux/amd64",
				IndependentObserver: true,
			})
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if res.StreamValid {
				t.Fatalf("expected StreamValid=false for %s", tc.name)
			}
			if res.StreamError == "" {
				t.Fatalf("expected non-empty StreamError for %s", tc.name)
			}
		})
	}
}

func TestFiveOfSixClaimMapping(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBatch"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBatch/L1"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L1","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBatch/L2"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L2","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBatch/L3"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L3","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBatch/L4"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L4","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBatch/L5"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBatch/L5","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBatch","Elapsed":0.05}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.06}`,
	}, "\n") + "\n"

	mappings := map[string][]string{
		"example.com/p/TestBatch/L1": {"C1"},
		"example.com/p/TestBatch/L2": {"C2"},
		"example.com/p/TestBatch/L3": {"C3"},
		"example.com/p/TestBatch/L4": {"C4"},
		"example.com/p/TestBatch/L5": {"C5"},
		"example.com/p/TestBatch/L6": {"C6"}, // missing leaf!
	}

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ExpectedCases: []string{
			"example.com/p/TestBatch/L1",
			"example.com/p/TestBatch/L2",
			"example.com/p/TestBatch/L3",
			"example.com/p/TestBatch/L4",
			"example.com/p/TestBatch/L5",
			"example.com/p/TestBatch/L6",
		},
		ClaimMappings: mappings,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.CaseClaimLinks) != 5 {
		t.Fatalf("expected 5 mapped claim links, got %d: %+v", len(res.CaseClaimLinks), res.CaseClaimLinks)
	}
	for _, link := range res.CaseClaimLinks {
		if !link.Satisfied || link.EventID == "" {
			t.Fatalf("expected satisfied link with EventID, got %+v", link)
		}
	}
	if len(res.UnmappedClaims) != 1 || res.UnmappedClaims[0] != "C6" {
		t.Fatalf("expected UnmappedClaims=[C6], got %v", res.UnmappedClaims)
	}
	if len(res.MissingCases) != 1 || res.MissingCases[0] != "example.com/p/TestBatch/L6" {
		t.Fatalf("expected MissingCases=[L6], got %v", res.MissingCases)
	}
}

func TestMultiCaseClaimRequiresAllCasesPassing(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestA"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestA","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestB"}`,
		`{"Action":"fail","Package":"example.com/p","Test":"TestB","Elapsed":0.01}`,
		`{"Action":"fail","Package":"example.com/p","Elapsed":0.02}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ClaimMappings: map[string][]string{
			"example.com/p/TestA": {"SHARED"},
			"example.com/p/TestB": {"SHARED"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.CaseClaimLinks) != 2 {
		t.Fatalf("expected 2 links, got %+v", res.CaseClaimLinks)
	}
	for _, link := range res.CaseClaimLinks {
		if link.Satisfied {
			t.Fatalf("claim SHARED must NOT be satisfied when TestB failed: %+v", res.CaseClaimLinks)
		}
	}
}

func TestCandidateOnlyObserverCannotSatisfyClaims(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestA"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestA","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.01}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: false,
		ClaimMappings: map[string][]string{
			"example.com/p/TestA": {"C1"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.CaseClaimLinks) != 1 || res.CaseClaimLinks[0].Satisfied {
		t.Fatalf("candidate self-report must not satisfy claim: %+v", res.CaseClaimLinks)
	}
	if res.ObservedCases[0].Independent {
		t.Fatalf("expected Independent=false")
	}
}

func TestParentFailNotMaskedByPassingChildren(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestParent"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestParent/child"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestParent/child","Elapsed":0.01}`,
		`{"Action":"fail","Package":"example.com/p","Test":"TestParent","Elapsed":0.02}`,
		`{"Action":"fail","Package":"example.com/p","Elapsed":0.03}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	parent, ok := findCase(res.ObservedCases, "example.com/p/TestParent")
	if !ok || parent.Status != oath.CaseFail {
		t.Fatalf("failing parent must remain visible, got %+v", res.ObservedCases)
	}
	child, ok := findCase(res.ObservedCases, "example.com/p/TestParent/child")
	if !ok || child.Status != oath.CasePass {
		t.Fatalf("passing child must remain visible, got %+v", res.ObservedCases)
	}
}

func TestExpectedPackageMissingDetected(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/a"}`,
		`{"Action":"run","Package":"example.com/a","Test":"TestA"}`,
		`{"Action":"pass","Package":"example.com/a","Test":"TestA","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/a","Elapsed":0.01}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ExpectedPackages:    []string{"example.com/a", "example.com/b"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !containsStr(res.EarlyExitPkgs, "example.com/b") {
		t.Fatalf("expected omitted package example.com/b in EarlyExitPkgs, got %v", res.EarlyExitPkgs)
	}
}

func TestPackageLevelSkipFlagged(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/ran"}`,
		`{"Action":"run","Package":"example.com/ran","Test":"TestOK"}`,
		`{"Action":"pass","Package":"example.com/ran","Test":"TestOK","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/ran","Elapsed":0.01}`,
		`{"Action":"start","Package":"example.com/skipped"}`,
		`{"Action":"skip","Package":"example.com/skipped","Elapsed":0.0}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !containsStr(res.EarlyExitPkgs, "example.com/skipped") {
		t.Fatalf("expected skipped package in EarlyExitPkgs, got %v", res.EarlyExitPkgs)
	}
	obs, ok := findCase(res.ObservedCases, "example.com/skipped")
	if !ok || obs.Status != oath.CaseSkip {
		t.Fatalf("expected package-level CaseSkip observation for example.com/skipped, got %+v", res.ObservedCases)
	}

	// Explicitly platform-exempt skipped package must NOT be flagged.
	resExempt, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		PreDeclaredPlatforms: map[string]oath.PlatformRule{
			"example.com/skipped": {RequiredPlatforms: []string{"windows/amd64"}},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if containsStr(resExempt.EarlyExitPkgs, "example.com/skipped") {
		t.Fatalf("platform-exempt skipped package must not be in EarlyExitPkgs, got %v", resExempt.EarlyExitPkgs)
	}
	if _, ok := findCase(resExempt.ObservedCases, "example.com/skipped"); ok {
		t.Fatalf("platform-exempt skipped package must not emit CaseSkip, got %+v", resExempt.ObservedCases)
	}
}

func TestTestMainPrintingPassLineBypassDefeated(t *testing.T) {
	// Fake PASS\n printed by TestMain + os.Exit(0) without m.Run() or no-tests warning.
	fakeStream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/fake"}`,
		`{"Action":"output","Package":"example.com/fake","Output":"PASS\n"}`,
		`{"Action":"pass","Package":"example.com/fake","Elapsed":0.0}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(fakeStream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !containsStr(res.EarlyExitPkgs, "example.com/fake") {
		t.Fatalf("bare PASS\\n with 0 tests must be flagged in EarlyExitPkgs, got %v", res.EarlyExitPkgs)
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true")
	}

	// Genuine Go "testing: warning: no tests to run" is NOT flagged as early exit.
	realNoTests := strings.Join([]string{
		`{"Action":"start","Package":"example.com/empty"}`,
		`{"Action":"output","Package":"example.com/empty","Output":"testing: warning: no tests to run\n"}`,
		`{"Action":"output","Package":"example.com/empty","Output":"PASS\n"}`,
		`{"Action":"pass","Package":"example.com/empty","Elapsed":0.0}`,
	}, "\n") + "\n"

	resNoTests, err := NewAdapter().ParseStream(strings.NewReader(realNoTests), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if containsStr(resNoTests.EarlyExitPkgs, "example.com/empty") {
		t.Fatalf("genuine no-tests warning must not be flagged in EarlyExitPkgs, got %v", resNoTests.EarlyExitPkgs)
	}
}

func TestBuildOutputWarningWithPassNotBuildFail(t *testing.T) {
	warnStream := strings.Join([]string{
		`{"Action":"build-output","ImportPath":"example.com/warn","Output":"# example.com/warn\nwarning: unused\n"}`,
		`{"Action":"start","Package":"example.com/warn"}`,
		`{"Action":"run","Package":"example.com/warn","Test":"TestOK"}`,
		`{"Action":"pass","Package":"example.com/warn","Test":"TestOK","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/warn","Elapsed":0.01}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(warnStream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.BuildFailedPkgs) != 0 {
		t.Fatalf("non-fatal build-output must not mark BuildFailedPkgs, got %v", res.BuildFailedPkgs)
	}
	if _, ok := findCase(res.ObservedCases, "example.com/warn"); ok {
		t.Fatalf("non-fatal build-output must not emit CaseBuildFail, got %+v", res.ObservedCases)
	}
	if tc, ok := findCase(res.ObservedCases, "example.com/warn/TestOK"); !ok || tc.Status != oath.CasePass {
		t.Fatalf("expected TestOK to pass, got %+v", res.ObservedCases)
	}

	// Genuine build-fail or FailedBuild MUST still be flagged.
	failStream := strings.Join([]string{
		`{"Action":"build-output","ImportPath":"example.com/bad","Output":"syntax error\n"}`,
		`{"Action":"build-fail","ImportPath":"example.com/bad"}`,
		`{"Action":"fail","Package":"example.com/dep","FailedBuild":"example.com/bad","Elapsed":0.0}`,
	}, "\n") + "\n"
	resFail, err := NewAdapter().ParseStream(strings.NewReader(failStream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !containsStr(resFail.BuildFailedPkgs, "example.com/bad") || !containsStr(resFail.BuildFailedPkgs, "example.com/dep") {
		t.Fatalf("expected both bad and dep in BuildFailedPkgs, got %v", resFail.BuildFailedPkgs)
	}
}

func TestSiblingSubtestWithSlashPreserved(t *testing.T) {
	// TestFoo/a finishes BEFORE TestFoo/a/b runs -> sibling leaves, NOT parent/child!
	// TestBar/a stays active while TestBar/a/b runs -> true parent/child!
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestFoo"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestFoo/a"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestFoo/a","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestFoo/a/b"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestFoo/a/b","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestFoo","Elapsed":0.02}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBar"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBar/a"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestBar/a/b"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBar/a/b","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBar/a","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestBar","Elapsed":0.02}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.04}`,
	}, "\n") + "\n"

	res, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Sibling leaves TestFoo/a AND TestFoo/a/b must both be preserved.
	if a, ok := findCase(res.ObservedCases, "example.com/p/TestFoo/a"); !ok || a.Status != oath.CasePass {
		t.Fatalf("expected sibling leaf TestFoo/a preserved, got %+v", res.ObservedCases)
	}
	if ab, ok := findCase(res.ObservedCases, "example.com/p/TestFoo/a/b"); !ok || ab.Status != oath.CasePass {
		t.Fatalf("expected sibling leaf TestFoo/a/b preserved, got %+v", res.ObservedCases)
	}
	if _, ok := findCase(res.ObservedCases, "example.com/p/TestFoo"); ok {
		t.Fatalf("passing parent TestFoo should be omitted, got %+v", res.ObservedCases)
	}

	// Nested parent TestBar/a must be omitted while child TestBar/a/b is preserved.
	if _, ok := findCase(res.ObservedCases, "example.com/p/TestBar/a"); ok {
		t.Fatalf("passing parent TestBar/a should be omitted, got %+v", res.ObservedCases)
	}
	if ab, ok := findCase(res.ObservedCases, "example.com/p/TestBar/a/b"); !ok || ab.Status != oath.CasePass {
		t.Fatalf("expected nested leaf TestBar/a/b preserved, got %+v", res.ObservedCases)
	}
}

func TestTestlessPackageSkipVsExpectedPackageDeletion_R2_P1_1(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/tested"}`,
		`{"Action":"run","Package":"example.com/tested","Test":"TestOK"}`,
		`{"Action":"pass","Package":"example.com/tested","Test":"TestOK","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/tested","Elapsed":0.02}`,
		`{"Action":"start","Package":"example.com/notests"}`,
		`{"Action":"output","Package":"example.com/notests","Output":"?   \texample.com/notests\t[no test files]\n"}`,
		`{"Action":"skip","Package":"example.com/notests","Elapsed":0}`,
	}, "\n") + "\n"

	// 1. Legitimate testless package NOT in ExpectedPackages passes without spurious CaseSkip!
	resOK, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ExpectedPackages:    []string{"example.com/tested"},
	})
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(resOK.EarlyExitPkgs) != 0 || len(resOK.ObservedCases) != 1 || resOK.ObservedCases[0].Status != oath.CasePass {
		t.Fatalf("R2-P1-1: testless package outside ExpectedPackages should not fail: early=%v cases=%+v", resOK.EarlyExitPkgs, resOK.ObservedCases)
	}

	// 2. If example.com/notests WAS in ExpectedPackages (candidate deleted all *_test.go!), MUST fail closed!
	resDeleted, err := NewAdapter().ParseStream(strings.NewReader(stream), oath.GoTestParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ExpectedPackages:    []string{"example.com/tested", "example.com/notests"},
	})
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(resDeleted.EarlyExitPkgs) == 0 {
		t.Fatalf("R2-P1-1: deleting all tests from an ExpectedPackage MUST fail closed")
	}
}
