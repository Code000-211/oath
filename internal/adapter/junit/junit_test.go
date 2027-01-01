package junit

import (
	"errors"
	"strings"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func caseByID(t *testing.T, res *ParseResult, id string) oath.ObservedCase {
	t.Helper()
	for _, c := range res.ObservedCases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("expected case %q not found in observed cases: %+v", id, res.ObservedCases)
	return oath.ObservedCase{}
}

func TestUnknownAndEmptyDialectFailClosed(t *testing.T) {
	xmlDoc := `<testsuite name="s" tests="1"><testcase classname="c" name="t1"/></testsuite>`
	for _, dialect := range []Dialect{"", "junit4", "maven", "surefire", "CTEST"} {
		res, err := ParseXML(strings.NewReader(xmlDoc), ParseOptions{Dialect: dialect})
		if err == nil {
			t.Fatalf("expected error for dialect %q, got nil", dialect)
		}
		var ge *oath.GateError
		if !errors.As(err, &ge) {
			t.Fatalf("expected *oath.GateError for dialect %q, got %T: %v", dialect, err, err)
		}
		if ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonInvalidSignatureOrSchema {
			t.Fatalf("dialect %q: expected policy_violation/invalid_signature_or_schema, got %s/%s", dialect, ge.Status, ge.ReasonCode)
		}
		if res.StreamValid {
			t.Fatalf("dialect %q: StreamValid must be false", dialect)
		}
	}
}

func TestCTestDisabledAndNotRunNeverPass(t *testing.T) {
	doc := `<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="ctest_suite" tests="4" failures="1" errors="0">
  <testcase classname="math" name="add_ok" status="run" time="0.012"/>
  <testcase classname="math" name="disabled_test" status="disabled" time="0"/>
  <testcase classname="math" name="notrun_test" status="notrun" time="0"/>
  <testcase classname="math" name="fail_test" status="run" time="0.005">
    <failure message="assertion failed">1 != 2</failure>
  </testcase>
</testsuite>`

	res, err := ParseXML(strings.NewReader(doc), ParseOptions{
		Dialect:             DialectCTest,
		Platform:            "linux/amd64",
		Purpose:             "unit",
		IndependentObserver: true,
		ExpectedCases: []string{
			"ctest_suite/math/add_ok",
			"ctest_suite/math/disabled_test",
			"ctest_suite/math/notrun_test",
			"ctest_suite/math/fail_test",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.StreamValid || res.ZeroCaseSuite {
		t.Fatalf("expected valid non-zero suite: valid=%v zero=%v err=%s", res.StreamValid, res.ZeroCaseSuite, res.StreamError)
	}

	if got := caseByID(t, res, "ctest_suite/math/add_ok"); got.Status != oath.CasePass {
		t.Fatalf("add_ok: expected pass, got %s", got.Status)
	}
	if got := caseByID(t, res, "ctest_suite/math/disabled_test"); got.Status != oath.CaseSkip {
		t.Fatalf("disabled_test: expected skip (never pass), got %s", got.Status)
	}
	if got := caseByID(t, res, "ctest_suite/math/notrun_test"); got.Status != oath.CaseIncomplete {
		t.Fatalf("notrun_test: expected incomplete (never pass), got %s", got.Status)
	}
	if got := caseByID(t, res, "ctest_suite/math/fail_test"); got.Status != oath.CaseFail {
		t.Fatalf("fail_test: expected fail, got %s", got.Status)
	}
	if len(res.DisabledCases) != 1 || res.DisabledCases[0] != "ctest_suite/math/disabled_test" {
		t.Fatalf("unexpected DisabledCases: %v", res.DisabledCases)
	}
	if len(res.NotRunCases) != 1 || res.NotRunCases[0] != "ctest_suite/math/notrun_test" {
		t.Fatalf("unexpected NotRunCases: %v", res.NotRunCases)
	}
}

func TestGTestSuppressedWithoutSkippedChildNeverPasses(t *testing.T) {
	doc := `<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="4" failures="0" name="AllTests">
  <testsuite name="FooTest" tests="4" failures="0" errors="0">
    <testcase name="RunsClean" status="run" result="completed" time="0.001" classname="FooTest"/>
    <testcase name="SuppressedCase" status="notrun" result="suppressed" time="0" classname="FooTest"/>
    <testcase name="NotRunOther" status="notrun" result="completed" time="0" classname="FooTest"/>
    <testcase name="UnknownStatus" status="deferred" result="completed" time="0" classname="FooTest"/>
  </testsuite>
</testsuites>`

	res, err := ParseXML(strings.NewReader(doc), ParseOptions{
		Dialect:             DialectGTest,
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := caseByID(t, res, "FooTest/FooTest/RunsClean"); got.Status != oath.CasePass {
		t.Fatalf("RunsClean: expected pass, got %s", got.Status)
	}
	sup := caseByID(t, res, "FooTest/FooTest/SuppressedCase")
	if sup.Status != oath.CaseSkip {
		t.Fatalf("SuppressedCase: expected skip (never pass), got %s", sup.Status)
	}
	if !strings.Contains(strings.ToLower(sup.Diagnostic), "suppressed") {
		t.Fatalf("SuppressedCase: expected diagnostic to mention suppressed, got %q", sup.Diagnostic)
	}
	if len(res.SuppressedCases) != 1 || res.SuppressedCases[0] != "FooTest/FooTest/SuppressedCase" {
		t.Fatalf("unexpected SuppressedCases: %v", res.SuppressedCases)
	}
	if got := caseByID(t, res, "FooTest/FooTest/NotRunOther"); got.Status != oath.CaseIncomplete {
		t.Fatalf("NotRunOther: expected incomplete, got %s", got.Status)
	}
	if got := caseByID(t, res, "FooTest/FooTest/UnknownStatus"); got.Status != oath.CaseIncomplete {
		t.Fatalf("UnknownStatus: expected incomplete, got %s", got.Status)
	}
}

func TestStandardV1ElementsAndDuplicates(t *testing.T) {
	doc := `<testsuite name="std" tests="5" failures="1" errors="1">
  <testcase classname="p" name="ok"/>
  <testcase classname="p" name="skip"><skipped message="windows only"/></testcase>
  <testcase classname="p" name="fail"><failure>boom</failure></testcase>
  <testcase classname="p" name="err"><error>panic</error></testcase>
  <testcase classname="p" name="ok"/>
</testsuite>`

	res, err := ParseXML(strings.NewReader(doc), ParseOptions{
		Dialect:             DialectStandardV1,
		Platform:            "linux/amd64",
		IndependentObserver: true,
		ExpectedCases: []string{
			"std/p/ok",
			"std/p/win_only",
			"std/p/missing_linux",
		},
		PreDeclaredPlatforms: map[string]oath.PlatformRule{
			"std/p/win_only": {RequiredPlatforms: []string{"windows/amd64"}},
		},
		ClaimMappings: map[string][]string{
			"std/p/ok":   {"C1"},
			"std/p/skip": {"C2"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := caseByID(t, res, "std/p/ok"); got.Status != oath.CaseDuplicate || got.TerminalCount != 2 {
		t.Fatalf("dup ok: expected duplicate count=2, got status=%s count=%d", got.Status, got.TerminalCount)
	}
	if len(res.DuplicateCases) != 1 || res.DuplicateCases[0] != "std/p/ok" {
		t.Fatalf("unexpected DuplicateCases: %v", res.DuplicateCases)
	}
	// Skip message "windows only" MUST NOT infer platform exemption.
	if got := caseByID(t, res, "std/p/skip"); got.Status != oath.CaseSkip {
		t.Fatalf("skip: expected skip, got %s", got.Status)
	}
	if got := caseByID(t, res, "std/p/fail"); got.Status != oath.CaseFail {
		t.Fatalf("fail: expected fail, got %s", got.Status)
	}
	if got := caseByID(t, res, "std/p/err"); got.Status != oath.CaseFail {
		t.Fatalf("err: expected fail, got %s", got.Status)
	}
	// Pre-declared windows-only case is exempt from MissingCases on linux/amd64.
	if len(res.MissingCases) != 1 || res.MissingCases[0] != "std/p/missing_linux" {
		t.Fatalf("unexpected MissingCases: %v", res.MissingCases)
	}
	// Claim C1 mapped to duplicate case must be unmapped; C2 mapped to skip must not be satisfied.
	if len(res.UnmappedClaims) != 1 || res.UnmappedClaims[0] != "C1" {
		t.Fatalf("unexpected UnmappedClaims: %v", res.UnmappedClaims)
	}
	for _, link := range res.CaseClaimLinks {
		if link.ClaimID == "C2" && link.Satisfied {
			t.Fatalf("skip must never satisfy claim C2")
		}
	}
}

func TestXXEAndDTDRejected(t *testing.T) {
	cases := []struct {
		name string
		xml  string
	}{
		{
			name: "doctype_xxe",
			xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<testsuite name="s" tests="1"><testcase classname="c" name="&xxe;"/></testsuite>`,
		},
		{
			name: "doctype_billion_laughs",
			xml: `<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>
<testsuite name="s" tests="1"><testcase classname="c" name="&lol2;"/></testsuite>`,
		},
		{
			name: "unknown_entity",
			xml: `<testsuite name="s" tests="1"><testcase classname="c" name="&secret;"/></testsuite>`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseXML(strings.NewReader(tc.xml), ParseOptions{Dialect: DialectStandardV1})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if res.StreamValid {
				t.Fatalf("%s: StreamValid must be false", tc.name)
			}
			var ge *oath.GateError
			if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
				t.Fatalf("%s: expected policy_violation GateError, got %v", tc.name, err)
			}
		})
	}
}

func TestTruncatedMalformedAndZeroCaseSuite(t *testing.T) {
	// Truncated XML
	res, err := ParseXML(strings.NewReader(`<testsuite name="s" tests="1"><testcase classname="c" name="t1"`), ParseOptions{
		Dialect: DialectStandardV1,
	})
	if err == nil || res.StreamValid {
		t.Fatalf("expected truncated XML failure, got res=%+v err=%v", res, err)
	}

	// Exceeds MaxBytes
	big := `<testsuite name="s" tests="1"><testcase classname="c" name="` + strings.Repeat("a", 200) + `"/></testsuite>`
	res, err = ParseXML(strings.NewReader(big), ParseOptions{
		Dialect:  DialectStandardV1,
		MaxBytes: 64,
	})
	if err == nil || !res.Truncated || res.StreamValid {
		t.Fatalf("expected size truncation failure, got truncated=%v valid=%v err=%v", res.Truncated, res.StreamValid, err)
	}

	// Zero-case suite
	res, err = ParseXML(strings.NewReader(`<testsuite name="empty" tests="0"/>`), ParseOptions{
		Dialect:        DialectStandardV1,
		ExpectedSuites: []string{"empty"},
	})
	if err != nil {
		t.Fatalf("unexpected parse error on well-formed empty suite: %v", err)
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true")
	}
	if len(res.MissingSuites) != 1 || res.MissingSuites[0] != "empty" {
		t.Fatalf("expected empty suite flagged as missing/zero-case, got %v", res.MissingSuites)
	}

	// Suite declaring tests="2" but containing 0 cases
	res, err = ParseXML(strings.NewReader(`<testsuite name="lied" tests="2"/>`), ParseOptions{
		Dialect: DialectStandardV1,
	})
	if err == nil || res.StreamValid {
		t.Fatalf("expected mismatch error when tests=2 has 0 cases, got valid=%v err=%v", res.StreamValid, err)
	}

	// Nil reader
	res, err = ParseXML(nil, ParseOptions{Dialect: DialectStandardV1})
	if err == nil || res.StreamValid || !res.ZeroCaseSuite {
		t.Fatalf("expected nil reader error, got res=%+v err=%v", res, err)
	}
}

func TestNestedTestSuitesPreserveAllCases(t *testing.T) {
	doc := `<testsuites>
  <testsuite name="outer" tests="1">
    <testcase classname="o" name="before"/>
    <testsuite name="inner" tests="1">
      <testcase classname="i" name="nested"/>
    </testsuite>
    <testcase classname="o" name="after"/>
  </testsuite>
</testsuites>`
	// Outer has 2 direct cases while declaring tests=1 -> caught as mismatch.
	res, err := ParseXML(strings.NewReader(doc), ParseOptions{Dialect: DialectStandardV1})
	if err == nil || res.StreamValid {
		t.Fatalf("expected tests count mismatch for outer suite, got valid=%v err=%v", res.StreamValid, err)
	}

	docValid := strings.Replace(doc, `name="outer" tests="1"`, `name="outer" tests="2"`, 1)
	res, err = ParseXML(strings.NewReader(docValid), ParseOptions{Dialect: DialectStandardV1})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.ObservedCases) != 3 {
		t.Fatalf("expected 3 observed cases across nested suites, got %d: %+v", len(res.ObservedCases), res.ObservedCases)
	}
	_ = caseByID(t, res, "outer/o/before")
	_ = caseByID(t, res, "inner/i/nested")
	_ = caseByID(t, res, "outer/o/after")
}

// Regression tests for P0-12, P1-06, P2-02.
func TestRejectDuplicateXMLAttributes(t *testing.T) {
	cases := []struct {
		name string
		xml  string
	}{
		{
			name: "ctest_status_overwrite",
			xml:  `<testsuite name="s" tests="1"><testcase name="t1" status="disabled" status="run"/></testsuite>`,
		},
		{
			name: "gtest_status_result_overwrite",
			xml:  `<testsuite name="s" tests="1"><testcase name="t1" status="notrun" result="suppressed" status="run" result="completed"/></testsuite>`,
		},
		{
			name: "duplicate_testcase_name",
			xml:  `<testsuite name="s" tests="1"><testcase name="a" name="b"/></testsuite>`,
		},
		{
			name: "duplicate_testsuite_tests",
			xml:  `<testsuite name="s" tests="1" tests="0"><testcase name="t1"/></testsuite>`,
		},
		{
			name: "duplicate_testsuite_failures",
			xml:  `<testsuite name="s" tests="1" failures="1" failures="0"><testcase name="t1"/></testsuite>`,
		},
		{
			name: "duplicate_testsuites_tests",
			xml:  `<testsuites tests="1" tests="0"><testsuite name="s" tests="1"><testcase name="t1"/></testsuite></testsuites>`,
		},
		{
			name: "duplicate_child_failure_attr",
			xml:  `<testsuite name="s" tests="1"><testcase name="t1"><failure message="m1" message="m2"/></testcase></testsuite>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseXML(strings.NewReader(tc.xml), ParseOptions{Dialect: DialectCTest})
			if err == nil || res.StreamValid {
				t.Fatalf("%s: expected duplicate attribute rejection, got valid=%v err=%v", tc.name, res.StreamValid, err)
			}
			var ge *oath.GateError
			if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
				t.Fatalf("%s: expected StatusPolicyViolation, got %v", tc.name, err)
			}
		})
	}
}

func TestSuppressedAcrossAllDialectsAndCounterReconciliation(t *testing.T) {
	supXML := `<testsuite name="s" tests="1"><testcase classname="c" name="t1" status="notrun" result="suppressed"/></testsuite>`
	for _, dialect := range []Dialect{DialectStandardV1, DialectCTest, DialectGTest} {
		res, err := ParseXML(strings.NewReader(supXML), ParseOptions{Dialect: dialect})
		if err != nil {
			t.Fatalf("dialect %s: unexpected error: %v", dialect, err)
		}
		got := caseByID(t, res, "s/c/t1")
		if got.Status == oath.CasePass {
			t.Fatalf("dialect %s: result=suppressed must NEVER pass, got %+v", dialect, got)
		}
		if len(res.SuppressedCases) != 1 {
			t.Fatalf("dialect %s: expected SuppressedCases populated, got %v", dialect, res.SuppressedCases)
		}
	}

	// Partially stripped failures (declares failures=2, only 1 failing testcase).
	partialFail := `<testsuite name="s" tests="2" failures="2" errors="0">
		<testcase classname="c" name="ok"/>
		<testcase classname="c" name="f1"><failure>boom</failure></testcase>
	</testsuite>`
	if res, err := ParseXML(strings.NewReader(partialFail), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected partial stripped failure mismatch rejection, got valid=%v err=%v", res.StreamValid, err)
	}

	// Suite disabled/skipped counter mismatches.
	badDisabled := `<testsuite name="s" tests="1" disabled="1"><testcase classname="c" name="ok"/></testsuite>`
	if res, err := ParseXML(strings.NewReader(badDisabled), ParseOptions{Dialect: DialectCTest}); err == nil || res.StreamValid {
		t.Fatalf("expected testsuite disabled mismatch rejection, got valid=%v err=%v", res.StreamValid, err)
	}
	badSkipped := `<testsuite name="s" tests="1" skipped="1"><testcase classname="c" name="ok"/></testsuite>`
	if res, err := ParseXML(strings.NewReader(badSkipped), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected testsuite skipped mismatch rejection, got valid=%v err=%v", res.StreamValid, err)
	}

	// Root <testsuites> counter mismatches.
	badRoot := `<testsuites tests="2" failures="1"><testsuite name="s" tests="1" failures="0"><testcase classname="c" name="ok"/></testsuite></testsuites>`
	if res, err := ParseXML(strings.NewReader(badRoot), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected root <testsuites> counter mismatch rejection, got valid=%v err=%v", res.StreamValid, err)
	}

	// Multiple root elements / trailing element after </testsuites>.
	multiRoot := `<testsuites><testsuite name="s" tests="1"><testcase name="t1"/></testsuite></testsuites><testsuite name="evil" tests="0"/>`
	if res, err := ParseXML(strings.NewReader(multiRoot), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected multiple root elements rejection, got valid=%v err=%v", res.StreamValid, err)
	}
	multiSuiteRoot := `<testsuite name="s1" tests="1"><testcase name="t1"/></testsuite><testsuite name="s2" tests="1"><testcase name="t2"/></testsuite>`
	if res, err := ParseXML(strings.NewReader(multiSuiteRoot), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected trailing <testsuite> after root close rejection, got valid=%v err=%v", res.StreamValid, err)
	}
}

func TestNamespacesAndCaseIDCollisionsRejected(t *testing.T) {
	nsElem := `<ns:testsuite xmlns:ns="http://evil.example" name="s" tests="1"><ns:testcase name="t1"/></ns:testsuite>`
	if res, err := ParseXML(strings.NewReader(nsElem), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected namespaced element rejection, got valid=%v err=%v", res.StreamValid, err)
	}
	nsAttr := `<testsuite xmlns:evil="http://evil.example" name="s" tests="1"><testcase name="t1" evil:status="run"/></testsuite>`
	if res, err := ParseXML(strings.NewReader(nsAttr), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected namespaced attribute rejection, got valid=%v err=%v", res.StreamValid, err)
	}

	// Slash inside suite/classname must not collide.
	slashDoc := `<testsuites>
		<testsuite name="a/b" tests="1"><testcase classname="c" name="d"/></testsuite>
		<testsuite name="a" tests="1"><testcase classname="b/c" name="d"/></testsuite>
	</testsuites>`
	res, err := ParseXML(strings.NewReader(slashDoc), ParseOptions{Dialect: DialectStandardV1})
	if err != nil || !res.StreamValid {
		t.Fatalf("unexpected error on distinct slash-containing names: %v", err)
	}
	if len(res.ObservedCases) != 2 {
		t.Fatalf("expected 2 distinct cases without join collision, got %d: %+v", len(res.ObservedCases), res.ObservedCases)
	}

	// Empty-slot collision: (suite="a", class="", name="b") vs (suite="", class="a", name="b").
	slotCollision := `<testsuites>
		<testsuite name="a" tests="1"><testcase classname="" name="b"/></testsuite>
		<testsuite name="" tests="1"><testcase classname="a" name="b"/></testsuite>
	</testsuites>`
	if res, err := ParseXML(strings.NewReader(slotCollision), ParseOptions{Dialect: DialectStandardV1}); err == nil || res.StreamValid {
		t.Fatalf("expected empty-slot case ID collision rejection, got valid=%v err=%v", res.StreamValid, err)
	}
}
