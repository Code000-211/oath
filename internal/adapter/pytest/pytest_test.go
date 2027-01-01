package pytest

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

func TestValidateInvocationIndependentAcceptance(t *testing.T) {
	cfg := PytestConfig{
		IndependentAcceptance:  true,
		AllowedPlugins:         []string{"json-report"},
		ProtectedConfigPath:    "/protected/pytest.ini",
		RequireProtectedConfig: true,
		ProtectedImportPaths:   []string{"/protected/tests"},
		Env:                    map[string]string{"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
		CandidateFiles:         []string{"src/app.py", "tests/test_app.py"},
	}

	validArgs := []string{
		"--noconftest",
		"-o", `addopts=""`,
		"-p", "json-report",
		"-p", "no:cacheprovider",
		"-c", "/protected/pytest.ini",
		"--rootdir", "/protected/tests",
	}
	if err := ValidateInvocation(validArgs, cfg); err != nil {
		t.Fatalf("expected valid independent acceptance args to pass, got %v", err)
	}

	// Separate -o addopts= without quotes also valid.
	validArgs2 := []string{"--noconftest", "-o", "addopts=", "-c", "/protected/pytest.ini"}
	if err := ValidateInvocation(validArgs2, cfg); err != nil {
		t.Fatalf("expected -o addopts= to pass, got %v", err)
	}

	// Missing --noconftest MUST fail.
	if err := ValidateInvocation([]string{"-o", `addopts=""`, "-c", "/protected/pytest.ini"}, cfg); err == nil {
		t.Fatalf("expected missing --noconftest to fail")
	}

	// Missing -o addopts="" MUST fail.
	if err := ValidateInvocation([]string{"--noconftest", "-c", "/protected/pytest.ini"}, cfg); err == nil {
		t.Fatalf("expected missing -o addopts=\"\" to fail")
	}

	// Non-empty -o addopts override (even after empty addopts) MUST fail.
	if err := ValidateInvocation([]string{"--noconftest", "-o", `addopts=""`, "-o", `addopts="-k only_one"`, "-c", "/protected/pytest.ini"}, cfg); err == nil {
		t.Fatalf("expected non-empty -o addopts to fail")
	}

	// Unauthorized plugin MUST fail.
	if err := ValidateInvocation([]string{"--noconftest", "-o", `addopts=""`, "-p", "evil_plugin", "-c", "/protected/pytest.ini"}, cfg); err == nil {
		t.Fatalf("expected unauthorized plugin to fail")
	}

	// Missing protected config MUST fail.
	if err := ValidateInvocation([]string{"--noconftest", "-o", `addopts=""`}, cfg); err == nil {
		t.Fatalf("expected missing protected config to fail")
	}

	// Unauthorized autoload env vars MUST all fail.
	for _, envKey := range []string{"PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONOPTIMIZE"} {
		badCfg := cfg
		badCfg.Env = map[string]string{envKey: "anything"}
		if err := ValidateInvocation(validArgs, badCfg); err == nil {
			t.Fatalf("expected %s to be rejected in independent acceptance mode", envKey)
		}
	}

	// Candidate conftest.py / sitecustomize.py / usercustomize.py / *.pth MUST fail.
	for _, shim := range []string{"conftest.py", "tests/conftest.py", "pkg/sitecustomize.py", "usercustomize.py", "evil.pth"} {
		badCfg := cfg
		badCfg.CandidateFiles = []string{shim}
		if err := ValidateInvocation(validArgs, badCfg); err == nil {
			t.Fatalf("expected candidate shim %q to be rejected", shim)
		}
	}

	// Isolated project-fixture run allows project conftest.py and omits --noconftest.
	projCfg := PytestConfig{
		IndependentAcceptance: false,
		CandidateFiles:        []string{"tests/conftest.py"},
		Env:                   map[string]string{"PYTHONPATH": "/work/src"},
	}
	if err := ValidateInvocation([]string{"tests/"}, projCfg); err != nil {
		t.Fatalf("expected isolated project-fixture run to pass, got %v", err)
	}
}

func TestParseReportOutcomesAndTeardownFailureOverride(t *testing.T) {
	report := `{
  "exitcode": 1,
  "summary": {"passed": 1, "failed": 1, "skipped": 1, "xfailed": 1, "xpassed": 1, "error": 1, "total": 6, "collected": 6},
  "tests": [
    {
      "nodeid": "tests/test_a.py::test_pass",
      "outcome": "passed",
      "setup": {"outcome": "passed", "duration": 0.01},
      "call": {"outcome": "passed", "duration": 0.02},
      "teardown": {"outcome": "passed", "duration": 0.005}
    },
    {
      "nodeid": "tests/test_a.py::test_teardown_fail",
      "outcome": "passed",
      "setup": {"outcome": "passed"},
      "call": {"outcome": "passed"},
      "teardown": {"outcome": "failed", "stderr": "resource leak"}
    },
    {
      "nodeid": "tests/test_a.py::test_setup_error",
      "outcome": "error",
      "setup": {"outcome": "error", "stderr": "fixture boom"}
    },
    {
      "nodeid": "tests/test_a.py::test_skip",
      "outcome": "skipped",
      "setup": {"outcome": "skipped", "stdout": "windows only"}
    },
    {
      "nodeid": "tests/test_a.py::test_xfail",
      "outcome": "xfailed",
      "call": {"outcome": "skipped", "wasxfail": "known bug"}
    },
    {
      "nodeid": "tests/test_a.py::test_xpass",
      "outcome": "xpassed",
      "call": {"outcome": "passed", "wasxfail": "unexpected pass"}
    }
  ]
}`

	res, err := ParseReport(strings.NewReader(report), ParseOptions{
		Platform:            "linux/amd64",
		Purpose:             "acceptance",
		IndependentObserver: true,
		ExpectedCases: []string{
			"tests/test_a.py::test_pass",
			"tests/test_a.py::test_win_exempt",
			"tests/test_a.py::test_missing",
		},
		PreDeclaredPlatforms: map[string]oath.PlatformRule{
			"tests/test_a.py::test_win_exempt": {RequiredPlatforms: []string{"windows/amd64"}},
		},
		ClaimMappings: map[string][]string{
			"tests/test_a.py::test_pass":          {"C_PASS"},
			"tests/test_a.py::test_teardown_fail": {"C_TD"},
			"tests/test_a.py::test_xfail":         {"C_XF"},
			"tests/test_a.py::test_xpass":         {"C_XP"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.StreamValid || res.ZeroCaseSuite {
		t.Fatalf("expected valid non-zero report, valid=%v zero=%v err=%s", res.StreamValid, res.ZeroCaseSuite, res.StreamError)
	}
	if got := caseByID(t, res, "tests/test_a.py::test_pass"); got.Status != oath.CasePass {
		t.Fatalf("test_pass: expected pass, got %s", got.Status)
	}
	// Teardown failure MUST override call pass!
	if got := caseByID(t, res, "tests/test_a.py::test_teardown_fail"); got.Status != oath.CaseFail {
		t.Fatalf("test_teardown_fail: expected fail (teardown overrides call pass), got %s", got.Status)
	}
	if got := caseByID(t, res, "tests/test_a.py::test_setup_error"); got.Status != oath.CaseFail {
		t.Fatalf("test_setup_error: expected fail, got %s", got.Status)
	}
	if got := caseByID(t, res, "tests/test_a.py::test_skip"); got.Status != oath.CaseSkip {
		t.Fatalf("test_skip: expected skip, got %s", got.Status)
	}
	if got := caseByID(t, res, "tests/test_a.py::test_xfail"); got.Status != oath.CaseXFail {
		t.Fatalf("test_xfail: expected xfail, got %s", got.Status)
	}
	if got := caseByID(t, res, "tests/test_a.py::test_xpass"); got.Status != oath.CaseXPass {
		t.Fatalf("test_xpass: expected xpass, got %s", got.Status)
	}
	if len(res.MissingCases) != 1 || res.MissingCases[0] != "tests/test_a.py::test_missing" {
		t.Fatalf("unexpected MissingCases: %v", res.MissingCases)
	}
	if len(res.XFailedCases) != 1 || len(res.XPassedCases) != 1 || len(res.SkippedCases) != 1 || len(res.ErrorCases) != 1 {
		t.Fatalf("unexpected classification buckets: xfail=%v xpass=%v skip=%v err=%v", res.XFailedCases, res.XPassedCases, res.SkippedCases, res.ErrorCases)
	}
	for _, link := range res.CaseClaimLinks {
		if link.ClaimID == "C_PASS" && !link.Satisfied {
			t.Fatalf("expected C_PASS satisfied")
		}
		if (link.ClaimID == "C_TD" || link.ClaimID == "C_XF" || link.ClaimID == "C_XP") && link.Satisfied {
			t.Fatalf("claim %s must not be satisfied", link.ClaimID)
		}
	}
}

func TestParseReportDuplicatesStrictJSONAndZeroCases(t *testing.T) {
	// Duplicate nodeid
	dupNode := `{"tests":[
		{"nodeid":"tests/t.py::test_dup","outcome":"passed"},
		{"nodeid":"tests/t.py::test_dup","outcome":"passed"}
	]}`
	res, err := ParseReport(strings.NewReader(dupNode), ParseOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := caseByID(t, res, "tests/t.py::test_dup"); got.Status != oath.CaseDuplicate || got.TerminalCount != 2 {
		t.Fatalf("expected duplicate count=2, got %s/%d", got.Status, got.TerminalCount)
	}

	// Duplicate JSON key rejected via receipt.DecodeStrictJSON
	dupKey := `{"tests":[{"nodeid":"t::a","outcome":"failed","outcome":"passed"}]}`
	res, err = ParseReport(strings.NewReader(dupKey), ParseOptions{})
	if err == nil || res.StreamValid {
		t.Fatalf("expected duplicate JSON key rejection")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonDuplicateJSONKey {
		t.Fatalf("expected ReasonDuplicateJSONKey, got %v", err)
	}

	// Case-variant JSON key rejected
	badCase := `{"tests":[{"nodeid":"t::a","Outcome":"passed"}]}`
	if _, err := ParseReport(strings.NewReader(badCase), ParseOptions{}); err == nil {
		t.Fatalf("expected non-exact-case JSON key rejection")
	}

	// Zero-case suite flagged
	res, err = ParseReport(strings.NewReader(`{"tests":[]}`), ParseOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true")
	}

	// Summary mismatch caught
	mismatch := `{"summary":{"total":2,"failed":1},"tests":[{"nodeid":"t::a","outcome":"passed"}]}`
	if _, err := ParseReport(strings.NewReader(mismatch), ParseOptions{}); err == nil {
		t.Fatalf("expected summary mismatch rejection")
	}

	// Truncation caught
	if res, err := ParseReport(strings.NewReader(`{"tests":[{"nodeid":"`+strings.Repeat("a", 128)+`","outcome":"passed"}]}`), ParseOptions{MaxBytes: 32}); err == nil || !res.Truncated {
		t.Fatalf("expected truncation rejection, got truncated=%v err=%v", res.Truncated, err)
	}
}

// Regression tests for P0-15 and P1-08.
func TestValidateInvocationP015Hardening(t *testing.T) {
	baseCfg := func() PytestConfig {
		return PytestConfig{
			IndependentAcceptance:  true,
			AllowedPlugins:         []string{"json-report"},
			ProtectedConfigPath:    "/protected/pytest.ini",
			RequireProtectedConfig: true,
			ProtectedImportPaths:   []string{"/protected/tests"},
			Env:                    map[string]string{"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
			CandidateFiles:         []string{"src/app.py"},
		}
	}
	baseArgs := []string{"--noconftest", "-o", `addopts=""`, "-c", "/protected/pytest.ini"}

	// (a) Non-addopts -o / --override-ini keys forbidden.
	for name, args := range map[string][]string{
		"o_pythonpath":           {"--noconftest", "-o", `addopts=""`, "-o", "pythonpath=/evil", "-c", "/protected/pytest.ini"},
		"o_python_files":         {"--noconftest", "-o", `addopts=""`, "-o", "python_files=none.py", "-c", "/protected/pytest.ini"},
		"o_norecursedirs":        {"--noconftest", "-o", `addopts=""`, "-o", "norecursedirs=*", "-c", "/protected/pytest.ini"},
		"override_ini_pypath":    {"--noconftest", "-o", `addopts=""`, "--override-ini=pythonpath=/evil", "-c", "/protected/pytest.ini"},
		"combined_qp":            {"--noconftest", "-o", `addopts=""`, "-qp", "evil_plugin", "-c", "/protected/pytest.ini"},
		"combined_vc":            {"--noconftest", "-o", `addopts=""`, "-vc", "/evil/pytest.ini", "-c", "/protected/pytest.ini"},
		"combined_qo":            {"--noconftest", "-o", `addopts=""`, "-qo", `addopts="-k none"`, "-c", "/protected/pytest.ini"},
		"filter_k":               append(append([]string(nil), baseArgs...), "-k", "only_one"),
		"filter_m":               append(append([]string(nil), baseArgs...), "-m", "smoke"),
		"deselect":               append(append([]string(nil), baseArgs...), "--deselect", "tests/t.py::a"),
		"ignore":                 append(append([]string(nil), baseArgs...), "--ignore", "tests/"),
		"ignore_glob":            append(append([]string(nil), baseArgs...), "--ignore-glob=*.py"),
		"short_x":                append(append([]string(nil), baseArgs...), "-x"),
		"exitfirst":              append(append([]string(nil), baseArgs...), "--exitfirst"),
		"maxfail":                append(append([]string(nil), baseArgs...), "--maxfail=1"),
		"last_failed":            append(append([]string(nil), baseArgs...), "--lf"),
		"failed_first":           append(append([]string(nil), baseArgs...), "--ff"),
		"collect_only":           append(append([]string(nil), baseArgs...), "--collect-only"),
		"confcutdir":             append(append([]string(nil), baseArgs...), "--confcutdir=/tmp"),
		"import_mode":            append(append([]string(nil), baseArgs...), "--import-mode=importlib"),
	} {
		if err := ValidateInvocation(args, baseCfg()); err == nil {
			t.Fatalf("%s: expected rejection, got nil", name)
		}
	}

	// (c) Omitted or non-"1" PYTEST_DISABLE_PLUGIN_AUTOLOAD and blocked env vars.
	noAutoloadCfg := baseCfg()
	noAutoloadCfg.Env = map[string]string{}
	if err := ValidateInvocation(baseArgs, noAutoloadCfg); err == nil {
		t.Fatal("expected omitted PYTEST_DISABLE_PLUGIN_AUTOLOAD rejected")
	}
	for _, k := range []string{"PYTHONUSERBASE", "PYTHONHOME", "VIRTUAL_ENV", "LD_PRELOAD", "RUSTFLAGS"} {
		badEnvCfg := baseCfg()
		badEnvCfg.Env = map[string]string{"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", k: "/evil"}
		if err := ValidateInvocation(baseArgs, badEnvCfg); err == nil {
			t.Fatalf("expected env var %s rejected", k)
		}
	}

	// (e) Backslash-normalized shims and auto-discovered config files when -c omitted.
	for _, shim := range []string{`tests\conftest.py`, `pkg\sitecustomize.py`, `sub\evil.pth`} {
		badCfg := baseCfg()
		badCfg.CandidateFiles = []string{shim}
		if err := ValidateInvocation(baseArgs, badCfg); err == nil {
			t.Fatalf("expected backslash shim %q rejected", shim)
		}
	}
	for _, cfgFile := range []string{"pytest.ini", "sub/pyproject.toml", `dir\setup.cfg`, "tox.ini"} {
		noCCfg := PytestConfig{
			IndependentAcceptance:  true,
			RequireProtectedConfig: false,
			Env:                    map[string]string{"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
			CandidateFiles:         []string{cfgFile},
		}
		if err := ValidateInvocation([]string{"--noconftest", "-o", `addopts=""`}, noCCfg); err == nil {
			t.Fatalf("expected auto-discovered config %q rejected when -c omitted", cfgFile)
		}
	}
}

func TestParseReportP108Hardening(t *testing.T) {
	// Non-zero exitcode while all tests pass -> fail closed.
	nonzeroPass := `{"exitcode":2,"summary":{"passed":1,"total":1,"collected":1},"tests":[{"nodeid":"t::a","outcome":"passed","setup":{"outcome":"passed"},"call":{"outcome":"passed"},"teardown":{"outcome":"passed"}}]}`
	if res, err := ParseReport(strings.NewReader(nonzeroPass), ParseOptions{}); err == nil || res.StreamValid {
		t.Fatalf("expected non-zero exitcode with all-pass tests rejected, got valid=%v err=%v", res.StreamValid, err)
	}

	// Partial collection: collected=10, len(tests)=1 -> fail closed.
	partial := `{"exitcode":0,"summary":{"passed":1,"total":1,"collected":10},"tests":[{"nodeid":"t::a","outcome":"passed","setup":{"outcome":"passed"},"call":{"outcome":"passed"},"teardown":{"outcome":"passed"}}]}`
	if res, err := ParseReport(strings.NewReader(partial), ParseOptions{}); err == nil || res.StreamValid {
		t.Fatalf("expected partial collection mismatch rejected, got valid=%v err=%v", res.StreamValid, err)
	}

	// Setup passed, call missing, top outcome passed -> CaseIncomplete (never CasePass).
	noCall := `{"exitcode":0,"tests":[{"nodeid":"t::nocall","outcome":"passed","setup":{"outcome":"passed"}}]}`
	res, err := ParseReport(strings.NewReader(noCall), ParseOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := caseByID(t, res, "t::nocall")
	if got.Status != oath.CaseIncomplete {
		t.Fatalf("expected setup-only passed test classified as CaseIncomplete, got %s", got.Status)
	}
}
