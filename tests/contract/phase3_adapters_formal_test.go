package contract_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/adapter/junit"
	"github.com/Code000-211/oath/internal/adapter/nextest"
	"github.com/Code000-211/oath/internal/adapter/pytest"
	"github.com/Code000-211/oath/internal/formal/correspondence"
	"github.com/Code000-211/oath/internal/formal/lean"
	"github.com/Code000-211/oath/internal/formal/sampled"
	"github.com/Code000-211/oath/internal/formal/smt"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func contractSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// R09: Pre-run seed & draw-rule lock, weakened MinSamples/MinBound blocked,
// persistent failure survives new seed/resharding, CheckReclassification forbids
// auto-reclassifying enumerated obligations as samples.
func TestR09_SampledGeneratorLockAndPersistence(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "sampled_store.json")
	store, err := sampled.NewSampleStore(storePath)
	if err != nil {
		t.Fatalf("NewSampleStore: %v", err)
	}

	effDigest := contractSHA256("gen-inputs-v1")
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	// 1. Pre-run seed & draw-rule lock BEFORE launch.
	plan, err := store.LockPlanBeforeLaunch(sampled.SamplePlan{
		SchemaVersion:         sampled.SchemaVersionSamplePlan,
		PlanID:                "plan-prop-1",
		GeneratorID:           "gen.sort_perm",
		GeneratorVersion:      "1.2.0",
		Distribution:          "uniform_int_lists",
		Domain:                "len<=64,int64",
		MinSamples:            500,
		MinBound:              64,
		SeedPolicy:            "fixed",
		LockedSeed:            "0xdeadbeef",
		DrawRule:              "sha256-ctr-v1",
		EffectiveInputsDigest: effDigest,
		LockedAt:              now,
	})
	if err != nil {
		t.Fatalf("LockPlanBeforeLaunch: %v", err)
	}
	if plan.PlanDigest == "" {
		t.Fatal("expected computed PlanDigest")
	}

	// Recording against an unlocked plan MUST fail.
	if _, err := store.RecordRun("plan-unlocked", sampled.SampleRun{
		RunID:         "run-unauth",
		ShardID:       "s0",
		Seed:          "0xdeadbeef",
		ActualSamples: 500,
		ActualBound:   64,
		Passed:        true,
		ExecutedAt:    now,
	}); err == nil {
		t.Fatal("expected unlocked run to be rejected")
	}

	// 2. Weakened MinSamples or MinBound MUST be blocked.
	if _, err := store.RecordRun(plan.PlanID, sampled.SampleRun{
		RunID:                 "run-weak-samples",
		ShardID:               "s0",
		Seed:                  "0xdeadbeef",
		ActualSamples:         499,
		ActualBound:           64,
		EffectiveInputsDigest: effDigest,
		Passed:                true,
		ExecutedAt:            now,
	}); err == nil {
		t.Fatal("expected weakened MinSamples (499 < 500) to be blocked")
	}
	if _, err := store.RecordRun(plan.PlanID, sampled.SampleRun{
		RunID:                 "run-weak-bound",
		ShardID:               "s0",
		Seed:                  "0xdeadbeef",
		ActualSamples:         500,
		ActualBound:           32,
		EffectiveInputsDigest: effDigest,
		Passed:                true,
		ExecutedAt:            now,
	}); err == nil {
		t.Fatal("expected weakened MinBound (32 < 64) to be blocked")
	}

	// 3. Record a real failure (even on a rejected candidate) and verify it persists
	// across a fresh seed and resharding on the same (GeneratorID, EffectiveInputsDigest).
	draws := make([]string, 500)
	for i := range draws {
		draws[i] = contractSHA256("draw-" + string(rune('a'+(i%26))) + "-" + string(rune('0'+(i%10))))[:12]
	}
	failOut, err := store.RecordRun(plan.PlanID, sampled.SampleRun{
		RunID:                 "run-fail-1",
		ShardID:               "shard-a",
		Seed:                  "0xdeadbeef",
		Draws:                 draws,
		ActualSamples:         500,
		ActualBound:           64,
		EffectiveInputsDigest: effDigest,
		CandidateCommit:       "1111111111111111111111111111111111111111",
		CandidateRejected:     true,
		Passed:                false,
		Counterexample:        "[3, 1, 2, 1] -> [1, 2, 3]",
		FailureReason:         "duplicate dropped",
		ExecutedAt:            now.Add(time.Minute),
	})
	if err == nil {
		t.Fatalf("expected StatusFailed error on failing sampled run, got nil (out=%+v)", failOut)
	}
	if failOut == nil || failOut.Accepted || failOut.RecordedFailure == nil || !failOut.RecordedFailure.CandidateRejected {
		t.Fatalf("expected persisted rejected-candidate failure record, got %+v", failOut)
	}

	// New plan with a fresh seed and different shard MUST still be blocked by prior failure.
	plan2, err := store.LockPlanBeforeLaunch(sampled.SamplePlan{
		SchemaVersion:         sampled.SchemaVersionSamplePlan,
		PlanID:                "plan-prop-2",
		GeneratorID:           "gen.sort_perm",
		GeneratorVersion:      "1.2.0",
		Distribution:          "uniform_int_lists",
		Domain:                "len<=64,int64",
		MinSamples:            500,
		MinBound:              64,
		SeedPolicy:            "fixed",
		LockedSeed:            "0xcafebabe",
		DrawRule:              "sha256-ctr-v1",
		EffectiveInputsDigest: effDigest,
		LockedAt:              now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("LockPlanBeforeLaunch plan2: %v", err)
	}
	passAfterFail, err := store.RecordRun(plan2.PlanID, sampled.SampleRun{
		RunID:                 "run-new-seed-reshard",
		ShardID:               "shard-z-resharded",
		Seed:                  "0xcafebabe",
		ActualSamples:         500,
		ActualBound:           64,
		EffectiveInputsDigest: effDigest,
		Passed:                true,
		ExecutedAt:            now.Add(3 * time.Minute),
	})
	if err == nil {
		t.Fatalf("expected StatusFailed error when blocked by prior failure, got nil (out=%+v)", passAfterFail)
	}
	if passAfterFail == nil || passAfterFail.Accepted || !passAfterFail.BlockedByPriorFailure {
		t.Fatalf("new seed/reshard must NOT erase prior failure, got %+v", passAfterFail)
	}
	// Reload from disk to verify durable Flock persistence.
	reloaded, err := sampled.NewSampleStore(storePath)
	if err != nil {
		t.Fatalf("reload SampleStore: %v", err)
	}
	if got := reloaded.FailuresFor("gen.sort_perm", effDigest); len(got) != 1 {
		t.Fatalf("expected 1 persisted failure across reload, got %d", len(got))
	}

	// Cross-plan weakening (new plan ID lowering min_samples) MUST be blocked.
	if _, err := store.LockPlanBeforeLaunch(sampled.SamplePlan{
		SchemaVersion:         sampled.SchemaVersionSamplePlan,
		PlanID:                "plan-prop-weak-floor",
		GeneratorID:           "gen.sort_perm",
		GeneratorVersion:      "1.2.0",
		Distribution:          "uniform_int_lists",
		Domain:                "len<=64,int64",
		MinSamples:            100,
		MinBound:              64,
		SeedPolicy:            "fixed",
		LockedSeed:            "0x11111111",
		DrawRule:              "sha256-ctr-v1",
		EffectiveInputsDigest: effDigest,
		LockedAt:              now.Add(4 * time.Minute),
	}); err == nil {
		t.Fatal("expected cross-plan weakened min_samples floor to be blocked")
	}

	// Symlink path rejected.
	symPath := filepath.Join(dir, "sym_store.json")
	if err := os.Symlink(storePath, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := sampled.NewSampleStore(symPath); err == nil {
		t.Fatal("expected symlinked SampleStore path to be rejected")
	}

	// 4. CheckReclassification forbids auto-reclassifying enumerated obligations as samples.
	if err := sampled.CheckReclassification([]string{"INV-001", "INV-002"}, []string{"INV-002", "PROP-009"}); err == nil {
		t.Fatal("expected overlapping enumerated->sampled reclassification to be rejected")
	}
	if err := sampled.CheckReclassification([]string{"INV-001"}, []string{"PROP-009"}); err != nil {
		t.Fatalf("disjoint enumerated/sampled IDs should pass, got %v", err)
	}

	RecordScenario(t, "R09", "pre-run seed/draw-rule lock, weakened sample/bound rejection, persistent failure surviving new seed/reshard, durable reload, and CheckReclassification guard verified")
}

// R22: JUnit adapter — CTest disabled/notrun never pass, GTest status=notrun
// result=suppressed WITHOUT <skipped> never passes, unknown dialect fails closed,
// DTD/XXE rejected.
func TestR22_JUnitAdapterDialectsAndXXE(t *testing.T) {
	// 1. Unknown / empty dialect fails closed with policy_violation.
	for _, bad := range []junit.Dialect{"", "junit-mystery", "surefire-unknown"} {
		_, err := junit.ParseXML(strings.NewReader(`<testsuite name="s"><testcase name="t"/></testsuite>`), junit.ParseOptions{
			Dialect:             bad,
			Platform:            testPlatform,
			Purpose:             "unit",
			IndependentObserver: true,
		})
		if err == nil {
			t.Fatalf("expected unknown dialect %q to fail closed", bad)
		}
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
			t.Fatalf("expected StatusPolicyViolation for dialect %q, got %v", bad, err)
		}
	}

	// 2. CTest disabled & notrun never pass.
	ctestXML := `<testsuite name="ctest_suite" tests="3">
		<testcase name="ok_case" status="run"/>
		<testcase name="disabled_case" status="disabled"/>
		<testcase name="notrun_case" status="notrun"/>
	</testsuite>`
	cRes, err := junit.ParseXML(strings.NewReader(ctestXML), junit.ParseOptions{
		Dialect:             junit.DialectCTest,
		Platform:            testPlatform,
		Purpose:             "unit",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("ParseXML CTest: %v", err)
	}
	foundCTestNonPass := 0
	for _, oc := range cRes.ObservedCases {
		if oc.Leaf == "disabled_case" || oc.Leaf == "notrun_case" {
			foundCTestNonPass++
			if oc.Status == oath.CasePass {
				t.Fatalf("CTest %s must never pass, got %+v", oc.Leaf, oc)
			}
			if oc.Leaf == "disabled_case" && oc.Status != oath.CaseSkip {
				t.Fatalf("CTest disabled_case expected CaseSkip status, got %+v", oc)
			}
			if oc.Leaf == "notrun_case" && oc.Status != oath.CaseIncomplete && oc.Status != oath.CaseSkip && oc.Status != oath.CaseMissing {
				t.Fatalf("CTest notrun_case expected CaseIncomplete/CaseSkip/CaseMissing status, got %+v", oc)
			}
		}
	}
	if foundCTestNonPass != 2 {
		t.Fatalf("expected foundCount==2 for CTest disabled_case and notrun_case, got %d (cases=%+v)", foundCTestNonPass, cRes.ObservedCases)
	}
	if len(cRes.DisabledCases) == 0 || len(cRes.NotRunCases) == 0 {
		t.Fatalf("expected CTest disabled and notrun cases recorded, got disabled=%v notrun=%v", cRes.DisabledCases, cRes.NotRunCases)
	}

	// 2b. Duplicate XML attributes (e.g. status="disabled" status="run") MUST fail closed (P0-12).
	dupAttrXML := `<testsuite name="ctest_dup" tests="1">
		<testcase name="sneaky" status="disabled" status="run"/>
	</testsuite>`
	if _, err := junit.ParseXML(strings.NewReader(dupAttrXML), junit.ParseOptions{
		Dialect:             junit.DialectCTest,
		Platform:            testPlatform,
		Purpose:             "unit",
		IndependentObserver: true,
	}); err == nil {
		t.Fatal("expected duplicate XML attributes (status=\"disabled\" status=\"run\") to fail closed")
	}

	// 3. GoogleTest status="notrun" result="suppressed" WITHOUT <skipped> tag never passes.
	gtestXML := `<testsuites name="AllTests" tests="2">
		<testsuite name="SortTest" tests="2">
			<testcase name="Works" status="run" result="completed" classname="SortTest"/>
			<testcase name="DISABLED_Hidden" status="notrun" result="suppressed" classname="SortTest"/>
		</testsuite>
	</testsuites>`
	gRes, err := junit.ParseXML(strings.NewReader(gtestXML), junit.ParseOptions{
		Dialect:             junit.DialectGTest,
		Platform:            testPlatform,
		Purpose:             "unit",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("ParseXML GTest: %v", err)
	}
	foundSuppressed := false
	for _, oc := range gRes.ObservedCases {
		if strings.Contains(oc.ID, "DISABLED_Hidden") || strings.Contains(oc.Leaf, "DISABLED_Hidden") {
			foundSuppressed = true
			if oc.Status == oath.CasePass {
				t.Fatalf("GTest suppressed case without <skipped> must NEVER pass: %+v", oc)
			}
		}
	}
	if !foundSuppressed || len(gRes.SuppressedCases) == 0 {
		t.Fatalf("expected GTest suppressed case tracked, got suppressed=%v cases=%+v", gRes.SuppressedCases, gRes.ObservedCases)
	}

	// 4. DTD / XXE MUST be rejected.
	xxeXML := `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<testsuite name="evil"><testcase name="&xxe;"/></testsuite>`
	if _, err := junit.ParseXML(strings.NewReader(xxeXML), junit.ParseOptions{
		Dialect:             junit.DialectStandardV1,
		Platform:            testPlatform,
		Purpose:             "unit",
		IndependentObserver: true,
	}); err == nil {
		t.Fatal("expected DTD/XXE payload to be rejected")
	}

	// 5. Zero-case suite fails stream validity.
	emptyRes, err := junit.ParseXML(strings.NewReader(`<testsuite name="empty" tests="0"></testsuite>`), junit.ParseOptions{
		Dialect:             junit.DialectStandardV1,
		Platform:            testPlatform,
		Purpose:             "unit",
		IndependentObserver: true,
	})
	if err == nil && !emptyRes.ZeroCaseSuite && emptyRes.StreamValid {
		t.Fatalf("expected zero-case suite flagged, got %+v", emptyRes)
	}

	RecordScenario(t, "R22", "CTest disabled/notrun (verified by oc.Leaf with foundCount==2) and GTest suppressed (no <skipped>) never pass, duplicate XML attributes fail closed, unknown dialect fails closed with policy_violation, DTD/XXE rejected")
}

// R23: Nextest (--retries 0 --no-fail-fast --ignore-default-filter, libtest-json-plus 0.1)
// and Pytest (--noconftest -o addopts="", plugin/shim isolation, xfail/xpass/skip rejection).
func TestR23_NextestAndPytestAdapters(t *testing.T) {
	// --- Nextest ---
	nCfg := nextest.NextestConfig{
		NextestVersion:         "cargo-nextest 0.9.85 (sha 2026-01-01)",
		FormatVersion:          nextest.PinnedFormatVersion,
		ProtectedConfigPath:    "/protected/nextest.toml",
		RequireProtectedConfig: true,
		ApprovedProfiles:       []string{"ci"},
		ExpectedPartitions:     []string{"count:1/2"},
	}
	validNextest := []string{
		"run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
		"--profile", "ci", "--config-file", "/protected/nextest.toml",
		"--partition", "count:1/2", "--message-format", "libtest-json-plus",
	}
	if err := nextest.ValidateInvocation(validNextest, nCfg); err != nil {
		t.Fatalf("valid nextest invocation rejected: %v", err)
	}
	// Hidden retry & missing --ignore-default-filter & missing --no-fail-fast MUST fail.
	for name, args := range map[string][]string{
		"missing_ignore_default_filter": {"run", "--retries", "0", "--no-fail-fast", "-E", "all()", "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2"},
		"hidden_retries":                {"run", "--retries", "2", "--no-fail-fast", "--ignore-default-filter", "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2"},
		"missing_no_fail_fast":          {"run", "--retries", "0", "--ignore-default-filter", "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2"},
		"last_wins_retries":             {"run", "--retries", "1", "--retries", "0", "--no-fail-fast", "--ignore-default-filter", "--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2"},
	} {
		if err := nextest.ValidateInvocation(args, nCfg); err == nil {
			t.Fatalf("nextest case %s should have been rejected", name)
		}
	}
	badFmtCfg := nCfg
	badFmtCfg.FormatVersion = "0.2"
	if err := nextest.ValidateInvocation(validNextest, badFmtCfg); err == nil {
		t.Fatal("expected unpinned libtest-json-plus format 0.2 to be rejected")
	}

	// Clean nextest stream passes; duplicate key or retried pass rejected/flagged.
	cleanStream := strings.Join([]string{
		`{"type":"suite","event":"started","test_count":1,"format_version":"0.1","partition":"count:1/2","nextest":{"crate":"demo","test_binary":"demo_bin","kind":"lib"}}`,
		`{"type":"test","event":"started","name":"demo::t_ok"}`,
		`{"type":"test","event":"ok","name":"demo::t_ok","exec_time":0.01}`,
		`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}`,
	}, "\n") + "\n"
	nRes, err := nextest.ParseStream(strings.NewReader(cleanStream), nextest.ParseOptions{
		Platform:             testPlatform,
		Purpose:              "unit",
		IndependentObserver:  true,
		RequireFormatVersion: true,
		ExpectedPartitions:   []string{"count:1/2"},
	})
	if err != nil || !nRes.StreamValid || len(nRes.ObservedCases) != 1 || nRes.ObservedCases[0].Status != oath.CasePass {
		t.Fatalf("expected clean nextest stream pass, got res=%+v err=%v", nRes, err)
	}
	dupKeyStream := `{"type":"suite","event":"started","format_version":"0.1","format_version":"0.1"}` + "\n"
	if res, err := nextest.ParseStream(strings.NewReader(dupKeyStream), nextest.ParseOptions{Platform: testPlatform, Purpose: "unit", IndependentObserver: true, RequireFormatVersion: true}); err == nil && res.StreamValid {
		t.Fatal("expected duplicate JSON key in nextest stream to fail")
	}
	// Default strict format_version == "0.1" (#48 / P1-07): omitting format_version fails closed unless opted out.
	missingFmtStream := strings.Join([]string{
		`{"type":"suite","event":"started","test_count":1,"partition":"count:1/2","nextest":{"crate":"demo","test_binary":"demo_bin","kind":"lib"}}`,
		`{"type":"test","event":"started","name":"demo::t_ok"}`,
		`{"type":"test","event":"ok","name":"demo::t_ok","exec_time":0.01}`,
		`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}`,
	}, "\n") + "\n"
	if res, err := nextest.ParseStream(strings.NewReader(missingFmtStream), nextest.ParseOptions{
		Platform:            testPlatform,
		Purpose:             "unit",
		IndependentObserver: true,
		ExpectedPartitions:  []string{"count:1/2"},
	}); err == nil && res.StreamValid {
		t.Fatalf("expected missing format_version to fail closed by default, got res=%+v", res)
	}
	// Unapproved CLI flag (--workspace-remap / --test-threads sneaky or missing --message-format) rejected (P0-13).
	if err := nextest.ValidateInvocation([]string{
		"run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
		"--profile", "ci", "--config-file", "/protected/nextest.toml",
		"--partition", "count:1/2", "--unknown-evil-flag",
	}, nCfg); err == nil {
		t.Fatal("expected unapproved nextest CLI flag to be rejected")
	}
	if err := nextest.ValidateInvocation([]string{
		"run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
		"--profile", "ci", "--config-file", "/protected/nextest.toml",
		"--partition", "count:1/2",
	}, nCfg); err == nil {
		t.Fatal("expected missing --message-format libtest-json-plus to be rejected")
	}

	// --- Pytest ---
	pCfg := pytest.PytestConfig{
		IndependentAcceptance:  true,
		AllowedPlugins:         []string{"json-report"},
		ProtectedConfigPath:    "/protected/pytest.ini",
		RequireProtectedConfig: true,
		ProtectedImportPaths:   []string{"/protected/tests"},
		Env:                    map[string]string{"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
		CandidateFiles:         []string{"src/app.py"},
	}
	validPytest := []string{"--noconftest", "-o", `addopts=""`, "-p", "json-report", "-c", "/protected/pytest.ini", "--rootdir", "/protected/tests"}
	if err := pytest.ValidateInvocation(validPytest, pCfg); err != nil {
		t.Fatalf("valid pytest independent acceptance rejected: %v", err)
	}
	// Missing --noconftest, missing -o addopts="", PYTEST_PLUGINS, and candidate conftest.py MUST fail.
	if err := pytest.ValidateInvocation([]string{"-o", `addopts=""`, "-c", "/protected/pytest.ini"}, pCfg); err == nil {
		t.Fatal("expected missing --noconftest rejected")
	}
	if err := pytest.ValidateInvocation([]string{"--noconftest", "-c", "/protected/pytest.ini"}, pCfg); err == nil {
		t.Fatal("expected missing -o addopts=\"\" rejected")
	}
	badEnvCfg := pCfg
	badEnvCfg.Env = map[string]string{"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTEST_PLUGINS": "evil_autoload"}
	if err := pytest.ValidateInvocation(validPytest, badEnvCfg); err == nil {
		t.Fatal("expected PYTEST_PLUGINS rejected in independent acceptance")
	}
	// Missing or zero PYTEST_DISABLE_PLUGIN_AUTOLOAD MUST fail in independent acceptance (P0-15).
	noDisableCfg := pCfg
	noDisableCfg.Env = map[string]string{}
	if err := pytest.ValidateInvocation(validPytest, noDisableCfg); err == nil {
		t.Fatal("expected missing PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 rejected in independent acceptance")
	}
	zeroDisableCfg := pCfg
	zeroDisableCfg.Env = map[string]string{"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "0"}
	if err := pytest.ValidateInvocation(validPytest, zeroDisableCfg); err == nil {
		t.Fatal("expected PYTEST_DISABLE_PLUGIN_AUTOLOAD=0 rejected in independent acceptance")
	}
	if err := pytest.ValidateInvocation([]string{"--noconftest", "-o", `addopts=-v`, "-p", "json-report", "-c", "/protected/pytest.ini", "--rootdir", "/protected/tests"}, pCfg); err == nil {
		t.Fatal("expected non-empty -o addopts rejected in independent acceptance")
	}
	badShimCfg := pCfg
	badShimCfg.CandidateFiles = []string{"tests/conftest.py"}
	if err := pytest.ValidateInvocation(validPytest, badShimCfg); err == nil {
		t.Fatal("expected candidate conftest.py rejected in independent acceptance")
	}
	// Isolated project-fixture run allows project conftest.py.
	projCfg := pytest.PytestConfig{IndependentAcceptance: false, CandidateFiles: []string{"tests/conftest.py"}}
	if err := pytest.ValidateInvocation([]string{"tests/"}, projCfg); err != nil {
		t.Fatalf("isolated project pytest run should pass, got %v", err)
	}

	// Pytest report: xfail, xpass, skip never count as pass; teardown failure overrides call pass.
	pyReport := `{
		"exitcode": 1,
		"summary": {"passed": 1, "failed": 1, "skipped": 1, "xfailed": 1, "xpassed": 1, "total": 5, "collected": 5},
		"tests": [
			{"nodeid": "tests/t.py::ok", "outcome": "passed", "setup": {"outcome": "passed"}, "call": {"outcome": "passed"}, "teardown": {"outcome": "passed"}},
			{"nodeid": "tests/t.py::td_fail", "outcome": "passed", "setup": {"outcome": "passed"}, "call": {"outcome": "passed"}, "teardown": {"outcome": "failed"}},
			{"nodeid": "tests/t.py::sk", "outcome": "skipped", "setup": {"outcome": "skipped"}},
			{"nodeid": "tests/t.py::xf", "outcome": "xfailed", "call": {"outcome": "skipped", "wasxfail": "known"}},
			{"nodeid": "tests/t.py::xp", "outcome": "xpassed", "call": {"outcome": "passed", "wasxfail": "unexpected"}}
		]
	}`
	pRes, err := pytest.ParseReport(strings.NewReader(pyReport), pytest.ParseOptions{
		Platform:            testPlatform,
		Purpose:             "acceptance",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("pytest.ParseReport: %v", err)
	}
	for _, oc := range pRes.ObservedCases {
		switch oc.ID {
		case "tests/t.py::ok":
			if oc.Status != oath.CasePass {
				t.Fatalf("expected ok to pass, got %+v", oc)
			}
		case "tests/t.py::td_fail", "tests/t.py::sk", "tests/t.py::xf", "tests/t.py::xp":
			if oc.Status == oath.CasePass {
				t.Fatalf("pytest %s must NEVER pass, got %+v", oc.ID, oc)
			}
		}
	}

	RecordScenario(t, "R23", "nextest enforces --retries 0/--no-fail-fast/--ignore-default-filter and pinned libtest-json-plus 0.1; pytest isolates project vs independent acceptance and blocks conftest.py/PYTEST_PLUGINS/xfail/xpass/skip/teardown failure")
}

// R28: Lean 4.37+ (no Lean.trustCompiler reliance), personal SSHSIG challenge auth,
// theorem-closure scoping rejecting sorryAx/custom axiom/native_decide/bv_decide/@[extern]
// inside closure while allowing unrelated CLI driver outside closure, incomplete replay rejected.
func TestR28_Lean437ClosureAndSSHSIGChallenge(t *testing.T) {
	if ok, err := lean.MeetsMinLeanVersion("4.37.0", lean.MinLeanVersion); err != nil || !ok {
		t.Fatalf("expected Lean 4.37.0 accepted, got ok=%v err=%v", ok, err)
	}
	if ok, _ := lean.MeetsMinLeanVersion("4.34.9", lean.MinLeanVersion); ok {
		t.Fatal("expected Lean 4.34.9 rejected below 4.37.0")
	}

	challengeBytes := []byte("theorem safe_sort : ∀ xs, Perm (sort xs) xs")
	challengeDigest := contractSHA256(string(challengeBytes))
	specDigest := contractSHA256("lean-spec-v1")
	proofEnv := []byte("lean-proof-env-4.37.0")
	transcript := []byte("leanchecker: OK")

	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	allowed := []byte("alice@example.com role=maintainer " + pubLine + "\n")
	sigPEM, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceApproval, []byte(challengeDigest))
	if err != nil {
		t.Fatalf("SignSSHSIG: %v", err)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	makeSpec := func(graph lean.DeclGraph, checkerComplete bool) lean.AuditSpec {
		return lean.AuditSpec{
			SchemaVersion:       lean.SchemaVersionAuditSpec,
			ProjectID:           testProjectID,
			StatementID:         "thm.safe_sort",
			SpecDigest:          specDigest,
			ChallengeDigest:     challengeDigest,
			ToolchainVersion:    "4.37.0",
			PinnedImports:       []string{"Init", "Std.Data.List.Perm"},
			TargetTheorems:      []string{"SpecOracle.safe_sort"},
			TargetDigest:        challengeDigest,
			DomainDigest:        contractSHA256("domain"),
			QualificationDigest: contractSHA256("qual"),
			ProofEnvDigest:      contractSHA256(string(proofEnv)),
			ProofEnvBytes:       proofEnv,
			Policy:              lean.LeanPolicy{MinToolchainVersion: lean.MinLeanVersion, RequirePersonalSig: true},
			ChallengeAuth: lean.ChallengeAuth{
				ChallengeBytes:    challengeBytes,
				SignaturePEM:      sigPEM,
				Namespace:         oath.SSHSIGNamespaceApproval,
				AllowedSignersRaw: allowed,
				Now:               now,
			},
			LeanChecker: lean.LeanCheckerEvidence{
				Ran:               true,
				Passed:            true,
				ExitCode:          0,
				Complete:          checkerComplete,
				BinaryDigest:      contractSHA256("leanchecker"),
				EnvironmentDigest: contractSHA256("env"),
				TranscriptBytes:   transcript,
				TranscriptDigest:  contractSHA256(string(transcript)),
			},
			Comparator: lean.ComparatorEvidence{
				Tool:             "lean4export",
				Ran:              true,
				Passed:           true,
				SignatureMatched: true,
				SpecDigest:       specDigest,
				ChallengeDigest:  challengeDigest,
				ToolDigest:       contractSHA256("lean4export"),
				TranscriptDigest: contractSHA256("cmp"),
			},
			Graph:                  graph,
			Salt:                   testSalt,
			ObservableInputsDigest: contractSHA256("obs"),
			PolicyDigest:           contractSHA256("pol"),
			ObligationRevision:     "rev-1",
			RunID:                  "run-lean-r28",
			ShardID:                "0",
			VerifierID:             "oath-lean-auditor",
			VerifierBinaryDigest:   contractSHA256("vbin"),
			InvocationDigest:       contractSHA256("inv"),
			EnvironmentDigest:      contractSHA256("env"),
			Platform:               testPlatform,
			Profile:                "formal-design",
			Purpose:                "lean_design_proof",
			Group:                  "formal",
			TrustEpoch:             1,
			TrustDomain:            "verifier",
			ActualIsolationTier:    oath.Tier2,
			ActualIsolationProps:   defaultTier2Props(),
		}
	}

	// Clean theorem closure with unrelated CLI driver using @[extern]/partial/IO passes!
	cleanGraph := lean.DeclGraph{
		ToolchainVersion: "4.37.0",
		Decls: map[string]lean.DeclNode{
			"SpecOracle.safe_sort": {Name: "SpecOracle.safe_sort", Kind: "theorem", Dependencies: []string{"SpecOracle.sort"}, Axioms: []string{"propext", "Quot.sound"}},
			"SpecOracle.sort":      {Name: "SpecOracle.sort", Kind: "def"},
			"SpecOracle.main":      {Name: "SpecOracle.main", Kind: "def", Attributes: []string{`@[extern "c_cli"]`}, IsPartial: true, UsesIO: true, ExecutableRole: true},
		},
	}
	rep, err := lean.Audit(makeSpec(cleanGraph, true))
	if err != nil || !rep.Passed || rep.Outcome == nil {
		t.Fatalf("expected clean Lean 4.37 audit pass with unrelated CLI driver, got rep=%+v err=%v", rep, err)
	}
	rawOut, err := json.Marshal(rep.Outcome)
	if err != nil {
		t.Fatalf("marshal Lean outcome: %v", err)
	}
	if _, err := receipt.ValidateVerifierOutcome(rawOut, rep.Outcome.Salt, rep.Outcome.ObservableInputsDigest); err != nil {
		t.Fatalf("emitted Lean outcome failed ValidateVerifierOutcome: %v", err)
	}
	if len(rep.ClosureResult.ExecutableDriverAudits) != 1 || rep.ClosureResult.ExecutableDriverAudits[0].DisqualifiesTheorems {
		t.Fatalf("CLI driver outside closure must not disqualify theorem: %+v", rep.ClosureResult.ExecutableDriverAudits)
	}

	// Incomplete leanchecker replay rejected.
	if incRep, err := lean.Audit(makeSpec(cleanGraph, false)); err == nil || (incRep != nil && incRep.Passed) {
		t.Fatalf("expected incomplete leanchecker replay rejected, got rep=%+v err=%v", incRep, err)
	}
	// ProofEnvDigest mismatch against ProofEnvBytes rejected.
	badEnvSpec := makeSpec(cleanGraph, true)
	badEnvSpec.ProofEnvDigest = contractSHA256("wrong-proof-env")
	if envRep, err := lean.Audit(badEnvSpec); err == nil || (envRep != nil && envRep.Passed) {
		t.Fatalf("expected ProofEnvDigest mismatch rejected, got rep=%+v err=%v", envRep, err)
	}
	// Non-zero LeanChecker exit code rejected even if Passed==true.
	badExitSpec := makeSpec(cleanGraph, true)
	badExitSpec.LeanChecker.ExitCode = 2
	if exitRep, err := lean.Audit(badExitSpec); err == nil || (exitRep != nil && exitRep.Passed) {
		t.Fatalf("expected non-zero LeanChecker exit code rejected, got rep=%+v err=%v", exitRep, err)
	}
	// IsSpecDecl declaration in graph is tracked in audited report.
	specDeclGraph := lean.DeclGraph{
		ToolchainVersion: "4.37.0",
		Decls: map[string]lean.DeclNode{
			"SpecOracle.safe_sort": {Name: "SpecOracle.safe_sort", Kind: "theorem", Dependencies: []string{"SpecOracle.sort"}, Axioms: []string{"propext"}, IsSpecDecl: true},
			"SpecOracle.sort":      {Name: "SpecOracle.sort", Kind: "def", IsSpecDecl: true},
		},
	}
	if sdRep, err := lean.Audit(makeSpec(specDeclGraph, true)); err != nil || !sdRep.Passed {
		t.Fatalf("expected IsSpecDecl graph audit pass, got rep=%+v err=%v", sdRep, err)
	}

	// Forbidden constructs INSIDE target theorem closure MUST all be rejected.
	badNodes := map[string]lean.DeclNode{
		"sorryAx":         {Name: "SpecOracle.bad", Kind: "theorem", Axioms: []string{"sorryAx"}},
		"custom_axiom":    {Name: "SpecOracle.bad", Kind: "axiom", Axioms: []string{"MyEvilAxiom"}},
		"native_decide":   {Name: "SpecOracle.bad", Kind: "theorem", UsesNativeDecide: true},
		"bv_decide":       {Name: "SpecOracle.bad", Kind: "theorem", UsesBVDecide: true},
		"extern":          {Name: "SpecOracle.bad", Kind: "def", Attributes: []string{`@[extern "evil_ffi"]`}},
		"compound_extern": {Name: "SpecOracle.bad", Kind: "def", Attributes: []string{`@[inline, extern "c_evil"]`}},
	}
	for label, bad := range badNodes {
		g := lean.DeclGraph{
			ToolchainVersion: "4.37.0",
			Decls: map[string]lean.DeclNode{
				"SpecOracle.safe_sort": {Name: "SpecOracle.safe_sort", Kind: "theorem", Dependencies: []string{"SpecOracle.bad"}},
				"SpecOracle.bad":       bad,
			},
		}
		res, err := lean.AuditTheoremClosures(g, []string{"SpecOracle.safe_sort"}, lean.LeanPolicy{MinToolchainVersion: lean.MinLeanVersion})
		if err == nil && (res == nil || res.Passed || len(res.Findings) == 0) {
			t.Fatalf("expected %s inside target closure to be rejected, got res=%+v err=%v", label, res, err)
		}
	}

	RecordScenario(t, "R28", "Lean 4.37+ pin, SSHSIG personal challenge auth, theorem-closure scoping rejecting sorryAx/custom axiom/native_decide/bv_decide/@[extern] while allowing unrelated CLI driver, and incomplete replay rejection verified")
}

// R29: Alethe+Carcara zero-hole replayed, CPC+Ethos correct replayed while rejecting
// incomplete even on exit 0 and --safe-mode, wrong checker rejected, Z3/Verus/Bitwuzla
// unreplayed with Verus broadcasts/assume/admit, pure-Go SAT evaluator rejecting
// unknown+get-model, insufficient bound rejected.
func TestR29_SMTProofReplaySATEvalAndBounds(t *testing.T) {
	makeUNSAT := func(solver, format, checker, output string) smt.UNSATProofEvidence {
		orig := []byte("(assert (and p (not p)))")
		recon := []byte("(assert (and p (not p)))")
		query := []byte("(check-sat)")
		proof := []byte("(step t1 (cl) :rule false)")
		transcript := []byte("unsat\n" + output + "\n")
		return smt.UNSATProofEvidence{
			Solver:                     solver,
			SolverStatus:               "unsat",
			SolverVersion:              "1.5.0",
			SolverDigest:               contractSHA256(solver),
			ProofFormat:                format,
			ProofBytes:                 proof,
			ProofDigest:                contractSHA256(string(proof)),
			Checker:                    checker,
			CheckerVersion:             "1.0.0",
			CheckerDigest:              contractSHA256(checker),
			CheckerExitCode:            0,
			CheckerOutput:              output,
			OriginalFormulaBytes:       orig,
			OriginalFormulaDigest:      contractSHA256(string(orig)),
			ReconstructedFormulaBytes:  recon,
			ReconstructedFormulaDigest: contractSHA256(string(recon)),
			QueryBytes:                 query,
			QueryDigest:                contractSHA256(string(query)),
			TranscriptBytes:            transcript,
			TranscriptDigest:           contractSHA256(string(transcript)),
		}
	}

	// Alethe+Carcara zero-hole -> replayed; with hole -> rejected.
	if res, err := smt.VerifyUNSAT(makeUNSAT(smt.SolverCVC5, smt.ProofFormatAlethe, smt.CheckerCarcara, "valid")); err != nil || res.ReplayStatus != "replayed" {
		t.Fatalf("expected Alethe+Carcara zero-hole replayed, got res=%+v err=%v", res, err)
	}
	withHole := makeUNSAT(smt.SolverCVC5, smt.ProofFormatAlethe, smt.CheckerCarcara, "valid")
	withHole.HoleCount = 1
	if res, err := smt.VerifyUNSAT(withHole); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected Alethe hole rejected, got res=%+v err=%v", res, err)
	}

	// CPC+Ethos correct -> replayed; incomplete (exit 0) and --safe-mode rejected.
	if res, err := smt.VerifyUNSAT(makeUNSAT(smt.SolverCVC5, smt.ProofFormatCPC, smt.CheckerEthos, "correct")); err != nil || res.ReplayStatus != "replayed" {
		t.Fatalf("expected CPC+Ethos correct replayed, got res=%+v err=%v", res, err)
	}
	ethosInc := makeUNSAT(smt.SolverCVC5, smt.ProofFormatCPC, smt.CheckerEthos, "incomplete")
	ethosInc.CheckerExitCode = 0
	if res, err := smt.VerifyUNSAT(ethosInc); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected Ethos incomplete (exit 0) rejected, got res=%+v err=%v", res, err)
	}
	safeOnly := makeUNSAT(smt.SolverCVC5, smt.ProofFormatCPC, smt.CheckerEthos, "correct")
	safeOnly.SafeModeOnly = true
	if res, err := smt.VerifyUNSAT(safeOnly); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected --safe-mode rejected, got res=%+v err=%v", res, err)
	}

	// Wrong checker pairing rejected.
	if res, err := smt.VerifyUNSAT(makeUNSAT(smt.SolverCVC5, smt.ProofFormatCPC, smt.CheckerCarcara, "valid")); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected wrong checker Carcara on CPC rejected, got res=%+v err=%v", res, err)
	}

	// Trust steps cannot earn replayed even when AllowTrustSteps=true, and default rejects trust steps.
	trustDenied := makeUNSAT(smt.SolverCVC5, smt.ProofFormatAlethe, smt.CheckerCarcara, "valid")
	trustDenied.TrustStepCount = 1
	if res, err := smt.VerifyUNSAT(trustDenied); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected trust step rejected by default, got res=%+v err=%v", res, err)
	}
	trustAllowed := makeUNSAT(smt.SolverCVC5, smt.ProofFormatAlethe, smt.CheckerCarcara, "valid")
	trustAllowed.TrustStepCount = 1
	trustAllowed.AllowTrustSteps = true
	if res, _ := smt.VerifyUNSAT(trustAllowed); res != nil && res.ReplayStatus == "replayed" {
		t.Fatalf("AllowTrustSteps must NEVER earn replayed status, got res=%+v", res)
	}

	// Z3/Bitwuzla/Verus without independent proof -> unreplayed; QualifiedIndependentProofPath cannot spoof replayed; Verus assume/admit blocked.
	spoofZ3 := makeUNSAT(smt.SolverZ3, smt.ProofFormatNone, "", "")
	spoofZ3.ProofBytes, spoofZ3.ProofDigest, spoofZ3.CheckerDigest = nil, "", ""
	spoofZ3.QualifiedIndependentProofPath = true
	if res, err := smt.VerifyUNSAT(spoofZ3); err == nil || (res != nil && res.ReplayStatus == "replayed") {
		t.Fatalf("QualifiedIndependentProofPath must NOT spoof replayed status, got res=%+v err=%v", res, err)
	}
	for _, s := range []string{smt.SolverZ3, smt.SolverBitwuzla} {
		ev := makeUNSAT(s, smt.ProofFormatNone, "", "")
		ev.ProofBytes, ev.ProofDigest, ev.CheckerDigest = nil, "", ""
		res, err := smt.VerifyUNSAT(ev)
		if err != nil || res.ReplayStatus != "unreplayed" {
			t.Fatalf("expected %s unreplayed, got res=%+v err=%v", s, res, err)
		}
	}
	verus := makeUNSAT(smt.SolverVerus, smt.ProofFormatNone, "", "")
	verus.ProofBytes, verus.ProofDigest, verus.CheckerDigest = nil, "", ""
	verus.Verus = &smt.VerusAudit{
		BroadcastLemmas: []string{"lemma_bcast"},
		Assumes:         []string{"fn_f::assume_1"},
		Admits:          []string{"fn_g::admit_1"},
	}
	if res, err := smt.VerifyUNSAT(verus); err == nil || res.ReplayStatus == "replayed" || res.VerusSummary == nil || !res.VerusSummary.Blocked {
		t.Fatalf("expected Verus assume/admit blocked and unreplayed, got res=%+v err=%v", res, err)
	}

	// Pure-Go SAT concrete-model evaluation: valid SAT (incl. ite/let) passes (SubstitutesForUNSAT=false); unknown+get-model & unbound var rejected.
	model := map[string]smt.Value{"x": smt.BigIntVal(big.NewInt(7)), "y": smt.IntVal(3), "p": smt.BoolVal(true)}
	satRes, err := smt.EvaluateSATModel("(and p (= (div x y) 2))", model, []string{"(> x 0)"}, "sat")
	if err != nil || satRes.ReplayStatus != "replayed" || satRes.SubstitutesForUNSAT {
		t.Fatalf("expected valid SAT eval pass with SubstitutesForUNSAT=false, got res=%+v err=%v", satRes, err)
	}
	iteLetRes, err := smt.EvaluateSATModel("(let ((q (+ x y))) (ite p (= q 10) false))", model, nil, "sat")
	if err != nil || iteLetRes.ReplayStatus != "replayed" || iteLetRes.SubstitutesForUNSAT {
		t.Fatalf("expected valid ite/let SAT eval pass, got res=%+v err=%v", iteLetRes, err)
	}
	if badUnbound, err := smt.EvaluateSATModel("(ite true true unbound_var)", model, nil, "sat"); err == nil || (badUnbound != nil && badUnbound.ReplayStatus == "replayed") {
		t.Fatalf("expected unbound var in untaken ite branch rejected, got res=%+v err=%v", badUnbound, err)
	}
	if unkRes, err := smt.EvaluateSATModel("(and p (> x 0))", model, nil, "unknown"); err == nil || unkRes.ReplayStatus == "replayed" {
		t.Fatalf("expected unknown+get-model rejected, got res=%+v err=%v", unkRes, err)
	}

	// Insufficient bound rejected.
	if err := smt.VerifyBounded(smt.BoundedEvidence{
		Scope: "ring_buffer", UnwindBound: 16, ActualBound: 8, Seed: "s1",
		ResourceLimits: "cpu=30s", Platform: testPlatform, ImageDigest: contractSHA256("img"),
		SolverStatus: "unsat", Complete: true,
	}, 16); err == nil {
		t.Fatal("expected insufficient bound (8 < 16) to be rejected")
	}
	if err := smt.VerifyBounded(smt.BoundedEvidence{
		Scope: "ring_buffer", UnwindBound: 16, ActualBound: 16, Seed: "s1",
		ResourceLimits: "cpu=30s", Platform: testPlatform, ImageDigest: contractSHA256("img"),
		SolverStatus: "unsat", Complete: true,
	}, 16); err != nil {
		t.Fatalf("expected sufficient bound pass, got %v", err)
	}

	RecordScenario(t, "R29", "Alethe+Carcara zero-hole, CPC+Ethos correct (rejecting incomplete exit 0 & --safe-mode), wrong checker, Z3/Bitwuzla/Verus unreplayed + assume/admit block, pure-Go SAT eval rejecting unknown+get-model, and insufficient bound rejection verified")
}

// R30: Passing model theorem does NOT approve failing formal_fixtures;
// release binary verification catches mismatched release Git tag, build tags, or embedded GITHUB_SHA.
func TestR30_CorrespondenceAndReleaseAttestation(t *testing.T) {
	cand := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	baseReq := func() correspondence.CorrespondenceRequest {
		return correspondence.CorrespondenceRequest{
			CandidateCommit: cand,
			ModelTheorems: []correspondence.ModelTheoremRef{
				{
					TheoremID:     "thm.queue_fifo",
					Scope:         "model",
					Passed:        true,
					BuildTags:     []string{"purego", "release"},
					ConfigFlags:   map[string]string{"mode": "strict"},
					OutcomeDigest: contractSHA256("thm-ok"),
				},
			},
			RequiredFixtureIDs: []string{"fix-1", "fix-2"},
			Fixtures: []correspondence.FixtureResult{
				{ID: "fix-1", Kind: "formal_fixtures", Executed: true, Passed: true},
				{ID: "fix-2", Kind: "differential_fixtures", Executed: true, Passed: true},
			},
			ImplementationBuildTags:   []string{"purego", "release"},
			ImplementationConfigFlags: map[string]string{"mode": "strict"},
			Release: &correspondence.ReleaseAttestation{
				Required:     true,
				TagName:      "v1.0.0",
				TagCommitOID: cand,
				EmbeddedSHA:  cand,
				BuildTags:    []string{"purego", "release"},
				BinaryDigest: contractSHA256("bin-v1"),
				WorkflowPath: ".github/workflows/release.yml",
			},
		}
	}

	okRes, err := correspondence.VerifyCorrespondence(baseReq())
	if err != nil || !okRes.Passed || !okRes.ModelScopeOnly || !okRes.ApprovedForImplementation {
		t.Fatalf("expected valid correspondence pass, got res=%+v err=%v", okRes, err)
	}

	// Failing formal_fixtures MUST block even with passing model theorem.
	failFix := baseReq()
	failFix.Fixtures[0].Passed = false
	if res, err := correspondence.VerifyCorrespondence(failFix); err == nil || res.ApprovedForImplementation || !res.ModelScopeOnly {
		t.Fatalf("passing model theorem must NOT approve failing formal_fixtures, got res=%+v err=%v", res, err)
	}

	// Mismatched release Git tag commit, build tags, embedded GITHUB_SHA, and unapproved workflow path MUST each fail.
	badWF := baseReq()
	badWF.Release.WorkflowPath = ".github/workflows/attacker.yml"
	if res, err := correspondence.VerifyCorrespondence(badWF); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected unapproved release workflow path rejected, got res=%+v err=%v", res, err)
	}
	// Multiple theorems without explicit FixtureIDs MUST fail (P1-12).
	multiNoBind := baseReq()
	multiNoBind.ModelTheorems = append(multiNoBind.ModelTheorems, correspondence.ModelTheoremRef{
		TheoremID: "thm.other", Scope: "model", Passed: true,
		BuildTags: []string{"purego", "release"}, ConfigFlags: map[string]string{"mode": "strict"},
		OutcomeDigest: contractSHA256("thm-other"),
	})
	if res, err := correspondence.VerifyCorrespondence(multiNoBind); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected multi-theorem without explicit FixtureIDs rejected, got res=%+v err=%v", res, err)
	}
	badTag := baseReq()
	badTag.Release.TagCommitOID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if res, err := correspondence.VerifyCorrespondence(badTag); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected mismatched release tag commit rejected, got res=%+v err=%v", res, err)
	}
	badTags := baseReq()
	badTags.Release.BuildTags = []string{"debug"}
	if res, err := correspondence.VerifyCorrespondence(badTags); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected mismatched release build tags rejected, got res=%+v err=%v", res, err)
	}
	badSHA := baseReq()
	badSHA.Release.EmbeddedSHA = "cccccccccccccccccccccccccccccccccccccccc"
	if res, err := correspondence.VerifyCorrespondence(badSHA); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected mismatched embedded GITHUB_SHA rejected, got res=%+v err=%v", res, err)
	}

	RecordScenario(t, "R30", "model theorem stays model-scoped, failing formal_fixtures blocked, and release tag/build-tags/embedded GITHUB_SHA mismatches all rejected")
}
