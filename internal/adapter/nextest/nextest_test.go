package nextest

import (
	"errors"
	"strings"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func baseConfig() NextestConfig {
	return NextestConfig{
		NextestVersion:         "cargo-nextest 0.9.85 (abc123 2026-01-01)",
		FormatVersion:          PinnedFormatVersion,
		ProtectedConfigPath:    "/protected/nextest.toml",
		RequireProtectedConfig: true,
		ApprovedProfiles:       []string{"ci"},
		ExpectedPartitions:     []string{"count:1/2"},
	}
}

func baseArgs() []string {
	return []string{
		"run",
		"--retries", "0",
		"--no-fail-fast",
		"--ignore-default-filter",
		"--profile", "ci",
		"--config-file", "/protected/nextest.toml",
		"--partition", "count:1/2",
		"--message-format", "libtest-json-plus",
	}
}

func TestVersionAndFormatPinning(t *testing.T) {
	for _, ok := range []string{"0.9.80", "0.9.85", "cargo-nextest 0.9.91 (sha 2026-05-01)", "1.0.0"} {
		if err := CheckVersion(ok); err != nil {
			t.Fatalf("expected version %q valid, got %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0.9.79", "cargo-nextest 0.9.72", "0.9.80-alpha.1", "0.8.99", "not-a-version", "0.9"} {
		if err := CheckVersion(bad); err == nil {
			t.Fatalf("expected version %q rejected, got nil", bad)
		}
	}
	if err := CheckFormatVersion("0.1"); err != nil {
		t.Fatalf("expected format 0.1 valid, got %v", err)
	}
	for _, bad := range []string{"", "0.0", "0.2", "1.0", "libtest-json"} {
		if err := CheckFormatVersion(bad); err == nil {
			t.Fatalf("expected format %q rejected, got nil", bad)
		}
	}
}

func TestValidateInvocation(t *testing.T) {
	// Valid invocation passes.
	if err := ValidateInvocation(baseArgs(), baseConfig()); err != nil {
		t.Fatalf("expected valid invocation to pass, got %v", err)
	}

	// Missing --ignore-default-filter (even with -E all()) MUST fail closed!
	noIgnoreDefault := []string{
		"run", "--retries", "0", "--no-fail-fast",
		"-E", "all()",
		"--profile", "ci",
		"--config-file", "/protected/nextest.toml",
		"--partition", "count:1/2",
	}
	if err := ValidateInvocation(noIgnoreDefault, baseConfig()); err == nil {
		t.Fatalf("expected missing --ignore-default-filter to be rejected even with -E all()")
	}

	// --retries > 0 MUST fail closed.
	withRetries := []string{
		"run", "--retries", "2", "--no-fail-fast", "--ignore-default-filter",
		"--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
	}
	if err := ValidateInvocation(withRetries, baseConfig()); err == nil {
		t.Fatalf("expected --retries 2 to be rejected")
	}

	// --retries 1 followed by --retries 0 MUST STILL fail closed.
	lastWins := []string{
		"run", "--retries", "1", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
		"--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
	}
	if err := ValidateInvocation(lastWins, baseConfig()); err == nil {
		t.Fatalf("expected --retries 1 --retries 0 to be rejected")
	}

	// Missing --no-fail-fast or explicit --fail-fast MUST fail closed.
	missingNoFailFast := []string{
		"run", "--retries", "0", "--ignore-default-filter",
		"--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
	}
	if err := ValidateInvocation(missingNoFailFast, baseConfig()); err == nil {
		t.Fatalf("expected missing --no-fail-fast to be rejected")
	}
	failFast := append(baseArgs(), "--fail-fast")
	if err := ValidateInvocation(failFast, baseConfig()); err == nil {
		t.Fatalf("expected --fail-fast to be rejected")
	}

	// Unapproved NEXTEST_PROFILE env override MUST fail closed.
	cfgBadEnv := baseConfig()
	cfgBadEnv.Env = map[string]string{"NEXTEST_PROFILE": "skip-slow"}
	if err := ValidateInvocation(baseArgs(), cfgBadEnv); err == nil {
		t.Fatalf("expected unapproved NEXTEST_PROFILE env to be rejected")
	}

	// NEXTEST_RETRIES=3 env override MUST fail closed.
	cfgBadRetriesEnv := baseConfig()
	cfgBadRetriesEnv.Env = map[string]string{"NEXTEST_RETRIES": "3"}
	if err := ValidateInvocation(baseArgs(), cfgBadRetriesEnv); err == nil {
		t.Fatalf("expected NEXTEST_RETRIES=3 env to be rejected")
	}

	// Missing required protected config-file or partition MUST fail closed.
	noCfg := []string{
		"run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter", "--partition", "count:1/2",
	}
	if err := ValidateInvocation(noCfg, baseConfig()); err == nil {
		t.Fatalf("expected missing --config-file to be rejected")
	}
	noPart := []string{
		"run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter", "--config-file", "/protected/nextest.toml",
	}
	if err := ValidateInvocation(noPart, baseConfig()); err == nil {
		t.Fatalf("expected missing --partition to be rejected")
	}

	// Unpinned format version or old binary version MUST fail closed.
	cfgBadFmt := baseConfig()
	cfgBadFmt.FormatVersion = "0.2"
	if err := ValidateInvocation(baseArgs(), cfgBadFmt); err == nil {
		t.Fatalf("expected unpinned format version 0.2 to be rejected")
	}
	cfgOldBin := baseConfig()
	cfgOldBin.NextestVersion = "0.9.79"
	if err := ValidateInvocation(baseArgs(), cfgOldBin); err == nil {
		t.Fatalf("expected old nextest version 0.9.79 to be rejected")
	}
}

func TestParseStreamCleanAndPartitions(t *testing.T) {
	stream := strings.Join([]string{
		`{"type":"suite","event":"started","test_count":2,"format_version":"0.1","partition":"count:1/2","nextest":{"crate":"demo","test_binary":"demo_bin","kind":"lib"}}`,
		`{"type":"test","event":"started","name":"demo::t_ok"}`,
		`{"type":"test","event":"ok","name":"demo::t_ok","exec_time":0.015}`,
		`{"type":"test","event":"started","name":"demo::t_ign"}`,
		`{"type":"test","event":"ignored","name":"demo::t_ign"}`,
		`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":1,"filtered_out":0}`,
	}, "\n") + "\n"

	res, err := ParseStream(strings.NewReader(stream), ParseOptions{
		Platform:             "linux/amd64",
		Purpose:              "unit",
		IndependentObserver:  true,
		RequireFormatVersion: true,
		ExpectedSuites:       []string{"demo_bin"},
		ExpectedPartitions:   []string{"count:1/2", "count:2/2"},
		ExpectedCases:        []string{"demo_bin/demo::t_ok", "demo_bin/demo::t_ign"},
		ClaimMappings: map[string][]string{
			"demo_bin/demo::t_ok":  {"C1"},
			"demo_bin/demo::t_ign": {"C2"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.StreamValid || res.ZeroCaseSuite || res.FormatVersion != "0.1" {
		t.Fatalf("unexpected stream state: valid=%v zero=%v fmt=%q err=%s", res.StreamValid, res.ZeroCaseSuite, res.FormatVersion, res.StreamError)
	}
	if len(res.MissingPartitions) != 1 || res.MissingPartitions[0] != "count:2/2" {
		t.Fatalf("unexpected MissingPartitions: %v", res.MissingPartitions)
	}
	if len(res.IgnoredCases) != 1 || res.IgnoredCases[0] != "demo_bin/demo::t_ign" {
		t.Fatalf("unexpected IgnoredCases: %v", res.IgnoredCases)
	}
	if len(res.MissingCases) != 0 || len(res.MissingSuites) != 0 {
		t.Fatalf("unexpected missing: cases=%v suites=%v", res.MissingCases, res.MissingSuites)
	}
	for _, link := range res.CaseClaimLinks {
		if link.ClaimID == "C1" && !link.Satisfied {
			t.Fatalf("expected claim C1 satisfied")
		}
		if link.ClaimID == "C2" && link.Satisfied {
			t.Fatalf("ignored test must never satisfy claim C2")
		}
	}
}

func TestParseStreamHiddenRetriesFlakyAndDuplicates(t *testing.T) {
	stream := strings.Join([]string{
		`{"type":"suite","event":"started","test_count":3,"nextest":{"format_version":"0.1","test_binary":"bin1"}}`,
		`{"type":"test","event":"started","name":"t_flaky"}`,
		`{"type":"test","event":"failed","name":"t_flaky"}`,
		`{"type":"test","event":"started","name":"t_flaky"}`,
		`{"type":"test","event":"ok","name":"t_flaky"}`,
		`{"type":"test","event":"started","name":"t_retry_meta"}`,
		`{"type":"test","event":"ok","name":"t_retry_meta","attempt":2}`,
		`{"type":"test","event":"started","name":"t_hung"}`,
		`{"type":"suite","event":"ok","passed":2,"failed":0,"ignored":0}`,
	}, "\n") + "\n"

	res, err := ParseStream(strings.NewReader(stream), ParseOptions{
		Platform:            "linux/amd64",
		IndependentObserver: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, c := range res.ObservedCases {
		if c.ID == "bin1/t_flaky" && c.Status != oath.CaseDuplicate {
			t.Fatalf("t_flaky must not count as pass, got %s", c.Status)
		}
		if c.ID == "bin1/t_retry_meta" && c.Status != oath.CaseDuplicate {
			t.Fatalf("t_retry_meta must not count as pass, got %s", c.Status)
		}
		if c.ID == "bin1/t_hung" && c.Status != oath.CaseIncomplete {
			t.Fatalf("t_hung expected incomplete, got %s", c.Status)
		}
	}
	if len(res.RetriedCases) != 2 {
		t.Fatalf("expected 2 retried cases, got %v", res.RetriedCases)
	}
	if len(res.FlakyCases) != 2 {
		t.Fatalf("expected 2 flaky cases, got %v", res.FlakyCases)
	}
	if len(res.IncompleteCases) != 1 || res.IncompleteCases[0] != "bin1/t_hung" {
		t.Fatalf("unexpected IncompleteCases: %v", res.IncompleteCases)
	}
}

func TestParseStreamRejectsDuplicateKeysAndUnpinnedFormat(t *testing.T) {
	// Duplicate JSON key
	dup := `{"type":"test","event":"failed","event":"ok","name":"t1"}` + "\n"
	res, err := ParseStream(strings.NewReader(dup), ParseOptions{})
	if err == nil || res.StreamValid {
		t.Fatalf("expected duplicate JSON key rejection, got valid=%v err=%v", res.StreamValid, err)
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonDuplicateJSONKey {
		t.Fatalf("expected ReasonDuplicateJSONKey, got %v", err)
	}

	// Case-variant duplicate JSON key
	caseDup := `{"type":"test","EVENT":"failed","event":"ok","name":"t1"}` + "\n"
	res, err = ParseStream(strings.NewReader(caseDup), ParseOptions{})
	if err == nil || res.StreamValid {
		t.Fatalf("expected case-variant JSON key rejection, got valid=%v err=%v", res.StreamValid, err)
	}

	// Unpinned format version in stream
	badFmt := `{"type":"suite","event":"started","format_version":"0.2","test_count":0}` + "\n"
	res, err = ParseStream(strings.NewReader(badFmt), ParseOptions{})
	if err == nil || res.StreamValid {
		t.Fatalf("expected unpinned format_version 0.2 rejection, got valid=%v err=%v", res.StreamValid, err)
	}

	// Zero-case suite
	emptySuite := strings.Join([]string{
		`{"type":"suite","event":"started","format_version":"0.1","test_count":0}`,
		`{"type":"suite","event":"ok","passed":0,"failed":0,"ignored":0}`,
	}, "\n") + "\n"
	res, err = ParseStream(strings.NewReader(emptySuite), ParseOptions{})
	if err != nil {
		t.Fatalf("unexpected error on valid empty suite: %v", err)
	}
	if !res.ZeroCaseSuite {
		t.Fatalf("expected ZeroCaseSuite=true")
	}

	// Missing suite terminal event -> StreamValid=false
	unclosed := `{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}` + "\n" +
		`{"type":"test","event":"ok","name":"t1"}` + "\n"
	res, err = ParseStream(strings.NewReader(unclosed), ParseOptions{})
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if res.StreamValid {
		t.Fatalf("expected StreamValid=false when suite lacks terminal event")
	}
}

// Regression tests for P0-13, P0-14, P1-07.
func TestValidateInvocationStrictAllowlistAndEnv(t *testing.T) {
	badInvocations := map[string][]string{
		"max_fail_space":      append(baseArgs(), "--max-fail", "1"),
		"max_fail_eq":         append(baseArgs(), "--max-fail=1"),
		"filter_short_E":      append(baseArgs(), "-E", "none()"),
		"filterset":           append(baseArgs(), "--filterset", "none()"),
		"filter_expr":         append(baseArgs(), "--filter-expr", "none()"),
		"run_ignored":         append(baseArgs(), "--run-ignored", "ignored-only"),
		"skip_flag":           append(baseArgs(), "--skip", "important"),
		"tool_config_file":    append(baseArgs(), "--tool-config-file", "evil:/tmp/c.toml"),
		"user_config_file":    append(baseArgs(), "--user-config-file", "/tmp/u.toml"),
		"package_drop":        append(baseArgs(), "-p", "single-crate"),
		"lib_drop":            append(baseArgs(), "--lib"),
		"test_drop":           append(baseArgs(), "--test", "only_one"),
		"trailing_positional": append(baseArgs(), "--", "single_test"),
		"unknown_flag":        append(baseArgs(), "--mystery-flag"),
		"missing_profile": {
			"run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
			"--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
			"--message-format", "libtest-json-plus",
		},
		"missing_message_format": {
			"run", "--retries", "0", "--no-fail-fast", "--ignore-default-filter",
			"--profile", "ci", "--config-file", "/protected/nextest.toml", "--partition", "count:1/2",
		},
	}
	for name, args := range badInvocations {
		if err := ValidateInvocation(args, baseConfig()); err == nil {
			t.Fatalf("%s: expected rejection, got nil", name)
		}
	}

	blockedEnvs := []map[string]string{
		{"NEXTEST_FAIL_FAST": "1"},
		{"NEXTEST_MAX_FAIL": "1"},
		{"NEXTEST_PARTITION": "count:1/1"},
		{"NEXTEST_RUN_IGNORED": "ignored-only"},
		{"NEXTEST_NO_FAIL_FAST": "true"},
		{"NEXTEST_NO_FAIL_FAST": "0"},
		{"RUSTFLAGS": "-C debug-assertions=no"},
		{"CARGO_ENCODED_RUSTFLAGS": "--cfg=skip_tests"},
		{"RUSTC_WRAPPER": "/tmp/evil"},
		{"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER": "/tmp/evil"},
		{"LD_PRELOAD": "/tmp/evil.so"},
	}
	for _, env := range blockedEnvs {
		cfg := baseConfig()
		cfg.Env = env
		if err := ValidateInvocation(baseArgs(), cfg); err == nil {
			t.Fatalf("expected env %v rejected, got nil", env)
		}
	}
	// Explicit NEXTEST_NO_FAIL_FAST=1 is allowed.
	okCfg := baseConfig()
	okCfg.Env = map[string]string{"NEXTEST_NO_FAIL_FAST": "1"}
	if err := ValidateInvocation(baseArgs(), okCfg); err != nil {
		t.Fatalf("expected NEXTEST_NO_FAIL_FAST=1 allowed, got %v", err)
	}
}

func TestParseStreamSuiteCounterReconciliationAndP107(t *testing.T) {
	// P0-14: suite failed with 0 failing observed tests + filtered_out > 0 + test_count mismatch.
	cases := map[string]string{
		"filtered_out_nonzero": strings.Join([]string{
			`{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}`,
			`{"type":"test","event":"ok","name":"t1"}`,
			`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":5}`,
		}, "\n"),
		"suite_failed_no_failed_test": strings.Join([]string{
			`{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}`,
			`{"type":"test","event":"ok","name":"t1"}`,
			`{"type":"suite","event":"failed","passed":1,"failed":9,"ignored":0,"filtered_out":0}`,
		}, "\n"),
		"test_count_mismatch": strings.Join([]string{
			`{"type":"suite","event":"started","format_version":"0.1","test_count":10,"nextest":{"test_binary":"b"}}`,
			`{"type":"test","event":"ok","name":"t1"}`,
			`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}`,
		}, "\n"),
		"passed_count_mismatch": strings.Join([]string{
			`{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}`,
			`{"type":"test","event":"failed","name":"t1"}`,
			`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"filtered_out":0}`,
		}, "\n"),
		"ignored_count_mismatch": strings.Join([]string{
			`{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b"}}`,
			`{"type":"test","event":"ignored","name":"t1"}`,
			`{"type":"suite","event":"ok","passed":0,"failed":0,"ignored":0,"filtered_out":0}`,
		}, "\n"),
		"suite_closed_without_started": strings.Join([]string{
			`{"type":"suite","event":"ok","format_version":"0.1","passed":0,"failed":0,"ignored":0,"nextest":{"test_binary":"b"}}`,
		}, "\n"),
	}
	for name, stream := range cases {
		res, err := ParseStream(strings.NewReader(stream), ParseOptions{})
		if err != nil {
			t.Fatalf("%s: unexpected parse error: %v", name, err)
		}
		if res.StreamValid {
			t.Fatalf("%s: expected StreamValid=false, got StreamValid=true", name)
		}
	}

	// P1-07: missing format_version fails closed by default.
	noFmt := strings.Join([]string{
		`{"type":"suite","event":"started","test_count":1,"nextest":{"test_binary":"b"}}`,
		`{"type":"test","event":"ok","name":"t1"}`,
		`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0}`,
	}, "\n")
	if res, err := ParseStream(strings.NewReader(noFmt), ParseOptions{}); err == nil || res.StreamValid {
		t.Fatalf("expected missing format_version rejected by default, got valid=%v err=%v", res.StreamValid, err)
	}
	if res, err := ParseStream(strings.NewReader(noFmt), ParseOptions{AllowMissingFormatVersion: true}); err != nil || !res.StreamValid {
		t.Fatalf("expected AllowMissingFormatVersion=true to pass, got valid=%v err=%v", res.StreamValid, err)
	}

	// P1-07: ambiguous test event with two open suites rejected.
	ambig := strings.Join([]string{
		`{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b1"}}`,
		`{"type":"suite","event":"started","format_version":"0.1","test_count":1,"nextest":{"test_binary":"b2"}}`,
		`{"type":"test","event":"ok","name":"orphan_test"}`,
		`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"nextest":{"test_binary":"b1"}}`,
		`{"type":"suite","event":"ok","passed":1,"failed":0,"ignored":0,"nextest":{"test_binary":"b2"}}`,
	}, "\n")
	if res, err := ParseStream(strings.NewReader(ambig), ParseOptions{}); err == nil || res.StreamValid {
		t.Fatalf("expected ambiguous multi-suite test event rejected, got valid=%v err=%v", res.StreamValid, err)
	}
}
