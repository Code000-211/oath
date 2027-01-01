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
