// Package nextest implements the pinned Rust cargo-nextest adapter (docs/SPEC.md §4, R23).
//
// It pins the minimum nextest binary version (>= 0.9.80) and the experimental
// libtest-json-plus output format version ("0.1"), verifies invocation flags
// (--retries 0, --no-fail-fast, --ignore-default-filter, approved profiles/config/partitions),
// and parses libtest-json-plus 0.1 streams with duplicate-key rejection via receipt.RejectDuplicateKeys.
package nextest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// MinNextestMajor, MinNextestMinor, MinNextestPatch pin >= 0.9.80.
	MinNextestMajor = 0
	MinNextestMinor = 9
	MinNextestPatch = 80

	// MinNextestVersion is the minimum pinned cargo-nextest version string.
	MinNextestVersion = "0.9.80"

	// PinnedFormatVersion is the sole pinned experimental libtest-json-plus format version.
	PinnedFormatVersion = "0.1"

	// DefaultMaxBytes bounds libtest-json-plus stream reads when ParseOptions.MaxBytes <= 0.
	DefaultMaxBytes = 32 * 1024 * 1024

	maxDiagnosticBytes = 512
)

// NextestConfig defines the pinned version, format, profile, config, and partition policy
// enforced by ValidateInvocation.
type NextestConfig struct {
	NextestVersion         string
	FormatVersion          string
	ProtectedConfigPath    string
	RequireProtectedConfig bool
	ApprovedProfiles       []string
	ExpectedPartitions     []string
	Env                    map[string]string
}

// ParseOptions configures strict libtest-json-plus 0.1 stream parsing.
type ParseOptions struct {
	Platform                  string
	Purpose                   string
	IndependentObserver       bool
	MaxBytes                  int
	ExpectedFormatVersion     string
	RequireFormatVersion      bool
	AllowMissingFormatVersion bool
	ExpectedSuites            []string
	ExpectedPartitions        []string
	ExpectedCases             []string
	PreDeclaredPlatforms      map[string]oath.PlatformRule
	ClaimMappings             map[string][]string
}

// ParseResult holds normalized per-case outcomes and integrity signals from nextest.
type ParseResult struct {
	FormatVersion     string
	ObservedCases     []oath.ObservedCase
	CaseClaimLinks    []oath.CaseClaimLink
	MissingCases      []string
	MissingSuites     []string
	MissingPartitions []string
	UnmappedClaims    []string
	DuplicateCases    []string
	RetriedCases      []string
	FlakyCases        []string
	IgnoredCases      []string
	IncompleteCases   []string
	ZeroCaseSuite     bool
	StreamValid       bool
	StreamError       string
	Truncated         bool
}

// Adapter implements pinned cargo-nextest validation and stream parsing.
type Adapter struct{}

// NewAdapter returns a new cargo-nextest Adapter.
func NewAdapter() *Adapter {
	return &Adapter{}
}

// IsCasePlatformExempt reports whether caseID is explicitly pre-declared inapplicable
// for targetPlatform via rules. Never infers applicability from skip/ignore output text (R21).
func IsCasePlatformExempt(caseID, targetPlatform string, rules map[string]oath.PlatformRule) bool {
	if targetPlatform == "" || len(rules) == 0 {
		return false
	}
	if rule, ok := rules[caseID]; ok {
		return !rule.AppliesTo(targetPlatform)
	}
	return false
}

// CheckVersion verifies that raw is a valid cargo-nextest version >= 0.9.80.
// Accepts formats like "0.9.85" or "cargo-nextest 0.9.85 (abc123 2025-01-01)".
func CheckVersion(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "empty nextest version; pinned version >= "+MinNextestVersion+" required", false, nil)
	}
	if strings.HasPrefix(s, "cargo-nextest ") {
		s = strings.TrimSpace(strings.TrimPrefix(s, "cargo-nextest "))
	}
	if idx := strings.IndexAny(s, " \t("); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimPrefix(s, "v")
	// Strip build metadata / prerelease carefully: reject prerelease below release pin.
	core, _, hasPlus := strings.Cut(s, "+")
	if hasPlus {
		s = core
	}
	core, preRelease, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) < 3 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unparseable nextest semver %q", raw), false, nil)
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || major < 0 || minor < 0 || patch < 0 || len(parts) > 3 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid nextest semver %q", raw), false, nil)
	}
	if major < MinNextestMajor ||
		(major == MinNextestMajor && minor < MinNextestMinor) ||
		(major == MinNextestMajor && minor == MinNextestMinor && patch < MinNextestPatch) {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("nextest version %q is below pinned minimum %s", raw, MinNextestVersion),
			false,
			nil,
		)
	}
	if hasPre && preRelease != "" && major == MinNextestMajor && minor == MinNextestMinor && patch == MinNextestPatch {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("nextest prerelease %q is below pinned minimum %s", raw, MinNextestVersion),
			false,
			nil,
		)
	}
	return nil
}

// CheckFormatVersion verifies that formatVersion matches the pinned libtest-json-plus version ("0.1").
func CheckFormatVersion(formatVersion string) error {
	v := strings.TrimSpace(formatVersion)
	if v != PinnedFormatVersion {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("unpinned libtest-json-plus format version %q; required %q", formatVersion, PinnedFormatVersion),
			false,
			nil,
		)
	}
	return nil
}

// ValidateInvocation strictly validates a cargo-nextest command line and environment (R23).
// Enforces pinned version & format version, --retries 0, --no-fail-fast, --ignore-default-filter,
// approved profiles, protected config-file, and expected partitions.
func ValidateInvocation(args []string, cfg NextestConfig) error {
	if err := CheckVersion(cfg.NextestVersion); err != nil {
		return err
	}
	if err := CheckFormatVersion(cfg.FormatVersion); err != nil {
		return err
	}

	approvedProfileSet := make(map[string]bool, len(cfg.ApprovedProfiles))
	for _, p := range cfg.ApprovedProfiles {
		if p != "" {
			approvedProfileSet[p] = true
		}
	}
	expectedPartitionSet := make(map[string]bool, len(cfg.ExpectedPartitions))
	for _, p := range cfg.ExpectedPartitions {
		if p != "" {
			expectedPartitionSet[p] = true
		}
	}

	// Audit environment overrides before parsing CLI flags (P0-13).
	for k, v := range cfg.Env {
		upper := strings.ToUpper(k)
		if runner.IsBlockedEnvVar(k) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonProhibitedControlMutation,
				fmt.Sprintf("blocked dangerous environment variable %q in nextest invocation", k),
				false,
				nil,
			)
		}
		switch upper {
		case "NEXTEST_FAIL_FAST", "NEXTEST_MAX_FAIL", "NEXTEST_PARTITION", "NEXTEST_RUN_IGNORED":
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonAssuranceDowngrade,
				fmt.Sprintf("%s environment override forbidden in nextest invocation", k),
				false,
				nil,
			)
		case "NEXTEST_RETRIES":
			if strings.TrimSpace(v) != "0" {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonAssuranceDowngrade,
					fmt.Sprintf("NEXTEST_RETRIES=%q forbidden; must be \"0\"", v),
					false,
					nil,
				)
			}
		case "NEXTEST_NO_FAIL_FAST":
			if strings.TrimSpace(v) != "1" {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonAssuranceDowngrade,
					fmt.Sprintf("NEXTEST_NO_FAIL_FAST=%q forbidden; must be \"1\"", v),
					false,
					nil,
				)
			}
		case "NEXTEST_CONFIG", "NEXTEST_CONFIG_FILE":
			if cfg.ProtectedConfigPath == "" || filepath.Clean(v) != filepath.Clean(cfg.ProtectedConfigPath) {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonProhibitedControlMutation,
					fmt.Sprintf("unapproved %s override %q", k, v),
					false,
					nil,
				)
			}
		}
	}

	var (
		sawRetries             bool
		retriesValue           string
		sawNoFailFast          bool
		sawIgnoreDefaultFilter bool
		sawProfile             bool
		sawConfigFile          bool
		sawPartition           bool
		sawMessageFormat       bool
	)

	// Strict CLI flag allowlist (P0-13): reject --max-fail, --fail-fast, -E/--filterset/
	// --filter-expr, --run-ignored, --skip, --tool-config-file, --user-config-file,
	// test-dropping flags (-p, --lib, --test, etc.), and any unrecognized flag or positional arg.
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if i == 0 && arg == "run" {
			continue
		}
		if arg == "--" {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonProhibitedControlMutation,
				"extra positional arguments after -- are forbidden in cargo-nextest invocation",
				false,
				nil,
			)
		}

		// Handle --flag=value and --flag value forms uniformly.
		switch {
		case arg == "--retries":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing value for --retries", false, nil)
			}
			i++
			val := strings.TrimSpace(args[i])
			if err := checkRetriesZero(val); err != nil {
				return err
			}
			sawRetries = true
			retriesValue = val
		case strings.HasPrefix(arg, "--retries="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--retries="))
			if err := checkRetriesZero(val); err != nil {
				return err
			}
			sawRetries = true
			retriesValue = val

		case arg == "--no-fail-fast":
			sawNoFailFast = true

		case arg == "--ignore-default-filter":
			sawIgnoreDefaultFilter = true

		case arg == "--workspace", arg == "--all-targets", arg == "--locked", arg == "--offline", arg == "--frozen", arg == "--no-capture":
			// Allowed safe non-filtering flags.

		case arg == "--profile" || arg == "-P":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing value for --profile", false, nil)
			}
			i++
			prof := strings.TrimSpace(args[i])
			if !approvedProfileSet[prof] {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("unapproved nextest profile %q", prof), false, nil)
			}
			sawProfile = true
		case strings.HasPrefix(arg, "--profile="):
			prof := strings.TrimSpace(strings.TrimPrefix(arg, "--profile="))
			if !approvedProfileSet[prof] {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("unapproved nextest profile %q", prof), false, nil)
			}
			sawProfile = true
		case strings.HasPrefix(arg, "-P") && len(arg) > 2:
			prof := strings.TrimSpace(strings.TrimPrefix(arg, "-P"))
			if !approvedProfileSet[prof] {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("unapproved nextest profile %q", prof), false, nil)
			}
			sawProfile = true

		case arg == "--config-file":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing value for --config-file", false, nil)
			}
			i++
			if err := checkProtectedConfig(args[i], cfg.ProtectedConfigPath); err != nil {
				return err
			}
			sawConfigFile = true
		case strings.HasPrefix(arg, "--config-file="):
			val := strings.TrimPrefix(arg, "--config-file=")
			if err := checkProtectedConfig(val, cfg.ProtectedConfigPath); err != nil {
				return err
			}
			sawConfigFile = true

		case arg == "--partition":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing value for --partition", false, nil)
			}
			i++
			part := strings.TrimSpace(args[i])
			if len(expectedPartitionSet) > 0 && !expectedPartitionSet[part] {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("unexpected nextest partition %q", part), false, nil)
			}
			sawPartition = true
		case strings.HasPrefix(arg, "--partition="):
			part := strings.TrimSpace(strings.TrimPrefix(arg, "--partition="))
			if len(expectedPartitionSet) > 0 && !expectedPartitionSet[part] {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("unexpected nextest partition %q", part), false, nil)
			}
			sawPartition = true

		case arg == "--message-format":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing value for --message-format", false, nil)
			}
			i++
			mf := strings.TrimSpace(args[i])
			if mf != "libtest-json-plus" {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported nextest message-format %q; required libtest-json-plus", mf), false, nil)
			}
			sawMessageFormat = true
		case strings.HasPrefix(arg, "--message-format="):
			mf := strings.TrimSpace(strings.TrimPrefix(arg, "--message-format="))
			if mf != "libtest-json-plus" {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported nextest message-format %q; required libtest-json-plus", mf), false, nil)
			}
			sawMessageFormat = true

		case arg == "--fail-fast", arg == "--max-fail", strings.HasPrefix(arg, "--max-fail="):
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("nextest flag %q forbidden; --no-fail-fast is mandatory", arg), false, nil)

		case arg == "-E", strings.HasPrefix(arg, "-E"), arg == "--filterset", strings.HasPrefix(arg, "--filterset="),
			arg == "--filter-expr", strings.HasPrefix(arg, "--filter-expr="),
			arg == "--run-ignored", strings.HasPrefix(arg, "--run-ignored="),
			arg == "--skip", strings.HasPrefix(arg, "--skip="),
			arg == "--tool-config-file", strings.HasPrefix(arg, "--tool-config-file="),
			arg == "--user-config-file", strings.HasPrefix(arg, "--user-config-file="):
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("disallowed nextest flag %q", arg), false, nil)

		default:
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("unallowlisted cargo-nextest argument %q", arg), false, nil)
		}
	}

	if !sawRetries || retriesValue != "0" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, "cargo-nextest invocation must explicitly specify --retries 0", false, nil)
	}
	if !sawNoFailFast {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, "cargo-nextest invocation must explicitly specify --no-fail-fast", false, nil)
	}
	if !sawIgnoreDefaultFilter {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"cargo-nextest invocation must explicitly specify --ignore-default-filter (CLI filtersets intersect with default-filter)",
			false,
			nil,
		)
	}
	if !sawMessageFormat {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"cargo-nextest invocation must explicitly specify --message-format libtest-json-plus",
			false,
			nil,
		)
	}
	if len(approvedProfileSet) > 0 && !sawProfile {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonProhibitedControlMutation,
			"cargo-nextest invocation must explicitly specify --profile matching ApprovedProfiles",
			false,
			nil,
		)
	}
	if cfg.RequireProtectedConfig && !sawConfigFile {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonControlChangeUnapproved, "cargo-nextest invocation missing required protected --config-file", false, nil)
	}
	if len(expectedPartitionSet) > 0 && !sawPartition {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "cargo-nextest invocation missing required --partition specification", false, nil)
	}
	return nil
}

func checkRetriesZero(val string) error {
	n, err := strconv.Atoi(val)
	if err != nil || n < 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid --retries value %q", val), false, nil)
	}
	if n != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("--retries %d forbidden; retries must be 0", n), false, nil)
	}
	return nil
}

func checkProtectedConfig(actual, expected string) error {
	if strings.TrimSpace(expected) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("unexpected --config-file %q; no protected config configured", actual), false, nil)
	}
	if filepath.Clean(actual) != filepath.Clean(expected) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("--config-file %q does not match protected config %q", actual, expected), false, nil)
	}
	return nil
}

// ParseStream parses a libtest-json-plus 0.1 JSON-lines stream from r.
func ParseStream(r io.Reader, opts ParseOptions) (*ParseResult, error) {
	return NewAdapter().ParseStream(r, opts)
}

type nextestMeta struct {
	Crate         string `json:"crate,omitempty"`
	TestBinary    string `json:"test_binary,omitempty"`
	Kind          string `json:"kind,omitempty"`
	FormatVersion string `json:"format_version,omitempty"`
	Partition     string `json:"partition,omitempty"`
	Attempt       int    `json:"attempt,omitempty"`
	Tries         int    `json:"tries,omitempty"`
	Flaky         bool   `json:"flaky,omitempty"`
}

type rawEvent struct {
	Type          string       `json:"type"`
	Event         string       `json:"event"`
	FormatVersion string       `json:"format_version,omitempty"`
	Suite         string       `json:"suite,omitempty"`
	Name          string       `json:"name,omitempty"`
	Partition     string       `json:"partition,omitempty"`
	TestCount     *int         `json:"test_count,omitempty"`
	ExecTime      *float64     `json:"exec_time,omitempty"`
	Passed        *int         `json:"passed,omitempty"`
	Failed        *int         `json:"failed,omitempty"`
	Ignored       *int         `json:"ignored,omitempty"`
	Measured      *int         `json:"measured,omitempty"`
	FilteredOut   *int         `json:"filtered_out,omitempty"`
	Attempt       *int         `json:"attempt,omitempty"`
	Retries       *int         `json:"retries,omitempty"`
	Flaky         *bool        `json:"flaky,omitempty"`
	Stdout        string       `json:"stdout,omitempty"`
	Stderr        string       `json:"stderr,omitempty"`
	Reason        string       `json:"reason,omitempty"`
	Nextest       *nextestMeta `json:"nextest,omitempty"`
}

type suiteState struct {
	name           string
	started        bool
	terminalCount  int
	terminalEvent  string
	testCount      int
	hasTestCount   bool
	passed         int
	hasPassed      bool
	failed         int
	hasFailed      bool
	ignored        int
	hasIgnored     bool
	filteredOut    int
	hasFilteredOut bool
	partition      string
}

type testState struct {
	suite         string
	name          string
	caseID        string
	startedCount  int
	terminalCount int
	firstTerminal oath.CaseOutcomeStatus
	status        oath.CaseOutcomeStatus
	retried       bool
	flaky         bool
	ignored       bool
	execTimeSec   float64
	firstEventID  string
	eventID       string
	diag          strings.Builder
}

// ParseStream parses a libtest-json-plus 0.1 stream strictly rejecting duplicate keys.
func (a *Adapter) ParseStream(r io.Reader, opts ParseOptions) (*ParseResult, error) {
	res := &ParseResult{
		StreamValid: true,
	}

	expectedFmt := opts.ExpectedFormatVersion
	if expectedFmt == "" {
		expectedFmt = PinnedFormatVersion
	}
	if err := CheckFormatVersion(expectedFmt); err != nil {
		res.StreamValid = false
		res.StreamError = err.Error()
		res.ZeroCaseSuite = true
		return res, err
	}

	if r == nil {
		res.StreamValid = false
		res.StreamError = "nil nextest stream reader"
		res.ZeroCaseSuite = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	limited := io.LimitReader(r, int64(maxBytes)+1)
	br := bufio.NewReaderSize(limited, 64*1024)

	suites := make(map[string]*suiteState)
	openSuites := make(map[string]bool)
	tests := make(map[string]*testState)
	observedPartitions := make(map[string]bool)
	activeSuiteName := ""

	getSuite := func(name string) *suiteState {
		ss, ok := suites[name]
		if !ok {
			ss = &suiteState{name: name}
			suites[name] = ss
		}
		return ss
	}
	getTest := func(suiteName, testName string) *testState {
		caseID := formatCaseID(suiteName, testName)
		ts, ok := tests[caseID]
		if !ok {
			ts = &testState{
				suite:  suiteName,
				name:   testName,
				caseID: caseID,
			}
			tests[caseID] = ts
		}
		return ts
	}

	totalBytes := 0
	lineNum := 0
	nonEmptyLines := 0

	for {
		rawLine, err := br.ReadBytes('\n')
		totalBytes += len(rawLine)
		if totalBytes > maxBytes {
			res.Truncated = true
			res.StreamValid = false
			res.StreamError = fmt.Sprintf("nextest stream exceeds max allowed size of %d bytes", maxBytes)
			finalizeResult(res, suites, tests, observedPartitions, opts)
			return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonStreamTruncated, res.StreamError, false, nil)
		}
		lineNum++
		if len(rawLine) > 0 {
			trimmed := bytes.TrimSpace(rawLine)
			if len(trimmed) > 0 {
				nonEmptyLines++
				ev, parseErr := decodeStrictNextestEvent(trimmed)
				if parseErr != nil {
					res.StreamValid = false
					res.StreamError = fmt.Sprintf("line %d: %v", lineNum, parseErr)
					finalizeResult(res, suites, tests, observedPartitions, opts)
					return res, parseErr
				}

				// Check format_version pinning whenever reported at top level or inside nextest metadata.
				fv := strings.TrimSpace(ev.FormatVersion)
				if fv == "" && ev.Nextest != nil {
					fv = strings.TrimSpace(ev.Nextest.FormatVersion)
				}
				if fv != "" {
					if fvErr := CheckFormatVersion(fv); fvErr != nil {
						res.StreamValid = false
						res.StreamError = fmt.Sprintf("line %d: %v", lineNum, fvErr)
						finalizeResult(res, suites, tests, observedPartitions, opts)
						return res, fvErr
					}
					if res.FormatVersion != "" && res.FormatVersion != fv {
						res.StreamValid = false
						res.StreamError = fmt.Sprintf("line %d: conflicting format_version %q vs %q", lineNum, res.FormatVersion, fv)
						finalizeResult(res, suites, tests, observedPartitions, opts)
						return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
					}
					res.FormatVersion = fv
				}

				if p := eventPartition(ev); p != "" {
					observedPartitions[p] = true
				}

				switch ev.Type {
				case "suite":
					sName := resolveSuiteName(ev)
					if sName == "" {
						if len(openSuites) == 1 {
							for osName := range openSuites {
								sName = osName
							}
						} else if activeSuiteName != "" && len(openSuites) == 0 {
							sName = activeSuiteName
						} else if len(openSuites) > 1 {
							res.StreamValid = false
							res.StreamError = fmt.Sprintf("line %d: ambiguous suite event %q with %d suites open", lineNum, ev.Event, len(openSuites))
							finalizeResult(res, suites, tests, observedPartitions, opts)
							return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
						}
					}
					if sName == "" {
						sName = "<default>"
					}
					ss := getSuite(sName)
					if p := eventPartition(ev); p != "" {
						ss.partition = p
					}
					switch ev.Event {
					case "started":
						if ss.started {
							res.StreamValid = false
							res.StreamError = fmt.Sprintf("line %d: suite %q started more than once", lineNum, sName)
						}
						ss.started = true
						openSuites[sName] = true
						activeSuiteName = sName
						if ev.TestCount != nil {
							ss.hasTestCount = true
							ss.testCount = *ev.TestCount
						}
					case "ok", "failed":
						if !ss.started {
							res.StreamValid = false
							if res.StreamError == "" {
								res.StreamError = fmt.Sprintf("line %d: suite %q closed with %q without preceding started event", lineNum, sName, ev.Event)
							}
						}
						delete(openSuites, sName)
						if activeSuiteName == sName {
							activeSuiteName = ""
							if len(openSuites) == 1 {
								for osName := range openSuites {
									activeSuiteName = osName
								}
							}
						}
						ss.terminalCount++
						ss.terminalEvent = ev.Event
						if ev.Passed != nil {
							ss.hasPassed = true
							ss.passed = *ev.Passed
						}
						if ev.Failed != nil {
							ss.hasFailed = true
							ss.failed = *ev.Failed
						}
						if ev.Ignored != nil {
							ss.hasIgnored = true
							ss.ignored = *ev.Ignored
						}
						if ev.FilteredOut != nil {
							ss.hasFilteredOut = true
							ss.filteredOut = *ev.FilteredOut
						}
					default:
						res.StreamValid = false
						res.StreamError = fmt.Sprintf("line %d: unknown suite event %q", lineNum, ev.Event)
						finalizeResult(res, suites, tests, observedPartitions, opts)
						return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
					}

				case "test":
					if strings.TrimSpace(ev.Name) == "" {
						res.StreamValid = false
						res.StreamError = fmt.Sprintf("line %d: test event missing name", lineNum)
						finalizeResult(res, suites, tests, observedPartitions, opts)
						return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
					}
					sName := resolveSuiteName(ev)
					if sName == "" {
						if len(openSuites) > 1 {
							res.StreamValid = false
							res.StreamError = fmt.Sprintf("line %d: ambiguous suite attribution for test %q with %d suites open", lineNum, ev.Name, len(openSuites))
							finalizeResult(res, suites, tests, observedPartitions, opts)
							return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
						}
						if len(openSuites) == 1 {
							for osName := range openSuites {
								sName = osName
							}
						} else {
							sName = activeSuiteName
						}
					}
					ts := getTest(sName, ev.Name)
					if ev.Stdout != "" {
						appendBounded(&ts.diag, ev.Stdout, maxDiagnosticBytes)
					}
					if ev.Stderr != "" {
						appendBounded(&ts.diag, ev.Stderr, maxDiagnosticBytes)
					}
					if ev.Reason != "" {
						appendBounded(&ts.diag, ev.Reason, maxDiagnosticBytes)
					}

					isRetryMeta := (ev.Attempt != nil && *ev.Attempt > 1) ||
						(ev.Retries != nil && *ev.Retries > 0) ||
						(ev.Flaky != nil && *ev.Flaky) ||
						(ev.Nextest != nil && (ev.Nextest.Attempt > 1 || ev.Nextest.Tries > 1 || ev.Nextest.Flaky))
					if isRetryMeta {
						ts.retried = true
					}
					if (ev.Flaky != nil && *ev.Flaky) || (ev.Nextest != nil && ev.Nextest.Flaky) {
						ts.flaky = true
					}

					switch ev.Event {
					case "started":
						ts.startedCount++
						if ts.startedCount > 1 || ts.terminalCount > 0 {
							ts.retried = true
						}
					case "ok", "failed", "ignored":
						status := eventToCaseStatus(ev.Event)
						eventID := computeEventID(ts.caseID, ev.Event, trimmed)
						ts.terminalCount++
						if status == oath.CaseSkip {
							ts.ignored = true
						}
						if ts.terminalCount == 1 {
							ts.firstTerminal = status
							ts.status = status
							ts.firstEventID = eventID
							ts.eventID = eventID
							if ev.ExecTime != nil && !math.IsNaN(*ev.ExecTime) && !math.IsInf(*ev.ExecTime, 0) && *ev.ExecTime >= 0 {
								ts.execTimeSec = *ev.ExecTime
							}
						} else {
							// Multiple terminal events (retry or duplicate).
							if ts.firstTerminal == oath.CaseFail && status == oath.CasePass {
								ts.retried = true
								ts.flaky = true
							}
							ts.status = oath.CaseDuplicate
							ts.eventID = eventID
						}
						if isRetryMeta {
							if status == oath.CasePass {
								ts.flaky = true
							}
							ts.status = oath.CaseDuplicate
						}
					default:
						res.StreamValid = false
						res.StreamError = fmt.Sprintf("line %d: unknown test event %q", lineNum, ev.Event)
						finalizeResult(res, suites, tests, observedPartitions, opts)
						return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
					}

				default:
					res.StreamValid = false
					res.StreamError = fmt.Sprintf("line %d: unknown nextest event type %q", lineNum, ev.Type)
					finalizeResult(res, suites, tests, observedPartitions, opts)
					return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			res.StreamValid = false
			res.StreamError = fmt.Sprintf("read error at line %d: %v", lineNum, err)
			finalizeResult(res, suites, tests, observedPartitions, opts)
			return res, err
		}
	}

	if nonEmptyLines == 0 {
		res.StreamValid = false
		res.StreamError = "empty nextest libtest-json-plus stream"
		res.ZeroCaseSuite = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonZeroTestSuite, res.StreamError, false, nil)
	}

	// Require format_version == "0.1" by default unless explicitly opted out (P1-07).
	if !opts.AllowMissingFormatVersion && res.FormatVersion == "" {
		res.StreamValid = false
		res.StreamError = "nextest stream missing required format_version \"0.1\""
		finalizeResult(res, suites, tests, observedPartitions, opts)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
	}

	finalizeResult(res, suites, tests, observedPartitions, opts)
	return res, nil
}

func decodeStrictNextestEvent(line []byte) (*rawEvent, error) {
	if err := receipt.RejectDuplicateKeys(line); err != nil {
		return nil, err
	}
	if err := validateExactEventKeys(line); err != nil {
		return nil, err
	}
	var ev rawEvent
	dec := json.NewDecoder(bytes.NewReader(line))
	if err := dec.Decode(&ev); err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid nextest JSON event", false, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing tokens after nextest JSON event", false, err)
	}
	if ev.Type == "" || ev.Event == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "nextest event missing required type or event field", false, nil)
	}
	return &ev, nil
}

var knownEventKeys = map[string]bool{
	"type": true, "event": true, "format_version": true, "suite": true, "name": true,
	"partition": true, "test_count": true, "exec_time": true, "passed": true, "failed": true,
	"ignored": true, "measured": true, "filtered_out": true, "attempt": true, "retries": true,
	"flaky": true, "stdout": true, "stderr": true, "reason": true, "nextest": true,
}

var knownNextestMetaKeys = map[string]bool{
	"crate": true, "test_binary": true, "kind": true, "format_version": true,
	"partition": true, "attempt": true, "tries": true, "flaky": true,
}

// validateExactEventKeys rejects case-variant collisions and non-exact-case known keys
// before Go's encoding/json decodes into rawEvent.
func validateExactEventKeys(line []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(line, &top); err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "nextest event must be a JSON object", false, err)
	}
	seenFold := make(map[string]string, len(top))
	for k, v := range top {
		lk := strings.ToLower(k)
		if prev, dup := seenFold[lk]; dup {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey, fmt.Sprintf("case-colliding JSON keys %q and %q", prev, k), false, nil)
		}
		seenFold[lk] = k
		if knownEventKeys[lk] && k != lk {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("non-exact-case JSON key %q; expected %q", k, lk), false, nil)
		}
		if k == "nextest" && len(bytes.TrimSpace(v)) > 0 && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			var meta map[string]json.RawMessage
			if err := json.Unmarshal(v, &meta); err != nil {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "nextest metadata field must be a JSON object", false, err)
			}
			mFold := make(map[string]string, len(meta))
			for mk := range meta {
				lmk := strings.ToLower(mk)
				if prev, dup := mFold[lmk]; dup {
					return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey, fmt.Sprintf("case-colliding nextest metadata keys %q and %q", prev, mk), false, nil)
				}
				mFold[lmk] = mk
				if knownNextestMetaKeys[lmk] && mk != lmk {
					return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("non-exact-case nextest metadata key %q; expected %q", mk, lmk), false, nil)
				}
			}
		}
	}
	return nil
}

func eventPartition(ev *rawEvent) string {
	if ev.Partition != "" {
		return ev.Partition
	}
	if ev.Nextest != nil && ev.Nextest.Partition != "" {
		return ev.Nextest.Partition
	}
	return ""
}

func resolveSuiteName(ev *rawEvent) string {
	if ev.Suite != "" {
		return ev.Suite
	}
	if ev.Nextest != nil {
		if ev.Nextest.TestBinary != "" {
			return ev.Nextest.TestBinary
		}
		if ev.Nextest.Crate != "" {
			return ev.Nextest.Crate
		}
	}
	return ""
}

func eventToCaseStatus(event string) oath.CaseOutcomeStatus {
	switch event {
	case "ok":
		return oath.CasePass
	case "failed":
		return oath.CaseFail
	case "ignored":
		return oath.CaseSkip
	default:
		return oath.CaseIncomplete
	}
}

func finalizeResult(res *ParseResult, suites map[string]*suiteState, tests map[string]*testState, observedPartitions map[string]bool, opts ParseOptions) {
	dupSet := make(map[string]bool)
	retriedSet := make(map[string]bool)
	flakySet := make(map[string]bool)
	ignoredSet := make(map[string]bool)
	incompleteSet := make(map[string]bool)
	observedByID := make(map[string]oath.ObservedCase, len(tests))

	totalTerminal := 0
	for caseID, ts := range tests {
		if ts.terminalCount == 0 {
			ts.status = oath.CaseIncomplete
			incompleteSet[caseID] = true
		} else {
			totalTerminal++
		}
		if ts.retried {
			retriedSet[caseID] = true
		}
		if ts.flaky {
			flakySet[caseID] = true
		}
		if ts.ignored {
			ignoredSet[caseID] = true
		}
		if ts.status == oath.CaseDuplicate {
			dupSet[caseID] = true
		}
		// Never allow a retried or flaky case to remain CasePass.
		if (ts.retried || ts.flaky) && ts.status == oath.CasePass {
			ts.status = oath.CaseDuplicate
			dupSet[caseID] = true
		}

		obs := oath.ObservedCase{
			ID:            caseID,
			Package:       ts.suite,
			Test:          ts.name,
			Leaf:          ts.name,
			Purpose:       opts.Purpose,
			Status:        ts.status,
			DurationMS:    oath.Counter(math.Round(ts.execTimeSec * 1000)),
			TerminalCount: oath.Counter(ts.terminalCount),
			Platform:      opts.Platform,
			Independent:   opts.IndependentObserver,
			EventID:       ts.firstEventID,
			Diagnostic:    sanitizeDiagnostic(ts.diag.String()),
		}
		if obs.EventID == "" {
			obs.EventID = ts.eventID
		}
		res.ObservedCases = append(res.ObservedCases, obs)
		observedByID[caseID] = obs
	}

	sort.Slice(res.ObservedCases, func(i, j int) bool {
		return res.ObservedCases[i].ID < res.ObservedCases[j].ID
	})

	// Check suite lifecycle integrity and reconcile per-suite counters (P0-14, P1-07).
	type suiteCounts struct {
		total   int
		passed  int
		failed  int
		ignored int
	}
	obsCounts := make(map[string]*suiteCounts, len(suites))
	for _, ts := range tests {
		sc, ok := obsCounts[ts.suite]
		if !ok {
			sc = &suiteCounts{}
			obsCounts[ts.suite] = sc
		}
		sc.total++
		switch ts.status {
		case oath.CasePass:
			sc.passed++
		case oath.CaseFail:
			sc.failed++
		case oath.CaseSkip:
			sc.ignored++
		}
	}
	setInvalid := func(msg string) {
		res.StreamValid = false
		if res.StreamError == "" {
			res.StreamError = msg
		}
	}
	suiteNames := make([]string, 0, len(suites))
	for name := range suites {
		suiteNames = append(suiteNames, name)
	}
	sort.Strings(suiteNames)
	for _, name := range suiteNames {
		ss := suites[name]
		if !ss.started && ss.terminalCount > 0 {
			setInvalid(fmt.Sprintf("suite %q emitted terminal event without preceding started event", name))
		}
		if ss.started && ss.terminalCount == 0 {
			setInvalid(fmt.Sprintf("suite %q started without terminal event", name))
		}
		if ss.terminalCount > 1 {
			setInvalid(fmt.Sprintf("suite %q emitted %d terminal events", name, ss.terminalCount))
		}
		if ss.hasFilteredOut && ss.filteredOut > 0 {
			setInvalid(fmt.Sprintf("suite %q reported unexpected filtered_out=%d", name, ss.filteredOut))
		}
		var sc suiteCounts
		if c := obsCounts[name]; c != nil {
			sc = *c
		}
		if ss.hasTestCount && sc.total != ss.testCount {
			setInvalid(fmt.Sprintf("suite %q declared test_count=%d but observed %d tests", name, ss.testCount, sc.total))
		}
		if ss.hasPassed && sc.passed != ss.passed {
			setInvalid(fmt.Sprintf("suite %q declared passed=%d but observed %d passing tests", name, ss.passed, sc.passed))
		}
		if ss.hasFailed && sc.failed != ss.failed {
			setInvalid(fmt.Sprintf("suite %q declared failed=%d but observed %d failing tests", name, ss.failed, sc.failed))
		}
		if ss.hasIgnored && sc.ignored != ss.ignored {
			setInvalid(fmt.Sprintf("suite %q declared ignored=%d but observed %d ignored tests", name, ss.ignored, sc.ignored))
		}
		if ss.terminalEvent == "failed" && sc.failed == 0 {
			setInvalid(fmt.Sprintf("suite %q closed with event=failed but zero failing observed tests", name))
		}
		if ss.terminalEvent == "ok" && sc.failed > 0 {
			setInvalid(fmt.Sprintf("suite %q closed with event=ok despite %d failing observed tests", name, sc.failed))
		}
	}

	// Missing suites check.
	missingSuiteSet := make(map[string]bool)
	for _, expSuite := range opts.ExpectedSuites {
		ss, ok := suites[expSuite]
		if !ok || ss.terminalCount == 0 {
			missingSuiteSet[expSuite] = true
		}
	}
	res.MissingSuites = sortedKeys(missingSuiteSet)

	// Missing partitions check.
	missingPartSet := make(map[string]bool)
	for _, expPart := range opts.ExpectedPartitions {
		if !observedPartitions[expPart] {
			missingPartSet[expPart] = true
		}
	}
	res.MissingPartitions = sortedKeys(missingPartSet)

	res.ZeroCaseSuite = totalTerminal == 0

	// Missing cases check respecting pre-declared platform rules.
	missingCaseSet := make(map[string]bool)
	for _, exp := range opts.ExpectedCases {
		if _, ok := observedByID[exp]; ok {
			continue
		}
		if IsCasePlatformExempt(exp, opts.Platform, opts.PreDeclaredPlatforms) {
			continue
		}
		missingCaseSet[exp] = true
	}
	res.MissingCases = sortedKeys(missingCaseSet)

	res.DuplicateCases = sortedKeys(dupSet)
	res.RetriedCases = sortedKeys(retriedSet)
	res.FlakyCases = sortedKeys(flakySet)
	res.IgnoredCases = sortedKeys(ignoredSet)
	res.IncompleteCases = sortedKeys(incompleteSet)

	// Reconcile ClaimMappings (R32).
	if len(opts.ClaimMappings) > 0 {
		claimCases := make(map[string][]string)
		for cid, claims := range opts.ClaimMappings {
			for _, claimID := range claims {
				if claimID != "" {
					claimCases[claimID] = append(claimCases[claimID], cid)
				}
			}
		}
		claimSatisfied := make(map[string]bool, len(claimCases))
		unmappedSet := make(map[string]bool)
		for claimID, cids := range claimCases {
			allPass := true
			hasMissing := false
			for _, cid := range cids {
				obs, ok := observedByID[cid]
				if !ok || obs.EventID == "" || obs.Status == oath.CaseIncomplete || obs.Status == oath.CaseDuplicate {
					allPass = false
					hasMissing = true
					continue
				}
				if obs.Status != oath.CasePass || obs.TerminalCount != 1 || !opts.IndependentObserver {
					allPass = false
				}
			}
			claimSatisfied[claimID] = allPass && !hasMissing
			if hasMissing {
				unmappedSet[claimID] = true
			}
		}
		mappedIDs := make([]string, 0, len(opts.ClaimMappings))
		for cid := range opts.ClaimMappings {
			mappedIDs = append(mappedIDs, cid)
		}
		sort.Strings(mappedIDs)
		for _, cid := range mappedIDs {
			obs, ok := observedByID[cid]
			if !ok || obs.EventID == "" || obs.Status == oath.CaseIncomplete || obs.Status == oath.CaseDuplicate {
				continue
			}
			claims := append([]string(nil), opts.ClaimMappings[cid]...)
			sort.Strings(claims)
			for _, claimID := range claims {
				if claimID == "" {
					continue
				}
				res.CaseClaimLinks = append(res.CaseClaimLinks, oath.CaseClaimLink{
					CaseID:    cid,
					ClaimID:   claimID,
					EventID:   obs.EventID,
					Satisfied: claimSatisfied[claimID],
				})
			}
		}
		res.UnmappedClaims = sortedKeys(unmappedSet)
	}
}

func formatCaseID(suiteName, testName string) string {
	s := strings.TrimSpace(suiteName)
	t := strings.TrimSpace(testName)
	if s == "" {
		return t
	}
	return s + "/" + t
}

func computeEventID(caseID, event string, rawLine []byte) string {
	h := sha256.New()
	h.Write([]byte("nextest"))
	h.Write([]byte{0})
	h.Write([]byte(caseID))
	h.Write([]byte{0})
	h.Write([]byte(event))
	h.Write([]byte{0})
	h.Write(rawLine)
	return "evt-" + hex.EncodeToString(h.Sum(nil))[:24]
}

func appendBounded(sb *strings.Builder, s string, limit int) {
	if sb.Len() >= limit {
		return
	}
	rem := limit - sb.Len()
	if len(s) > rem {
		sb.WriteString(s[:rem])
		return
	}
	sb.WriteString(s)
}

func sanitizeDiagnostic(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			out.WriteRune(r)
		}
	}
	res := out.String()
	if len(res) > maxDiagnosticBytes {
		return res[:maxDiagnosticBytes]
	}
	return res
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
