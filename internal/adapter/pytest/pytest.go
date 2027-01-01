// Package pytest implements the Python pytest adapter (docs/SPEC.md §4, R23).
//
// It separates isolated project-fixture runs from protected independent acceptance runs.
// For IndependentAcceptance, it strictly enforces --noconftest, -o addopts="", pinned
// plugins, protected config/import paths, rejection of unauthorized autoload environment
// variables (PYTEST_ADDOPTS, PYTEST_PLUGINS, PYTHONSTARTUP, PYTHONPATH, PYTHONOPTIMIZE),
// and rejection of candidate conftest.py / sitecustomize.py / usercustomize.py / *.pth shims.
// Report parsing uses receipt.DecodeStrictJSON for exact-case, duplicate-key-free decoding.
package pytest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"path"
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
	// DefaultMaxBytes bounds pytest JSON report reads when ParseOptions.MaxBytes <= 0.
	DefaultMaxBytes = 32 * 1024 * 1024

	maxDiagnosticBytes = 512
)

var independentBlockedEnvVars = map[string]bool{
	"PYTEST_ADDOPTS": true,
	"PYTEST_PLUGINS": true,
	"PYTHONSTARTUP":  true,
	"PYTHONPATH":     true,
	"PYTHONOPTIMIZE": true,
	"PYTHONUSERBASE": true,
	"PYTHONHOME":     true,
	"VIRTUAL_ENV":    true,
}

var projectBlockedEnvVars = map[string]bool{
	"PYTHONSTARTUP":  true,
	"PYTHONOPTIMIZE": true,
}

var prohibitedCandidateShims = map[string]bool{
	"conftest.py":      true,
	"sitecustomize.py": true,
	"usercustomize.py": true,
}

var autoDiscoveredConfigFiles = map[string]bool{
	"pytest.ini":     true,
	".pytest.ini":    true,
	"pyproject.toml": true,
	"setup.cfg":      true,
	"tox.ini":        true,
}

var allowedIndependentSingleFlags = map[string]bool{
	"-v":               true,
	"--verbose":        true,
	"-q":               true,
	"--quiet":          true,
	"-s":               true,
	"--no-header":      true,
	"--no-summary":     true,
	"--strict-markers": true,
	"--strict-config":  true,
	"--json-report":    true,
	"--capture=no":     true,
	"--capture=sys":    true,
	"--capture=fd":     true,
	"--tb=short":       true,
	"--tb=long":        true,
	"--tb=line":        true,
	"--tb=no":          true,
	"--tb=native":      true,
	"--tb=auto":        true,
}

// PytestConfig configures invocation validation for project-fixture vs independent acceptance runs.
type PytestConfig struct {
	IndependentAcceptance  bool
	AllowedPlugins         []string
	ProtectedConfigPath    string
	RequireProtectedConfig bool
	ProtectedImportPaths   []string
	Env                    map[string]string
	CandidateFiles         []string
}

// ParseOptions configures strict pytest JSON report parsing.
type ParseOptions struct {
	Platform             string
	Purpose              string
	IndependentObserver  bool
	MaxBytes             int
	ExpectedCases        []string
	PreDeclaredPlatforms map[string]oath.PlatformRule
	ClaimMappings        map[string][]string
}

// ParseResult holds exact per-nodeid outcomes from a pytest JSON report.
type ParseResult struct {
	ObservedCases   []oath.ObservedCase
	CaseClaimLinks  []oath.CaseClaimLink
	MissingCases    []string
	UnmappedClaims  []string
	DuplicateCases  []string
	SkippedCases    []string
	XFailedCases    []string
	XPassedCases    []string
	ErrorCases      []string
	ZeroCaseSuite   bool
	StreamValid     bool
	StreamError     string
	Truncated       bool
}

// Adapter implements strict pytest invocation validation and JSON report parsing.
type Adapter struct{}

// NewAdapter returns a new pytest Adapter.
func NewAdapter() *Adapter {
	return &Adapter{}
}

// IsCasePlatformExempt reports whether caseID is explicitly pre-declared inapplicable
// for targetPlatform via rules. Never infers applicability from skip message text (R21).
func IsCasePlatformExempt(caseID, targetPlatform string, rules map[string]oath.PlatformRule) bool {
	if targetPlatform == "" || len(rules) == 0 {
		return false
	}
	if rule, ok := rules[caseID]; ok {
		return !rule.AppliesTo(targetPlatform)
	}
	return false
}

// ValidateInvocation validates pytest CLI arguments, environment, plugins, config paths,
// and candidate shim files according to cfg (R23).
func ValidateInvocation(args []string, cfg PytestConfig) error {
	allowedPlugins := make(map[string]bool, len(cfg.AllowedPlugins))
	for _, p := range cfg.AllowedPlugins {
		if p != "" {
			allowedPlugins[p] = true
		}
	}
	protectedImports := make(map[string]bool, len(cfg.ProtectedImportPaths))
	for _, p := range cfg.ProtectedImportPaths {
		if p != "" {
			protectedImports[filepath.Clean(p)] = true
		}
	}

	// Audit environment variables.
	sawDisablePluginAutoload := false
	seenEnvUpper := make(map[string]string, len(cfg.Env))
	for k, v := range cfg.Env {
		upper := strings.ToUpper(k)
		if prev, dup := seenEnvUpper[upper]; dup {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("case-colliding environment variables %q and %q", prev, k),
				false,
				nil,
			)
		}
		seenEnvUpper[upper] = k
		if cfg.IndependentAcceptance {
			if independentBlockedEnvVars[upper] || runner.IsBlockedEnvVar(k) {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonProhibitedControlMutation,
					fmt.Sprintf("unauthorized autoload environment variable %q forbidden in independent acceptance run", k),
					false,
					nil,
				)
			}
			if upper == "PYTEST_DISABLE_PLUGIN_AUTOLOAD" {
				if strings.TrimSpace(v) != "1" {
					return oath.NewGateError(
						oath.StatusPolicyViolation,
						oath.ReasonProhibitedControlMutation,
						fmt.Sprintf("PYTEST_DISABLE_PLUGIN_AUTOLOAD=%q forbidden; must be \"1\"", v),
						false,
						nil,
					)
				}
				sawDisablePluginAutoload = true
			}
		} else {
			if projectBlockedEnvVars[upper] {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonProhibitedControlMutation,
					fmt.Sprintf("unauthorized environment variable %q forbidden in pytest run", k),
					false,
					nil,
				)
			}
			if upper == "PYTEST_PLUGINS" && strings.TrimSpace(v) != "" {
				for _, pl := range strings.Split(v, ",") {
					pl = strings.TrimSpace(pl)
					if pl != "" && !allowedPlugins[pl] {
						return oath.NewGateError(
							oath.StatusPolicyViolation,
							oath.ReasonProhibitedControlMutation,
							fmt.Sprintf("unauthorized PYTEST_PLUGINS entry %q", pl),
							false,
							nil,
						)
					}
				}
			}
		}
	}
	if cfg.IndependentAcceptance && !sawDisablePluginAutoload {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonProhibitedControlMutation,
			`independent acceptance pytest invocation requires env PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"`,
			false,
			nil,
		)
	}

	// Reject candidate-supplied auto-discovered shims for independent acceptance runs (normalizing \ to /).
	var autoDiscoveredConfigs []string
	if cfg.IndependentAcceptance {
		for _, f := range cfg.CandidateFiles {
			norm := strings.ReplaceAll(f, "\\", "/")
			base := strings.ToLower(path.Base(norm))
			if prohibitedCandidateShims[base] || strings.HasSuffix(base, ".pth") {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonProhibitedControlMutation,
					fmt.Sprintf("candidate auto-discovered shim %q forbidden in independent acceptance run", f),
					false,
					nil,
				)
			}
			if autoDiscoveredConfigFiles[base] {
				autoDiscoveredConfigs = append(autoDiscoveredConfigs, f)
			}
		}
	}

	var (
		sawNoConftest      bool
		sawEmptyAddopts    bool
		sawProtectedConfig bool
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}

		switch {
		case arg == "--noconftest":
			sawNoConftest = true

		case arg == "-o" || arg == "--override-ini":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("missing value for %s", arg), false, nil)
			}
			i++
			empty, err := inspectOverrideIni(args[i], cfg.IndependentAcceptance)
			if err != nil {
				return err
			}
			if empty {
				sawEmptyAddopts = true
			}
		case strings.HasPrefix(arg, "-o="):
			empty, err := inspectOverrideIni(strings.TrimPrefix(arg, "-o="), cfg.IndependentAcceptance)
			if err != nil {
				return err
			}
			if empty {
				sawEmptyAddopts = true
			}
		case strings.HasPrefix(arg, "--override-ini="):
			empty, err := inspectOverrideIni(strings.TrimPrefix(arg, "--override-ini="), cfg.IndependentAcceptance)
			if err != nil {
				return err
			}
			if empty {
				sawEmptyAddopts = true
			}
		case strings.HasPrefix(arg, "-o") && len(arg) > 2:
			empty, err := inspectOverrideIni(strings.TrimPrefix(arg, "-o"), cfg.IndependentAcceptance)
			if err != nil {
				return err
			}
			if empty {
				sawEmptyAddopts = true
			}

		case arg == "-p" || arg == "--plugin":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("missing value for %s", arg), false, nil)
			}
			i++
			if err := checkPlugin(args[i], allowedPlugins, cfg.IndependentAcceptance); err != nil {
				return err
			}
		case strings.HasPrefix(arg, "--plugin="):
			if err := checkPlugin(strings.TrimPrefix(arg, "--plugin="), allowedPlugins, cfg.IndependentAcceptance); err != nil {
				return err
			}
		case strings.HasPrefix(arg, "-p") && len(arg) > 2:
			if err := checkPlugin(strings.TrimPrefix(arg, "-p"), allowedPlugins, cfg.IndependentAcceptance); err != nil {
				return err
			}

		case arg == "-c" || arg == "--config-file":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("missing value for %s", arg), false, nil)
			}
			i++
			if cfg.IndependentAcceptance {
				if err := checkProtectedConfig(args[i], cfg.ProtectedConfigPath); err != nil {
					return err
				}
				sawProtectedConfig = true
			}
		case strings.HasPrefix(arg, "--config-file="):
			if cfg.IndependentAcceptance {
				if err := checkProtectedConfig(strings.TrimPrefix(arg, "--config-file="), cfg.ProtectedConfigPath); err != nil {
					return err
				}
				sawProtectedConfig = true
			}
		case strings.HasPrefix(arg, "-c") && len(arg) > 2:
			if cfg.IndependentAcceptance {
				if err := checkProtectedConfig(strings.TrimPrefix(arg, "-c"), cfg.ProtectedConfigPath); err != nil {
					return err
				}
				sawProtectedConfig = true
			}

		case arg == "--rootdir":
			if i+1 >= len(args) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing value for --rootdir", false, nil)
			}
			i++
			if cfg.IndependentAcceptance && len(protectedImports) > 0 {
				if !protectedImports[filepath.Clean(args[i])] {
					return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("--rootdir %q outside protected import paths", args[i]), false, nil)
				}
			}
		case strings.HasPrefix(arg, "--rootdir="):
			val := strings.TrimPrefix(arg, "--rootdir=")
			if cfg.IndependentAcceptance && len(protectedImports) > 0 {
				if !protectedImports[filepath.Clean(val)] {
					return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("--rootdir %q outside protected import paths", val), false, nil)
				}
			}

		case cfg.IndependentAcceptance && strings.HasPrefix(arg, "-"):
			if allowedIndependentSingleFlags[arg] || strings.HasPrefix(arg, "--json-report-file=") {
				continue
			}
			if arg == "--json-report-file" {
				if i+1 >= len(args) {
					return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "missing value for --json-report-file", false, nil)
				}
				i++
				continue
			}
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonProhibitedControlMutation,
				fmt.Sprintf("disallowed or combined pytest flag %q in independent acceptance run", arg),
				false,
				nil,
			)
		}
	}

	if cfg.IndependentAcceptance {
		if !sawNoConftest {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"independent acceptance pytest invocation must specify --noconftest",
				false,
				nil,
			)
		}
		if !sawEmptyAddopts {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				`independent acceptance pytest invocation must specify -o addopts=""`,
				false,
				nil,
			)
		}
		if cfg.RequireProtectedConfig && !sawProtectedConfig {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonControlChangeUnapproved,
				"independent acceptance pytest invocation missing required protected -c/--config-file",
				false,
				nil,
			)
		}
		if !sawProtectedConfig && len(autoDiscoveredConfigs) > 0 {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonProhibitedControlMutation,
				fmt.Sprintf("candidate auto-discovered config file %q forbidden when -c/--config-file is omitted in independent acceptance run", autoDiscoveredConfigs[0]),
				false,
				nil,
			)
		}
	}
	return nil
}

func inspectOverrideIni(kv string, independent bool) (isEmptyAddopts bool, err error) {
	k, v, ok := strings.Cut(kv, "=")
	if !ok {
		if independent {
			return false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid -o override %q", kv), false, nil)
		}
		return false, nil
	}
	key := strings.ToLower(strings.TrimSpace(k))
	val := stripMatchingQuotes(strings.TrimSpace(v))
	if key == "addopts" {
		if val == "" {
			return true, nil
		}
		if independent {
			return false, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonProhibitedControlMutation,
				fmt.Sprintf("non-empty -o addopts=%q forbidden in independent acceptance run", val),
				false,
				nil,
			)
		}
		return false, nil
	}
	if independent {
		return false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonProhibitedControlMutation,
			fmt.Sprintf("disallowed -o/--override-ini key %q in independent acceptance run; only addopts=\"\" is allowed", key),
			false,
			nil,
		)
	}
	return false, nil
}

func stripMatchingQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func checkPlugin(plugin string, allowed map[string]bool, independent bool) error {
	p := strings.TrimSpace(plugin)
	if p == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "empty -p plugin name", false, nil)
	}
	// Disabling plugins via -p no:<name> is always permitted.
	if strings.HasPrefix(p, "no:") {
		return nil
	}
	if independent && !allowed[p] {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonProhibitedControlMutation,
			fmt.Sprintf("unapproved pytest plugin %q forbidden in independent acceptance run", p),
			false,
			nil,
		)
	}
	if !independent && len(allowed) > 0 && !allowed[p] {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonProhibitedControlMutation,
			fmt.Sprintf("unapproved pytest plugin %q", p),
			false,
			nil,
		)
	}
	return nil
}

func checkProtectedConfig(actual, expected string) error {
	if strings.TrimSpace(expected) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("unexpected pytest config %q; no protected config configured", actual), false, nil)
	}
	if filepath.Clean(actual) != filepath.Clean(expected) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation, fmt.Sprintf("pytest config %q does not match protected config %q", actual, expected), false, nil)
	}
	return nil
}

// ParseReport strictly parses a structured pytest JSON report using receipt.DecodeStrictJSON.
func ParseReport(r io.Reader, opts ParseOptions) (*ParseResult, error) {
	return NewAdapter().ParseReport(r, opts)
}

type pytestReport struct {
	Created     *float64        `json:"created,omitempty"`
	Duration    *float64        `json:"duration,omitempty"`
	ExitCode    *int            `json:"exitcode,omitempty"`
	Root        string          `json:"root,omitempty"`
	Environment json.RawMessage `json:"environment,omitempty"`
	Summary     *pytestSummary  `json:"summary,omitempty"`
	Tests       []pytestTest    `json:"tests"`
}

type pytestSummary struct {
	Passed    int `json:"passed,omitempty"`
	Failed    int `json:"failed,omitempty"`
	Skipped   int `json:"skipped,omitempty"`
	XFailed   int `json:"xfailed,omitempty"`
	XPassed   int `json:"xpassed,omitempty"`
	Error     int `json:"error,omitempty"`
	Total     int `json:"total,omitempty"`
	Collected int `json:"collected,omitempty"`
}

type pytestTest struct {
	NodeID   string       `json:"nodeid"`
	LineNo   *int         `json:"lineno,omitempty"`
	Outcome  string       `json:"outcome"`
	Keywords []string     `json:"keywords,omitempty"`
	Setup    *pytestPhase `json:"setup,omitempty"`
	Call     *pytestPhase `json:"call,omitempty"`
	Teardown *pytestPhase `json:"teardown,omitempty"`
}

type pytestPhase struct {
	Duration float64         `json:"duration,omitempty"`
	Outcome  string          `json:"outcome"`
	LongRepr json.RawMessage `json:"longrepr,omitempty"`
	Crash    json.RawMessage `json:"crash,omitempty"`
	Stdout   string          `json:"stdout,omitempty"`
	Stderr   string          `json:"stderr,omitempty"`
	WasXFail string          `json:"wasxfail,omitempty"`
}

// ParseReport reads and strictly decodes a structured pytest JSON report.
func (a *Adapter) ParseReport(r io.Reader, opts ParseOptions) (*ParseResult, error) {
	res := &ParseResult{
		StreamValid: false,
	}
	if r == nil {
		res.StreamError = "nil pytest report reader"
		res.ZeroCaseSuite = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	raw, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		res.StreamError = fmt.Sprintf("read pytest report: %v", err)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, res.StreamError, false, err)
	}
	if len(raw) > maxBytes {
		res.Truncated = true
		res.StreamError = fmt.Sprintf("pytest report exceeds max allowed size of %d bytes", maxBytes)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonStreamTruncated, res.StreamError, false, nil)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		res.StreamError = "empty pytest JSON report"
		res.ZeroCaseSuite = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonZeroTestSuite, res.StreamError, false, nil)
	}

	var report pytestReport
	if err := receipt.DecodeStrictJSON(raw, &report); err != nil {
		res.StreamError = err.Error()
		return res, err
	}

	res.StreamValid = true
	if err := finalizeReport(res, &report, opts); err != nil {
		res.StreamValid = false
		res.StreamError = err.Error()
		return res, err
	}
	return res, nil
}

func finalizeReport(res *ParseResult, report *pytestReport, opts ParseOptions) error {
	seenCount := make(map[string]int, len(report.Tests))
	observedByID := make(map[string]oath.ObservedCase, len(report.Tests))

	dupSet := make(map[string]bool)
	skippedSet := make(map[string]bool)
	xfailedSet := make(map[string]bool)
	xpassedSet := make(map[string]bool)
	errorSet := make(map[string]bool)

	var (
		cntFail    int
		cntSkip    int
		cntXFail   int
		cntXPass   int
		cntError   int
	)

	for i, tc := range report.Tests {
		nodeID := strings.TrimSpace(tc.NodeID)
		if nodeID == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("tests[%d] missing required non-empty nodeid", i), false, nil)
		}

		status, isErr, diag, durSec := classifyPytestTest(tc)
		if isErr {
			errorSet[nodeID] = true
			cntError++
		}
		switch status {
		case oath.CaseFail:
			if !isErr {
				cntFail++
			}
		case oath.CaseSkip:
			skippedSet[nodeID] = true
			cntSkip++
		case oath.CaseXFail:
			xfailedSet[nodeID] = true
			cntXFail++
		case oath.CaseXPass:
			xpassedSet[nodeID] = true
			cntXPass++
		}

		seenCount[nodeID]++
		count := seenCount[nodeID]
		eventID := computeEventID(nodeID, status, i+1)

		if count > 1 {
			dupSet[nodeID] = true
			prev := observedByID[nodeID]
			prev.Status = oath.CaseDuplicate
			prev.TerminalCount = oath.Counter(count)
			prev.EventID = eventID
			if diag != "" {
				prev.Diagnostic = diag
			}
			observedByID[nodeID] = prev
			continue
		}

		pkg, leaf := splitNodeID(nodeID)
		obs := oath.ObservedCase{
			ID:            nodeID,
			Package:       pkg,
			Test:          nodeID,
			Leaf:          leaf,
			Purpose:       opts.Purpose,
			Status:        status,
			DurationMS:    oath.Counter(math.Round(durSec * 1000)),
			TerminalCount: 1,
			Platform:      opts.Platform,
			Independent:   opts.IndependentObserver,
			EventID:       eventID,
			Diagnostic:    sanitizeDiagnostic(diag),
		}
		observedByID[nodeID] = obs
	}

	res.ZeroCaseSuite = len(report.Tests) == 0

	// Check non-zero exit code conflict (P1-08).
	if report.ExitCode != nil && *report.ExitCode != 0 && cntFail == 0 && cntError == 0 && cntXPass == 0 {
		return oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonIncompleteExecution,
			fmt.Sprintf("pytest report exited with non-zero exitcode=%d while no tests reported failure/error", *report.ExitCode),
			false,
			nil,
		)
	}

	// Check summary consistency if summary was provided.
	if report.Summary != nil {
		s := report.Summary
		if s.Total > 0 && s.Total != len(report.Tests) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("pytest summary.total=%d does not match len(tests)=%d", s.Total, len(report.Tests)), false, nil)
		}
		if s.Collected > 0 && len(report.Tests) == 0 {
			res.ZeroCaseSuite = true
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonZeroTestSuite, fmt.Sprintf("pytest summary.collected=%d but tests[] is empty", s.Collected), false, nil)
		}
		if s.Collected > 0 && s.Collected != len(report.Tests) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonIncompleteExecution, fmt.Sprintf("pytest summary.collected=%d does not match len(tests)=%d", s.Collected, len(report.Tests)), false, nil)
		}
		if s.Failed > cntFail {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("pytest summary.failed=%d inconsistent with tests[]", s.Failed), false, nil)
		}
		if s.Error > cntError {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("pytest summary.error=%d inconsistent with tests[]", s.Error), false, nil)
		}
		if s.XFailed > cntXFail {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("pytest summary.xfailed=%d inconsistent with tests[]", s.XFailed), false, nil)
		}
		if s.XPassed > cntXPass {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("pytest summary.xpassed=%d inconsistent with tests[]", s.XPassed), false, nil)
		}
		if s.Skipped > cntSkip {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("pytest summary.skipped=%d inconsistent with tests[]", s.Skipped), false, nil)
		}
	}

	res.DuplicateCases = sortedKeys(dupSet)
	res.SkippedCases = sortedKeys(skippedSet)
	res.XFailedCases = sortedKeys(xfailedSet)
	res.XPassedCases = sortedKeys(xpassedSet)
	res.ErrorCases = sortedKeys(errorSet)

	// Reconcile ExpectedCases respecting pre-declared PlatformRule only.
	missingSet := make(map[string]bool)
	for _, exp := range opts.ExpectedCases {
		if _, ok := observedByID[exp]; ok {
			continue
		}
		if IsCasePlatformExempt(exp, opts.Platform, opts.PreDeclaredPlatforms) {
			continue
		}
		missingSet[exp] = true
	}
	res.MissingCases = sortedKeys(missingSet)

	res.ObservedCases = make([]oath.ObservedCase, 0, len(observedByID))
	for _, obs := range observedByID {
		res.ObservedCases = append(res.ObservedCases, obs)
	}
	sort.Slice(res.ObservedCases, func(i, j int) bool {
		return res.ObservedCases[i].ID < res.ObservedCases[j].ID
	})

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
	return nil
}

// classifyPytestTest evaluates top-level outcome AND setup/call/teardown phases.
// Teardown or setup failure/error ALWAYS overrides a call pass (R23).
func classifyPytestTest(tc pytestTest) (status oath.CaseOutcomeStatus, isErr bool, diag string, durationSec float64) {
	var diagBuf strings.Builder
	if tc.Setup != nil && tc.Setup.Duration > 0 {
		durationSec += tc.Setup.Duration
	}
	if tc.Call != nil && tc.Call.Duration > 0 {
		durationSec += tc.Call.Duration
	}
	if tc.Teardown != nil && tc.Teardown.Duration > 0 {
		durationSec += tc.Teardown.Duration
	}

	topOutcome := strings.ToLower(strings.TrimSpace(tc.Outcome))
	if topOutcome == "error" {
		isErr = true
	}

	// Inspect every lifecycle phase: setup, call, teardown.
	type namedPhase struct {
		name string
		p    *pytestPhase
	}
	phases := []namedPhase{
		{"setup", tc.Setup},
		{"call", tc.Call},
		{"teardown", tc.Teardown},
	}

	var (
		phaseFail       bool
		phaseError      bool
		phaseFailName   string
		phaseXFail      bool
		phaseXPass      bool
		phaseSkip       bool
		phaseIncomplete bool
	)

	for _, np := range phases {
		if np.p == nil {
			continue
		}
		po := strings.ToLower(strings.TrimSpace(np.p.Outcome))
		if np.p.Stderr != "" {
			appendBounded(&diagBuf, np.p.Stderr, maxDiagnosticBytes)
		} else if np.p.Stdout != "" {
			appendBounded(&diagBuf, np.p.Stdout, maxDiagnosticBytes)
		}
		switch po {
		case "passed":
			if strings.TrimSpace(np.p.WasXFail) != "" {
				phaseXPass = true
				appendBounded(&diagBuf, np.name+" xpassed: "+np.p.WasXFail, maxDiagnosticBytes)
			}
		case "failed":
			phaseFail = true
			if phaseFailName == "" {
				phaseFailName = np.name
			}
			appendBounded(&diagBuf, np.name+" failed", maxDiagnosticBytes)
		case "error":
			phaseError = true
			isErr = true
			if phaseFailName == "" {
				phaseFailName = np.name
			}
			appendBounded(&diagBuf, np.name+" error", maxDiagnosticBytes)
		case "skipped":
			if strings.TrimSpace(np.p.WasXFail) != "" {
				phaseXFail = true
				appendBounded(&diagBuf, np.name+" xfailed: "+np.p.WasXFail, maxDiagnosticBytes)
			} else {
				phaseSkip = true
				appendBounded(&diagBuf, np.name+" skipped", maxDiagnosticBytes)
			}
		case "xfailed":
			phaseXFail = true
		case "xpassed":
			phaseXPass = true
		default:
			phaseIncomplete = true
			appendBounded(&diagBuf, np.name+" unknown outcome: "+po, maxDiagnosticBytes)
		}
	}

	// Precedence: error/fail (including teardown/setup failure!) > xpass > xfail > skip > incomplete > top-level outcome.
	if phaseError || phaseFail {
		return oath.CaseFail, isErr, diagBuf.String(), durationSec
	}
	if topOutcome == "error" {
		return oath.CaseFail, true, diagBuf.String(), durationSec
	}
	if topOutcome == "failed" {
		return oath.CaseFail, false, diagBuf.String(), durationSec
	}
	if phaseXPass || topOutcome == "xpassed" {
		return oath.CaseXPass, false, diagBuf.String(), durationSec
	}
	if phaseXFail || topOutcome == "xfailed" {
		return oath.CaseXFail, false, diagBuf.String(), durationSec
	}
	if phaseSkip || topOutcome == "skipped" {
		return oath.CaseSkip, false, diagBuf.String(), durationSec
	}
	if phaseIncomplete {
		return oath.CaseIncomplete, false, diagBuf.String(), durationSec
	}
	if tc.Setup != nil && tc.Call == nil && topOutcome == "passed" {
		appendBounded(&diagBuf, "setup passed without call phase", maxDiagnosticBytes)
		return oath.CaseIncomplete, false, diagBuf.String(), durationSec
	}
	if topOutcome == "passed" {
		return oath.CasePass, false, diagBuf.String(), durationSec
	}
	return oath.CaseIncomplete, false, "unknown pytest outcome: " + topOutcome, durationSec
}

func splitNodeID(nodeID string) (pkg, leaf string) {
	if idx := strings.Index(nodeID, "::"); idx >= 0 {
		return nodeID[:idx], nodeID[idx+2:]
	}
	return "", nodeID
}

func computeEventID(nodeID string, status oath.CaseOutcomeStatus, seq int) string {
	h := sha256.New()
	h.Write([]byte("pytest"))
	h.Write([]byte{0})
	h.Write([]byte(nodeID))
	h.Write([]byte{0})
	h.Write([]byte(status))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(seq)))
	return "evt-" + hex.EncodeToString(h.Sum(nil))[:24]
}

func appendBounded(sb *strings.Builder, s string, limit int) {
	if sb.Len() >= limit {
		return
	}
	if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "; ") {
		if sb.Len()+2 <= limit {
			sb.WriteString("; ")
		}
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
