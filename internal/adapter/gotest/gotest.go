package gotest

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
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/Code000-211/oath/pkg/oath"
)

const maxDiagnosticBytes = 512

// Adapter implements oath.GoTestAdapter using a strict streaming parser for `go test -json`.
type Adapter struct{}

// NewAdapter returns a new GoTestAdapter instance.
func NewAdapter() *Adapter {
	return &Adapter{}
}

var _ oath.GoTestAdapter = (*Adapter)(nil)

// IsCasePlatformExempt reports whether caseID is explicitly pre-declared inapplicable
// for targetPlatform via rules. Never infers applicability from t.Skip() output text (R21).
func IsCasePlatformExempt(caseID, targetPlatform string, rules map[string]oath.PlatformRule) bool {
	if targetPlatform == "" || len(rules) == 0 {
		return false
	}
	if rule, ok := rules[caseID]; ok {
		return !rule.AppliesTo(targetPlatform)
	}
	return false
}

type rawTestEvent struct {
	Time        *time.Time `json:"Time,omitempty"`
	Action      string     `json:"Action"`
	Package     string     `json:"Package,omitempty"`
	ImportPath  string     `json:"ImportPath,omitempty"`
	Test        string     `json:"Test,omitempty"`
	Elapsed     *float64   `json:"Elapsed,omitempty"`
	Output      string     `json:"Output,omitempty"`
	FailedBuild string     `json:"FailedBuild,omitempty"`
}

type testKey struct {
	pkg  string
	test string
}

type testState struct {
	pkg           string
	test          string
	started       bool
	terminalCount int
	firstTerminal oath.CaseOutcomeStatus
	status        oath.CaseOutcomeStatus
	elapsedSec    float64
	eventID       string
	firstEventID  string
	outputBuf     strings.Builder
}

type pkgState struct {
	pkg            string
	started        bool
	terminalSeen   bool
	terminalAct    string
	sawNoTests     bool
	sawNoTestFiles bool
	sawBuildFail   bool
	failedBuild    string
}

func (a *Adapter) ParseStream(r io.Reader, opts oath.GoTestParseOptions) (*oath.GoTestParseResult, error) {
	res := &oath.GoTestParseResult{
		StreamValid: true,
	}
	if r == nil {
		res.StreamValid = false
		res.StreamError = "nil stream reader"
		res.ZeroCaseSuite = true
		return res, errors.New(res.StreamError)
	}

	br := bufio.NewReaderSize(r, 64*1024)
	tests := make(map[testKey]*testState)
	pkgs := make(map[string]*pkgState)
	buildFailedSet := make(map[string]bool)
	activeByPkg := make(map[string]map[string]bool)
	isParent := make(map[testKey]bool)

	getPkg := func(name string) *pkgState {
		ps, ok := pkgs[name]
		if !ok {
			ps = &pkgState{pkg: name}
			pkgs[name] = ps
		}
		return ps
	}
	getTest := func(pkg, test string) *testState {
		k := testKey{pkg: pkg, test: test}
		ts, ok := tests[k]
		if !ok {
			ts = &testState{pkg: pkg, test: test}
			tests[k] = ts
		}
		return ts
	}

	lineNum := 0
	nonEmptyLines := 0
	for {
		rawLine, err := br.ReadBytes('\n')
		lineNum++
		if len(rawLine) > 0 {
			trimmed := bytes.TrimSpace(rawLine)
			if len(trimmed) > 0 {
				nonEmptyLines++
				ev, parseErr := decodeStrictEvent(trimmed)
				if parseErr != nil {
					res.StreamValid = false
					res.StreamError = fmt.Sprintf("line %d: %v", lineNum, parseErr)
					return finalizePartialError(res, tests, pkgs, buildFailedSet, isParent, opts, errors.New(res.StreamError))
				}

				// Handle build-level events (Go 1.24+ emits ImportPath on build-output / build-fail).
				pkgName := ev.Package
				if pkgName == "" {
					pkgName = ev.ImportPath
				}
				if ev.FailedBuild != "" {
					buildFailedSet[ev.FailedBuild] = true
					if pkgName != "" {
						ps := getPkg(pkgName)
						ps.sawBuildFail = true
						ps.failedBuild = ev.FailedBuild
						buildFailedSet[pkgName] = true
					}
				}

				switch ev.Action {
				case "build-output":
					// Non-fatal compiler/linker warnings emit build-output even when build succeeds (P1-04).
					// Only mark build failure on "build-fail" or non-empty ev.FailedBuild.
					if pkgName != "" {
						getPkg(pkgName)
					}
				case "build-fail":
					if pkgName != "" {
						ps := getPkg(pkgName)
						ps.sawBuildFail = true
						buildFailedSet[pkgName] = true
					} else {
						buildFailedSet["<unknown>"] = true
					}
				case "start":
					if pkgName != "" {
						ps := getPkg(pkgName)
						ps.started = true
					}
				case "run":
					if pkgName != "" {
						getPkg(pkgName)
					}
					if ev.Test != "" {
						ts := getTest(pkgName, ev.Test)
						ts.started = true
						active := activeByPkg[pkgName]
						if active == nil {
							active = make(map[string]bool)
							activeByPkg[pkgName] = active
						}
						// Mark ancestor A as parent of B ONLY if B's "run" occurs strictly while
						// A is active (after A's "run" and before A's terminal event) and
						// strings.HasPrefix(B, A+"/") (P1-05).
						for i := 0; i < len(ev.Test); i++ {
							if ev.Test[i] == '/' {
								ancestor := ev.Test[:i]
								if active[ancestor] {
									isParent[testKey{pkg: pkgName, test: ancestor}] = true
								}
							}
						}
						if ts.terminalCount == 0 {
							active[ev.Test] = true
						}
					}
				case "output":
					if ev.Test != "" {
						ts := getTest(pkgName, ev.Test)
						appendBounded(&ts.outputBuf, ev.Output, maxDiagnosticBytes)
					} else if pkgName != "" {
						ps := getPkg(pkgName)
						if ev.Output == "?   \t"+pkgName+"\t[no test files]\n" {
							ps.sawNoTestFiles = true
							ps.sawNoTests = true
						} else if strings.Contains(ev.Output, "[no test files]") || strings.Contains(ev.Output, "testing: warning: no tests to run") {
							ps.sawNoTests = true
						}
					}
				case "pass", "fail", "skip":
					if ev.Test == "" {
						if pkgName != "" {
							ps := getPkg(pkgName)
							ps.terminalSeen = true
							ps.terminalAct = ev.Action
						}
					} else {
						ts := getTest(pkgName, ev.Test)
						if pkgName != "" {
							getPkg(pkgName)
						}
						if active := activeByPkg[pkgName]; active != nil {
							delete(active, ev.Test)
						}
						eventID := computeEventID(pkgName, ev.Test, ev.Action, trimmed)
						status := actionToCaseStatus(ev.Action)
						ts.terminalCount++
						if ts.terminalCount == 1 {
							ts.firstTerminal = status
							ts.status = status
							ts.firstEventID = eventID
							ts.eventID = eventID
							if ev.Elapsed != nil && !math.IsNaN(*ev.Elapsed) && !math.IsInf(*ev.Elapsed, 0) && *ev.Elapsed >= 0 {
								ts.elapsedSec = *ev.Elapsed
							}
						} else {
							ts.status = oath.CaseDuplicate
							ts.eventID = eventID
						}
					}
				case "pause", "cont", "bench":
					// Recognized non-terminal actions.
					if pkgName != "" {
						getPkg(pkgName)
					}
				default:
					res.StreamValid = false
					res.StreamError = fmt.Sprintf("line %d: unknown action %q", lineNum, ev.Action)
					return finalizePartialError(res, tests, pkgs, buildFailedSet, isParent, opts, errors.New(res.StreamError))
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			res.StreamValid = false
			res.StreamError = fmt.Sprintf("stream read error at line %d: %v", lineNum, err)
			return finalizePartialError(res, tests, pkgs, buildFailedSet, isParent, opts, err)
		}
	}

	if nonEmptyLines == 0 {
		res.StreamValid = false
		res.StreamError = "empty go test -json stream"
		res.ZeroCaseSuite = true
		return res, errors.New(res.StreamError)
	}

	finalizeResult(res, tests, pkgs, buildFailedSet, isParent, opts)
	return res, nil
}

func finalizePartialError(res *oath.GoTestParseResult, tests map[testKey]*testState, pkgs map[string]*pkgState, buildFailedSet map[string]bool, isParent map[testKey]bool, opts oath.GoTestParseOptions, err error) (*oath.GoTestParseResult, error) {
	finalizeResult(res, tests, pkgs, buildFailedSet, isParent, opts)
	return res, err
}

func finalizeResult(res *oath.GoTestParseResult, tests map[testKey]*testState, pkgs map[string]*pkgState, buildFailedSet map[string]bool, isParent map[testKey]bool, opts oath.GoTestParseOptions) {
	// Build sorted BuildFailedPkgs and emit CaseBuildFail markers.
	buildFailedPkgs := sortedKeys(buildFailedSet)
	res.BuildFailedPkgs = buildFailedPkgs

	// Track per-package test counts and incomplete children for EarlyExitPkgs detection.
	pkgTerminalTests := make(map[string]int)
	pkgIncompleteTests := make(map[string]bool)

	dupSet := make(map[string]bool)
	observedByID := make(map[string]oath.ObservedCase)
	totalTerminalTests := 0

	// Deterministic order over all test keys.
	allKeys := make([]testKey, 0, len(tests))
	for k := range tests {
		allKeys = append(allKeys, k)
	}
	sort.Slice(allKeys, func(i, j int) bool {
		if allKeys[i].pkg != allKeys[j].pkg {
			return allKeys[i].pkg < allKeys[j].pkg
		}
		return allKeys[i].test < allKeys[j].test
	})

	for _, k := range allKeys {
		ts := tests[k]
		if ts.terminalCount == 0 {
			// Started with `run` but never emitted pass/fail/skip -> incomplete.
			ts.status = oath.CaseIncomplete
			pkgIncompleteTests[k.pkg] = true
		} else {
			pkgTerminalTests[k.pkg]++
			totalTerminalTests++
		}

		caseID := formatCaseID(k.pkg, k.test)
		if ts.status == oath.CaseDuplicate {
			dupSet[caseID] = true
		}

		// Parent container tests that merely passed are omitted so leaf cases stand individually.
		// Parent tests with non-pass status (fail/skip/incomplete/duplicate) are ALWAYS emitted
		// so a parent failure, skip, incomplete run, or duplicate is never masked.
		if isParent[k] && ts.status == oath.CasePass {
			continue
		}

		obs := oath.ObservedCase{
			ID:            caseID,
			Package:       k.pkg,
			Test:          k.test,
			Leaf:          k.test,
			Purpose:       opts.Purpose,
			Status:        ts.status,
			DurationMS:    oath.Counter(math.Round(ts.elapsedSec * 1000)),
			TerminalCount: oath.Counter(ts.terminalCount),
			Platform:      opts.Platform,
			Independent:   opts.IndependentObserver,
			EventID:       ts.firstEventID,
			Diagnostic:    sanitizeDiagnostic(ts.outputBuf.String()),
		}
		if obs.EventID == "" {
			obs.EventID = ts.eventID
		}
		res.ObservedCases = append(res.ObservedCases, obs)
		observedByID[caseID] = obs
	}

	// Emit build-fail observations (distinct from leaf test cases).
	for _, pkg := range buildFailedPkgs {
		obs := oath.ObservedCase{
			ID:          pkg,
			Package:     pkg,
			Purpose:     opts.Purpose,
			Status:      oath.CaseBuildFail,
			Platform:    opts.Platform,
			Independent: opts.IndependentObserver,
			Diagnostic:  "build failed",
		}
		res.ObservedCases = append(res.ObservedCases, obs)
	}

	expectedPkgSet := make(map[string]bool, len(opts.ExpectedPackages))
	for _, ep := range opts.ExpectedPackages {
		if trimmed := strings.TrimSpace(ep); trimmed != "" {
			expectedPkgSet[trimmed] = true
		}
	}

	// Detect early-exit packages (R21).
	earlyExitSet := make(map[string]bool)
	for pkg, ps := range pkgs {
		if buildFailedSet[pkg] {
			continue
		}
		if pkgIncompleteTests[pkg] {
			earlyExitSet[pkg] = true
			continue
		}
		if ps.started && !ps.terminalSeen {
			earlyExitSet[pkg] = true
			continue
		}
		if ps.terminalSeen && ps.terminalAct == "fail" && pkgTerminalTests[pkg] == 0 {
			earlyExitSet[pkg] = true
			continue
		}
		// Package-level skip with zero terminal test cases must be flagged unless
		// explicitly pre-declared platform-exempt (P1-03) OR legitimately "[no test files]"
		// on a package NOT declared in ExpectedPackages (R2-P1-1 / P1-7).
		if ps.terminalSeen && ps.terminalAct == "skip" && pkgTerminalTests[pkg] == 0 {
			if ps.sawNoTestFiles && !expectedPkgSet[pkg] {
				continue
			}
			if !IsCasePlatformExempt(pkg, opts.Platform, opts.PreDeclaredPlatforms) {
				earlyExitSet[pkg] = true
				obs := oath.ObservedCase{
					ID:          pkg,
					Package:     pkg,
					Purpose:     opts.Purpose,
					Status:      oath.CaseSkip,
					Platform:    opts.Platform,
					Independent: opts.IndependentObserver,
					Diagnostic:  "package skipped with zero tests executed",
				}
				res.ObservedCases = append(res.ObservedCases, obs)
				observedByID[pkg] = obs
			}
			continue
		}
		// TestMain calling os.Exit(0) (even after printing bare "PASS\n") emits start + pass
		// with 0 tests and NO "[no test files]" or "testing: warning: no tests to run" (P1-03).
		if ps.terminalSeen && ps.terminalAct == "pass" && pkgTerminalTests[pkg] == 0 && !ps.sawNoTests {
			earlyExitSet[pkg] = true
			continue
		}
	}
	// Any expected package that was absent or never reached a terminal state is an early exit / omission.
	for _, expPkg := range opts.ExpectedPackages {
		ps, ok := pkgs[expPkg]
		if !ok {
			if !buildFailedSet[expPkg] {
				earlyExitSet[expPkg] = true
			}
			continue
		}
		if !buildFailedSet[expPkg] && !ps.terminalSeen {
			earlyExitSet[expPkg] = true
		}
	}
	res.EarlyExitPkgs = sortedKeys(earlyExitSet)
	res.DuplicateCases = sortedKeys(dupSet)

	// Zero-case suite when zero test cases reached a terminal outcome.
	res.ZeroCaseSuite = totalTerminalTests == 0

	// Reconcile ExpectedCases against observed cases.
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

	// Reconcile ClaimMappings (caseID -> []claimID) (R32).
	if len(opts.ClaimMappings) > 0 {
		// Determine for each claim which cases are mapped to it.
		claimCases := make(map[string][]string)
		for caseID, claims := range opts.ClaimMappings {
			for _, claimID := range claims {
				if claimID == "" {
					continue
				}
				claimCases[claimID] = append(claimCases[claimID], caseID)
			}
		}

		// A claim is satisfied iff ALL mapped cases executed cleanly with a single terminal pass
		// under an independent observer (and had unambiguous EventID).
		claimSatisfied := make(map[string]bool, len(claimCases))
		unmappedSet := make(map[string]bool)

		for claimID, cids := range claimCases {
			sort.Strings(cids)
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

		// Emit one CaseClaimLink per unambiguously observed (caseID, claimID) pair.
		mappedCaseIDs := make([]string, 0, len(opts.ClaimMappings))
		for cid := range opts.ClaimMappings {
			mappedCaseIDs = append(mappedCaseIDs, cid)
		}
		sort.Strings(mappedCaseIDs)

		for _, cid := range mappedCaseIDs {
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

	// Ensure deterministic sort of ObservedCases.
	sort.Slice(res.ObservedCases, func(i, j int) bool {
		if res.ObservedCases[i].ID != res.ObservedCases[j].ID {
			return res.ObservedCases[i].ID < res.ObservedCases[j].ID
		}
		return res.ObservedCases[i].Status < res.ObservedCases[j].Status
	})
}

func decodeStrictEvent(line []byte) (*rawTestEvent, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON event: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("expected JSON object, got %v", tok)
	}

	seen := make(map[string]bool)
	var ev rawTestEvent
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid JSON key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected string key, got %v", keyTok)
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		seen[key] = true

		switch key {
		case "Time":
			var rawTime json.RawMessage
			if err := dec.Decode(&rawTime); err != nil {
				return nil, fmt.Errorf("invalid Time field: %w", err)
			}
			if !bytes.Equal(bytes.TrimSpace(rawTime), []byte("null")) {
				var t time.Time
				if err := json.Unmarshal(rawTime, &t); err != nil {
					return nil, fmt.Errorf("invalid Time timestamp: %w", err)
				}
				ev.Time = &t
			}
		case "Action":
			if err := dec.Decode(&ev.Action); err != nil {
				return nil, fmt.Errorf("invalid Action field: %w", err)
			}
		case "Package":
			if err := dec.Decode(&ev.Package); err != nil {
				return nil, fmt.Errorf("invalid Package field: %w", err)
			}
		case "ImportPath":
			if err := dec.Decode(&ev.ImportPath); err != nil {
				return nil, fmt.Errorf("invalid ImportPath field: %w", err)
			}
		case "Test":
			if err := dec.Decode(&ev.Test); err != nil {
				return nil, fmt.Errorf("invalid Test field: %w", err)
			}
		case "Elapsed":
			var rawElapsed json.RawMessage
			if err := dec.Decode(&rawElapsed); err != nil {
				return nil, fmt.Errorf("invalid Elapsed field: %w", err)
			}
			if !bytes.Equal(bytes.TrimSpace(rawElapsed), []byte("null")) {
				var f float64
				if err := json.Unmarshal(rawElapsed, &f); err != nil {
					return nil, fmt.Errorf("invalid Elapsed number: %w", err)
				}
				ev.Elapsed = &f
			}
		case "Output":
			if err := dec.Decode(&ev.Output); err != nil {
				return nil, fmt.Errorf("invalid Output field: %w", err)
			}
		case "FailedBuild":
			if err := dec.Decode(&ev.FailedBuild); err != nil {
				return nil, fmt.Errorf("invalid FailedBuild field: %w", err)
			}
		default:
			// Reject unknown malformed JSON values while remaining tolerant to future fields.
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, fmt.Errorf("invalid value for key %q: %w", key, err)
			}
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("truncated JSON object: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, fmt.Errorf("expected '}', got %v", endTok)
	}
	// Reject trailing garbage after JSON object.
	if extra, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing token %v (err=%v)", extra, err)
	}

	if ev.Action == "" {
		return nil, errors.New("missing or empty Action field")
	}
	return &ev, nil
}

func actionToCaseStatus(action string) oath.CaseOutcomeStatus {
	switch action {
	case "pass":
		return oath.CasePass
	case "fail":
		return oath.CaseFail
	case "skip":
		return oath.CaseSkip
	default:
		return oath.CaseIncomplete
	}
}

func formatCaseID(pkg, test string) string {
	if pkg == "" {
		return test
	}
	if test == "" {
		return pkg
	}
	return pkg + "/" + test
}

func computeEventID(pkg, test, action string, rawLine []byte) string {
	h := sha256.New()
	h.Write([]byte(pkg))
	h.Write([]byte{0})
	h.Write([]byte(test))
	h.Write([]byte{0})
	h.Write([]byte(action))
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
