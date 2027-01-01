// Package junit implements the pinned JUnit XML fallback adapter (docs/SPEC.md §4, R22).
//
// Only explicitly pinned dialects (DialectCTest, DialectGTest, DialectStandardV1) are accepted;
// unknown or empty dialects fail closed. DTD/XXE declarations are rejected, reads are bounded,
// and CTest disabled/notrun as well as GoogleTest status="notrun" result="suppressed" (even
// without a <skipped> child element) never count as pass.
package junit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// DefaultMaxBytes bounds JUnit XML input reads when ParseOptions.MaxBytes <= 0.
	DefaultMaxBytes = 16 * 1024 * 1024

	maxXMLDepth        = 64
	maxDiagnosticBytes = 512
)

// Dialect enumerates the strictly pinned JUnit XML dialects permitted by R22.
type Dialect string

const (
	// DialectCTest parses CTest-generated JUnit XML (status="disabled" / status="notrun").
	DialectCTest Dialect = "ctest"
	// DialectGTest parses GoogleTest-generated JUnit XML (status="notrun" result="suppressed").
	DialectGTest Dialect = "gtest"
	// DialectStandardV1 parses strict standard JUnit v1 XML.
	DialectStandardV1 Dialect = "standard-v1"
)

// Valid reports whether d is one of the explicitly pinned JUnit dialects.
func (d Dialect) Valid() bool {
	switch d {
	case DialectCTest, DialectGTest, DialectStandardV1:
		return true
	default:
		return false
	}
}

// ParseOptions configures pinned JUnit XML parsing and reconciliation.
type ParseOptions struct {
	Dialect              Dialect
	Platform             string
	Purpose              string
	IndependentObserver  bool
	MaxBytes             int
	ExpectedSuites       []string
	ExpectedCases        []string
	PreDeclaredPlatforms map[string]oath.PlatformRule
	ClaimMappings        map[string][]string
}

// ParseResult holds exact per-case outcomes from a pinned JUnit XML report.
type ParseResult struct {
	Dialect         Dialect
	ObservedCases   []oath.ObservedCase
	CaseClaimLinks  []oath.CaseClaimLink
	MissingCases    []string
	MissingSuites   []string
	UnmappedClaims  []string
	DuplicateCases  []string
	SuppressedCases []string
	DisabledCases   []string
	NotRunCases     []string
	ZeroCaseSuite   bool
	StreamValid     bool
	StreamError     string
	Truncated       bool
}

// Adapter implements pinned JUnit XML parsing with fail-closed dialect and XXE checks.
type Adapter struct{}

// NewAdapter returns a new JUnit XML Adapter instance.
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

// ParseXML parses a pinned JUnit XML report from r with strict fail-closed semantics.
func ParseXML(r io.Reader, opts ParseOptions) (*ParseResult, error) {
	return NewAdapter().ParseXML(r, opts)
}

type parsedRoot struct {
	hasTests    bool
	tests       int
	hasFails    bool
	fails       int
	hasErrs     bool
	errs        int
	hasDisabled bool
	disabled    int
	hasSkipped  bool
	skipped     int
	present     bool
}

type parsedSuite struct {
	name        string
	hasTests    bool
	tests       int
	hasFails    bool
	fails       int
	hasErrs     bool
	errs        int
	hasDisabled bool
	disabled    int
	hasSkipped  bool
	skipped     int
	cases       []parsedCase
}

type parsedCase struct {
	suite      string
	className  string
	name       string
	statusAttr string
	resultAttr string
	hasStatus  bool
	hasResult  bool
	timeSec    float64
	hasFailure bool
	hasError   bool
	hasSkipped bool
	diag       strings.Builder
	seq        int
}

// ParseXML reads, validates, and parses a pinned JUnit XML report from r.
func (a *Adapter) ParseXML(r io.Reader, opts ParseOptions) (*ParseResult, error) {
	res := &ParseResult{
		Dialect:     opts.Dialect,
		StreamValid: false,
	}

	if !opts.Dialect.Valid() {
		err := oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("unsupported or empty JUnit dialect %q; allowed: %q, %q, %q", opts.Dialect, DialectCTest, DialectGTest, DialectStandardV1),
			false,
			nil,
		)
		res.StreamError = err.Error()
		return res, err
	}

	if r == nil {
		res.StreamError = "nil XML reader"
		res.ZeroCaseSuite = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}

	raw, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		res.StreamError = fmt.Sprintf("read XML stream: %v", err)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, res.StreamError, false, err)
	}
	if len(raw) > maxBytes {
		res.Truncated = true
		res.StreamError = fmt.Sprintf("JUnit XML exceeds max allowed size of %d bytes", maxBytes)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonStreamTruncated, res.StreamError, false, nil)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		res.StreamError = "empty JUnit XML stream"
		res.ZeroCaseSuite = true
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonZeroTestSuite, res.StreamError, false, nil)
	}

	// Reject DTD / XXE constructs up front before structural parsing.
	if err := rejectDTDAndXXE(raw); err != nil {
		res.StreamError = err.Error()
		return res, err
	}

	suites, rootMeta, err := decodeSuites(raw)
	if err != nil {
		res.StreamError = err.Error()
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, err)
	}

	res.StreamValid = true
	finalizeResult(res, suites, rootMeta, opts)

	if !res.StreamValid {
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, res.StreamError, false, nil)
	}
	return res, nil
}

// rejectDTDAndXXE rejects <!DOCTYPE, <!ENTITY, <!ATTLIST, <!ELEMENT, <!NOTATION directives
// via raw XML token scanning with strict decoding and empty entity map.
func rejectDTDAndXXE(raw []byte) error {
	return scanDirectivesStrict(raw)
}

func scanDirectivesStrict(raw []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{} // Reject any non-predefined XML entity references.
	for {
		tok, err := dec.RawToken()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("invalid or disallowed XML token: %v", err),
				false,
				err,
			)
		}
		if dir, ok := tok.(xml.Directive); ok {
			d := strings.ToUpper(strings.TrimSpace(string(dir)))
			if strings.HasPrefix(d, "DOCTYPE") ||
				strings.HasPrefix(d, "ENTITY") ||
				strings.HasPrefix(d, "ATTLIST") ||
				strings.HasPrefix(d, "ELEMENT") ||
				strings.HasPrefix(d, "NOTATION") {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonInvalidSignatureOrSchema,
					fmt.Sprintf("disallowed XML DTD/XXE directive %q", firstWord(d)),
					false,
					nil,
				)
			}
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonInvalidSignatureOrSchema,
				"disallowed XML directive in JUnit report",
				false,
				nil,
			)
		}
	}
}

func firstWord(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == '[' {
			return s[:i]
		}
	}
	return s
}

func rejectDuplicateOrNamespacedAttrs(elem string, attrs []xml.Attr) error {
	seenFull := make(map[xml.Name]bool, len(attrs))
	seenLocal := make(map[string]bool, len(attrs))
	for _, attr := range attrs {
		if attr.Name.Space != "" && attr.Name.Space != "xml" {
			return fmt.Errorf("unexpected XML attribute namespace %q on <%s> attribute %q", attr.Name.Space, elem, attr.Name.Local)
		}
		if seenFull[attr.Name] || seenLocal[attr.Name.Local] {
			return fmt.Errorf("duplicate XML attribute %q on <%s>", attr.Name.Local, elem)
		}
		seenFull[attr.Name] = true
		seenLocal[attr.Name.Local] = true
	}
	return nil
}

func decodeSuites(raw []byte) ([]parsedSuite, parsedRoot, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var (
		suites       []parsedSuite
		rootMeta     parsedRoot
		rootSeen     bool
		rootClosed   bool
		rootName     string
		depth        int
		suiteStack   []*parsedSuite
		curCase      *parsedCase
		inDiagElem   string
		caseSeq      int
		inTestSuites bool
	)

	currentSuite := func() *parsedSuite {
		if len(suiteStack) == 0 {
			return nil
		}
		return suiteStack[len(suiteStack)-1]
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, parsedRoot{}, fmt.Errorf("malformed or truncated XML: %w", err)
		}

		switch t := tok.(type) {
		case xml.StartElement:
			if rootClosed {
				return nil, parsedRoot{}, fmt.Errorf("unexpected trailing element <%s> after closing </%s>", t.Name.Local, rootName)
			}
			if t.Name.Space != "" {
				return nil, parsedRoot{}, fmt.Errorf("unexpected XML element namespace %q on <%s>", t.Name.Space, t.Name.Local)
			}
			if err := rejectDuplicateOrNamespacedAttrs(t.Name.Local, t.Attr); err != nil {
				return nil, parsedRoot{}, err
			}
			depth++
			if depth > maxXMLDepth {
				return nil, parsedRoot{}, fmt.Errorf("XML nesting depth exceeds limit %d", maxXMLDepth)
			}
			name := t.Name.Local
			if !rootSeen {
				rootSeen = true
				rootName = name
				if name != "testsuites" && name != "testsuite" {
					return nil, parsedRoot{}, fmt.Errorf("unexpected JUnit root element %q", name)
				}
				if name == "testsuites" {
					inTestSuites = true
					rootMeta.present = true
					for _, attr := range t.Attr {
						switch attr.Name.Local {
						case "tests":
							v, parseErr := parseNonNegInt(attr.Value)
							if parseErr != nil {
								return nil, parsedRoot{}, fmt.Errorf("invalid testsuites tests attribute %q: %w", attr.Value, parseErr)
							}
							rootMeta.hasTests = true
							rootMeta.tests = v
						case "failures":
							v, parseErr := parseNonNegInt(attr.Value)
							if parseErr != nil {
								return nil, parsedRoot{}, fmt.Errorf("invalid testsuites failures attribute %q: %w", attr.Value, parseErr)
							}
							rootMeta.hasFails = true
							rootMeta.fails = v
						case "errors":
							v, parseErr := parseNonNegInt(attr.Value)
							if parseErr != nil {
								return nil, parsedRoot{}, fmt.Errorf("invalid testsuites errors attribute %q: %w", attr.Value, parseErr)
							}
							rootMeta.hasErrs = true
							rootMeta.errs = v
						case "disabled":
							v, parseErr := parseNonNegInt(attr.Value)
							if parseErr != nil {
								return nil, parsedRoot{}, fmt.Errorf("invalid testsuites disabled attribute %q: %w", attr.Value, parseErr)
							}
							rootMeta.hasDisabled = true
							rootMeta.disabled = v
						case "skipped":
							v, parseErr := parseNonNegInt(attr.Value)
							if parseErr != nil {
								return nil, parsedRoot{}, fmt.Errorf("invalid testsuites skipped attribute %q: %w", attr.Value, parseErr)
							}
							rootMeta.hasSkipped = true
							rootMeta.skipped = v
						}
					}
					continue
				}
			}

			switch name {
			case "testsuite":
				if curCase != nil {
					return nil, parsedRoot{}, errors.New("unexpected <testsuite> inside <testcase>")
				}
				s := &parsedSuite{}
				for _, attr := range t.Attr {
					switch attr.Name.Local {
					case "name":
						s.name = attr.Value
					case "tests":
						v, parseErr := parseNonNegInt(attr.Value)
						if parseErr != nil {
							return nil, parsedRoot{}, fmt.Errorf("invalid testsuite tests attribute %q: %w", attr.Value, parseErr)
						}
						s.hasTests = true
						s.tests = v
					case "failures":
						v, parseErr := parseNonNegInt(attr.Value)
						if parseErr != nil {
							return nil, parsedRoot{}, fmt.Errorf("invalid testsuite failures attribute %q: %w", attr.Value, parseErr)
						}
						s.hasFails = true
						s.fails = v
					case "errors":
						v, parseErr := parseNonNegInt(attr.Value)
						if parseErr != nil {
							return nil, parsedRoot{}, fmt.Errorf("invalid testsuite errors attribute %q: %w", attr.Value, parseErr)
						}
						s.hasErrs = true
						s.errs = v
					case "disabled":
						v, parseErr := parseNonNegInt(attr.Value)
						if parseErr != nil {
							return nil, parsedRoot{}, fmt.Errorf("invalid testsuite disabled attribute %q: %w", attr.Value, parseErr)
						}
						s.hasDisabled = true
						s.disabled = v
					case "skipped":
						v, parseErr := parseNonNegInt(attr.Value)
						if parseErr != nil {
							return nil, parsedRoot{}, fmt.Errorf("invalid testsuite skipped attribute %q: %w", attr.Value, parseErr)
						}
						s.hasSkipped = true
						s.skipped = v
					}
				}
				suiteStack = append(suiteStack, s)
			case "testcase":
				curSuite := currentSuite()
				if curSuite == nil {
					return nil, parsedRoot{}, errors.New("<testcase> encountered outside <testsuite>")
				}
				if curCase != nil {
					return nil, parsedRoot{}, errors.New("nested <testcase> element is invalid")
				}
				caseSeq++
				tc := parsedCase{
					suite: curSuite.name,
					seq:   caseSeq,
				}
				for _, attr := range t.Attr {
					switch attr.Name.Local {
					case "name":
						tc.name = attr.Value
					case "classname":
						tc.className = attr.Value
					case "status":
						tc.hasStatus = true
						tc.statusAttr = attr.Value
					case "result":
						tc.hasResult = true
						tc.resultAttr = attr.Value
					case "time":
						if strings.TrimSpace(attr.Value) != "" {
							f, parseErr := strconv.ParseFloat(attr.Value, 64)
							if parseErr != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
								return nil, parsedRoot{}, fmt.Errorf("invalid testcase time attribute %q", attr.Value)
							}
							tc.timeSec = f
						}
					}
				}
				if strings.TrimSpace(tc.name) == "" {
					return nil, parsedRoot{}, errors.New("<testcase> missing required non-empty name attribute")
				}
				curCase = &tc
			case "failure":
				if curCase != nil {
					curCase.hasFailure = true
					inDiagElem = "failure"
					appendAttrDiag(&curCase.diag, t.Attr)
				}
			case "error":
				if curCase != nil {
					curCase.hasError = true
					inDiagElem = "error"
					appendAttrDiag(&curCase.diag, t.Attr)
				}
			case "skipped":
				if curCase != nil {
					curCase.hasSkipped = true
					inDiagElem = "skipped"
					appendAttrDiag(&curCase.diag, t.Attr)
				}
			default:
				if currentSuite() == nil && !inTestSuites {
					return nil, parsedRoot{}, fmt.Errorf("unexpected element %q outside root", name)
				}
			}

		case xml.CharData:
			if (rootClosed || !rootSeen) && len(bytes.TrimSpace(t)) > 0 {
				return nil, parsedRoot{}, errors.New("unexpected character data outside root element")
			}
			if curCase != nil && inDiagElem != "" {
				appendBounded(&curCase.diag, string(t), maxDiagnosticBytes)
			}

		case xml.EndElement:
			if depth <= 0 {
				return nil, parsedRoot{}, fmt.Errorf("unbalanced closing tag </%s>", t.Name.Local)
			}
			depth--
			switch t.Name.Local {
			case "failure", "error", "skipped":
				if inDiagElem == t.Name.Local {
					inDiagElem = ""
				}
			case "testcase":
				curSuite := currentSuite()
				if curCase == nil || curSuite == nil {
					return nil, parsedRoot{}, errors.New("unbalanced </testcase>")
				}
				curSuite.cases = append(curSuite.cases, *curCase)
				curCase = nil
			case "testsuite":
				if len(suiteStack) == 0 {
					return nil, parsedRoot{}, errors.New("unbalanced </testsuite>")
				}
				s := suiteStack[len(suiteStack)-1]
				suiteStack = suiteStack[:len(suiteStack)-1]
				suites = append(suites, *s)
			}
			if depth == 0 && rootSeen {
				rootClosed = true
			}

		case xml.Directive:
			return nil, parsedRoot{}, errors.New("disallowed XML directive in JUnit report")
		}
	}

	if !rootSeen || !rootClosed || depth != 0 || curCase != nil || len(suiteStack) != 0 {
		return nil, parsedRoot{}, fmt.Errorf("incomplete or unclosed JUnit XML document (root=%q, depth=%d)", rootName, depth)
	}
	return suites, rootMeta, nil
}

func appendAttrDiag(sb *strings.Builder, attrs []xml.Attr) {
	for _, a := range attrs {
		if a.Name.Local == "message" && strings.TrimSpace(a.Value) != "" {
			if sb.Len() > 0 {
				appendBounded(sb, "; ", maxDiagnosticBytes)
			}
			appendBounded(sb, a.Value, maxDiagnosticBytes)
		}
	}
}

func parseNonNegInt(s string) (int, error) {
	s = strings.TrimSpace(s)
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, errors.New("must be non-negative integer")
	}
	return v, nil
}

func classifyCase(dialect Dialect, tc parsedCase) (status oath.CaseOutcomeStatus, suppressed, disabled, notRun bool) {
	st := strings.ToLower(strings.TrimSpace(tc.statusAttr))
	rs := strings.ToLower(strings.TrimSpace(tc.resultAttr))

	// Child failure/error always marks failure regardless of attribute status.
	if tc.hasFailure || tc.hasError {
		return oath.CaseFail, rs == "suppressed", st == "disabled", st == "notrun"
	}

	// Suppressed tests NEVER count as pass across ANY dialect (P1-06).
	if rs == "suppressed" {
		return oath.CaseSkip, true, st == "disabled", st == "notrun"
	}

	switch dialect {
	case DialectCTest:
		switch st {
		case "disabled":
			return oath.CaseSkip, false, true, false
		case "notrun":
			return oath.CaseIncomplete, false, false, true
		case "fail", "failed":
			return oath.CaseFail, false, false, false
		case "", "run":
			// Proceed to child element check below.
		default:
			// Unknown CTest status must never count as pass.
			return oath.CaseIncomplete, false, false, false
		}

	case DialectGTest:
		if st == "notrun" && rs == "suppressed" {
			// GoogleTest suppressed test: NEVER counts as pass even with no <skipped> child!
			return oath.CaseSkip, true, false, true
		}
		if rs == "suppressed" {
			return oath.CaseSkip, true, false, st == "notrun"
		}
		if st == "disabled" {
			return oath.CaseSkip, false, true, false
		}
		if st == "notrun" {
			return oath.CaseIncomplete, false, false, true
		}
		if rs == "fail" || rs == "failed" || st == "fail" || st == "failed" {
			return oath.CaseFail, false, false, false
		}
		if st != "" && st != "run" {
			return oath.CaseIncomplete, false, false, false
		}
		if rs != "" && rs != "completed" {
			return oath.CaseIncomplete, false, false, false
		}

	case DialectStandardV1:
		switch st {
		case "disabled":
			return oath.CaseSkip, false, true, false
		case "notrun":
			return oath.CaseIncomplete, false, false, true
		case "fail", "failed":
			return oath.CaseFail, false, false, false
		case "", "run":
			// Proceed to child element check below.
		default:
			return oath.CaseIncomplete, false, false, false
		}
	}

	if tc.hasSkipped {
		return oath.CaseSkip, false, false, false
	}
	return oath.CasePass, false, false, false
}

func finalizeResult(res *ParseResult, suites []parsedSuite, rootMeta parsedRoot, opts ParseOptions) {
	type caseTuple struct {
		suite     string
		className string
		name      string
	}
	seenSuites := make(map[string]int, len(suites))
	seenCount := make(map[string]int)
	seenTupleByID := make(map[string]caseTuple)
	observedByID := make(map[string]oath.ObservedCase)

	dupSet := make(map[string]bool)
	suppressedSet := make(map[string]bool)
	disabledSet := make(map[string]bool)
	notRunSet := make(map[string]bool)
	totalCases := 0
	totalFailOrErr := 0
	totalDisabled := 0
	totalSkippedElem := 0
	totalSkipStatus := 0

	setStreamInvalid := func(msg string) {
		if res.StreamValid {
			res.StreamValid = false
			res.StreamError = msg
		}
	}

	for _, s := range suites {
		if s.name != "" {
			seenSuites[s.name] += len(s.cases)
		}
		if s.hasTests && s.tests != len(s.cases) {
			setStreamInvalid(fmt.Sprintf("suite %q declares tests=%d but contains %d <testcase> elements", s.name, s.tests, len(s.cases)))
		}
		suiteFailOrErr := 0
		suiteDisabled := 0
		suiteSkippedElem := 0
		suiteSkipStatus := 0
		for _, tc := range s.cases {
			totalCases++
			caseID := formatCaseID(tc.suite, tc.className, tc.name)
			tuple := caseTuple{
				suite:     strings.TrimSpace(tc.suite),
				className: strings.TrimSpace(tc.className),
				name:      strings.TrimSpace(tc.name),
			}
			if prevTuple, exists := seenTupleByID[caseID]; exists && prevTuple != tuple {
				setStreamInvalid(fmt.Sprintf("case ID collision on %q between (%q,%q,%q) and (%q,%q,%q)",
					caseID, prevTuple.suite, prevTuple.className, prevTuple.name, tuple.suite, tuple.className, tuple.name))
			} else {
				seenTupleByID[caseID] = tuple
			}

			status, suppressed, disabled, notRun := classifyCase(opts.Dialect, tc)
			if status == oath.CaseFail {
				suiteFailOrErr++
				totalFailOrErr++
			}
			if suppressed {
				suppressedSet[caseID] = true
			}
			if disabled {
				disabledSet[caseID] = true
				suiteDisabled++
				totalDisabled++
			} else if suppressed && opts.Dialect == DialectGTest {
				suiteDisabled++
				totalDisabled++
			}
			if tc.hasSkipped {
				suiteSkippedElem++
				totalSkippedElem++
			}
			if status == oath.CaseSkip {
				suiteSkipStatus++
				totalSkipStatus++
			}
			if notRun {
				notRunSet[caseID] = true
			}

			seenCount[caseID]++
			count := seenCount[caseID]
			eventID := computeEventID(caseID, status, tc.seq)
			diag := sanitizeDiagnostic(tc.diag.String())
			if suppressed && !strings.Contains(strings.ToLower(diag), "suppressed") {
				if diag == "" {
					diag = "suppressed"
				} else {
					diag = "suppressed: " + diag
				}
			}

			if count > 1 {
				dupSet[caseID] = true
				prev := observedByID[caseID]
				prev.Status = oath.CaseDuplicate
				prev.TerminalCount = oath.Counter(count)
				prev.EventID = eventID
				if diag != "" {
					prev.Diagnostic = diag
				}
				observedByID[caseID] = prev
				continue
			}

			obs := oath.ObservedCase{
				ID:            caseID,
				Package:       tc.suite,
				Test:          tc.className,
				Leaf:          tc.name,
				Purpose:       opts.Purpose,
				Status:        status,
				DurationMS:    oath.Counter(math.Round(tc.timeSec * 1000)),
				TerminalCount: 1,
				Platform:      opts.Platform,
				Independent:   opts.IndependentObserver,
				EventID:       eventID,
				Diagnostic:    diag,
			}
			observedByID[caseID] = obs
		}
		if (s.hasFails || s.hasErrs) && suiteFailOrErr != s.fails+s.errs {
			setStreamInvalid(fmt.Sprintf("suite %q declares failures=%d errors=%d (sum=%d) but observed %d failing <testcase> elements", s.name, s.fails, s.errs, s.fails+s.errs, suiteFailOrErr))
		}
		if s.hasDisabled && suiteDisabled != s.disabled {
			setStreamInvalid(fmt.Sprintf("suite %q declares disabled=%d but observed %d disabled <testcase> elements", s.name, s.disabled, suiteDisabled))
		}
		if s.hasSkipped && suiteSkippedElem != s.skipped && suiteSkipStatus != s.skipped {
			setStreamInvalid(fmt.Sprintf("suite %q declares skipped=%d but observed %d <skipped> elements (%d skip-status cases)", s.name, s.skipped, suiteSkippedElem, suiteSkipStatus))
		}
	}

	if rootMeta.present {
		if rootMeta.hasTests && totalCases != rootMeta.tests {
			setStreamInvalid(fmt.Sprintf("<testsuites> declares tests=%d but contains %d <testcase> elements", rootMeta.tests, totalCases))
		}
		if (rootMeta.hasFails || rootMeta.hasErrs) && totalFailOrErr != rootMeta.fails+rootMeta.errs {
			setStreamInvalid(fmt.Sprintf("<testsuites> declares failures=%d errors=%d (sum=%d) but observed %d failing <testcase> elements", rootMeta.fails, rootMeta.errs, rootMeta.fails+rootMeta.errs, totalFailOrErr))
		}
		if rootMeta.hasDisabled && totalDisabled != rootMeta.disabled {
			setStreamInvalid(fmt.Sprintf("<testsuites> declares disabled=%d but observed %d disabled <testcase> elements", rootMeta.disabled, totalDisabled))
		}
		if rootMeta.hasSkipped && totalSkippedElem != rootMeta.skipped && totalSkipStatus != rootMeta.skipped {
			setStreamInvalid(fmt.Sprintf("<testsuites> declares skipped=%d but observed %d <skipped> elements (%d skip-status cases)", rootMeta.skipped, totalSkippedElem, totalSkipStatus))
		}
	}

	res.ZeroCaseSuite = totalCases == 0

	// Check ExpectedSuites: missing OR zero-case expected suite flags MissingSuites / ZeroCaseSuite.
	missingSuiteSet := make(map[string]bool)
	for _, expSuite := range opts.ExpectedSuites {
		cnt, ok := seenSuites[expSuite]
		if !ok || cnt == 0 {
			missingSuiteSet[expSuite] = true
			if ok && cnt == 0 {
				res.ZeroCaseSuite = true
			}
		}
	}
	res.MissingSuites = sortedKeys(missingSuiteSet)

	// Reconcile ExpectedCases respecting pre-declared PlatformRule only (never skip text!).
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

	res.DuplicateCases = sortedKeys(dupSet)
	res.SuppressedCases = sortedKeys(suppressedSet)
	res.DisabledCases = sortedKeys(disabledSet)
	res.NotRunCases = sortedKeys(notRunSet)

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
}

func escapeCaseIDSegment(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "/", "%2F")
	return s
}

func formatCaseID(suite, className, name string) string {
	parts := make([]string, 0, 3)
	if s := strings.TrimSpace(suite); s != "" {
		parts = append(parts, escapeCaseIDSegment(s))
	}
	if c := strings.TrimSpace(className); c != "" {
		parts = append(parts, escapeCaseIDSegment(c))
	}
	parts = append(parts, escapeCaseIDSegment(strings.TrimSpace(name)))
	return strings.Join(parts, "/")
}

func computeEventID(caseID string, status oath.CaseOutcomeStatus, seq int) string {
	h := sha256.New()
	h.Write([]byte("junit"))
	h.Write([]byte{0})
	h.Write([]byte(caseID))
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
