package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// RoundtripGeneratorVersion identifies the deterministic SMT-LIB query generator.
const RoundtripGeneratorVersion = "oath.roundtrip-gen/v1"

// StatementMapping maps a typed formal clause to a reviewed statement.
type StatementMapping struct {
	StatementID string `json:"statement_id"`
	NodeID      string `json:"node_id"`
	FormulaTerm string `json:"formula_term"`
	Kind        string `json:"kind"` // "premise" | "guarantee" | "invariant" | "assumption"
}

var allowedStatementMappingKinds = map[string]bool{
	"premise":    true,
	"guarantee":  true,
	"invariant":  true,
	"assumption": true,
}

// allowedReconstructionContext strictly allowlists context items permitted during
// independent formula reconstruction (R16). Everything else (especially original formula,
// expected verdict, solver output, or hidden keys) is prohibited and rejected!
var allowedReconstructionContext = map[string]bool{
	"shared_signature":    true,
	"domain":              true,
	"blind_backtranslation": true,
	"public_definitions":  true,
	"typed_glossary":      true,
}

// RoundtripInput carries the retained artifacts required for deterministic R16 roundtrip synthesis.
type RoundtripInput struct {
	LeafID                             string             `json:"leaf_id"`
	SharedSignature                    string             `json:"shared_signature"`
	Domain                             string             `json:"domain"`
	OriginalFormulaBytes               []byte             `json:"original_formula_bytes"`
	BlindBacktranslation               string             `json:"blind_backtranslation"`
	ReconstructedFormulaBytes          []byte             `json:"reconstructed_formula_bytes"`
	PremiseFormulaBytes                []byte             `json:"premise_formula_bytes,omitempty"`
	PremiseFreeRule                    bool               `json:"premise_free_rule,omitempty"`
	StatementMappings                  []StatementMapping `json:"statement_mappings"`
	RequiredStatementIDs               []string           `json:"required_statement_ids,omitempty"`
	OriginalExcludedFromReconstruction bool               `json:"original_excluded_from_reconstruction"`
	ReconstructionContextIncluded      []string           `json:"reconstruction_context_included,omitempty"`
	// Legacy bare-claim fields — explicitly refused when supporting artifacts are missing:
	ComparisonHash string `json:"comparison_hash,omitempty"`
	ReportedPass   bool   `json:"reported_pass,omitempty"`
}

// RoundtripQueries contains deterministically generated SMT-LIB equivalence,
// premise-SAT, and premise-non-tautology (falsifiability) queries.
type RoundtripQueries struct {
	GeneratorVersion           string `json:"generator_version"`
	LeafID                     string `json:"leaf_id"`
	EquivalenceQueryType       string `json:"equivalence_query_type"`
	EquivalenceExpected        string `json:"equivalence_expected"`
	EquivalenceQuery           string `json:"equivalence_query"`
	EquivalenceQuerySHA        string `json:"equivalence_query_sha256"`
	PremiseSATQueryType        string `json:"premise_sat_query_type"`
	PremiseSATExpected         string `json:"premise_sat_expected"`
	PremiseSATQuery            string `json:"premise_sat_query"`
	PremiseSATQuerySHA         string `json:"premise_sat_query_sha256"`
	PremiseNonTautologyType    string `json:"premise_non_tautology_query_type"`
	PremiseNonTautologyExpect  string `json:"premise_non_tautology_expected"`
	PremiseNonTautologyQuery   string `json:"premise_non_tautology_query"`
	PremiseNonTautologySHA     string `json:"premise_non_tautology_query_sha256"`
	OriginalFormulaSHA         string `json:"original_formula_sha256"`
	ReconstructedSHA           string `json:"reconstructed_formula_sha256"`
	InputDigest                string `json:"input_digest"`
	UsedTranslationLLM         bool   `json:"used_translation_llm"`
}

// forbiddenFormulaCommands rejects SMT-LIB command heads embedded inside terms/subexpressions.
var forbiddenFormulaCommands = map[string]bool{
	"check-sat":             true,
	"check-sat-assuming":    true,
	"exit":                  true,
	"reset":                 true,
	"reset-assertions":      true,
	"set-option":            true,
	"set-info":              true,
	"set-logic":             true,
	"get-model":             true,
	"get-value":             true,
	"get-assertions":        true,
	"get-assignment":        true,
	"get-proof":             true,
	"get-unsat-assumptions": true,
	"get-unsat-core":        true,
	"get-info":              true,
	"get-option":            true,
	"echo":                  true,
	"assert":                true,
	"push":                  true,
	"pop":                   true,
	"include":               true,
	"simplify":              true,
	"eval":                  true,
}

var allowedSharedSigHeads = map[string]bool{
	"declare-const":     true,
	"declare-fun":       true,
	"declare-sort":      true,
	"declare-datatype":  true,
	"declare-datatypes": true,
}

var allowedDomainHeads = map[string]bool{
	"declare-const":     true,
	"declare-fun":       true,
	"declare-sort":      true,
	"declare-datatype":  true,
	"declare-datatypes": true,
	"define-sort":       true,
	"assert":            true,
}

type smtExpr struct {
	isList bool
	isStr  bool
	atom   string
	list   []smtExpr
}

// GenerateRoundtripQueries deterministically synthesizes SMT-LIB equivalence
// (`(not (= orig recon))` -> UNSAT) and premise-SAT (`-> SAT`) queries without
// invoking any translation LLM (R16).
// Bare backtranslation + comparison hash + pass flag is strictly rejected.
func GenerateRoundtripQueries(in RoundtripInput) (*RoundtripQueries, error) {
	if strings.TrimSpace(in.LeafID) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "roundtrip requires non-empty leaf_id", false, nil)
	}

	// Refuse unsupported bare backtranslation + comparison hash + pass flag (R16).
	if len(in.OriginalFormulaBytes) == 0 ||
		len(in.ReconstructedFormulaBytes) == 0 ||
		strings.TrimSpace(in.SharedSignature) == "" ||
		strings.TrimSpace(in.Domain) == "" ||
		strings.TrimSpace(in.BlindBacktranslation) == "" ||
		len(in.StatementMappings) == 0 {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"roundtrip refuses bare backtranslation/hash/pass flag: requires shared_signature, domain, original_formula_bytes, blind_backtranslation, reconstructed_formula_bytes, and typed statement_mappings",
			false,
			nil,
		)
	}

	// Enforce independent reconstruction isolation (original formula & prohibited context excluded).
	if !in.OriginalExcludedFromReconstruction {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"roundtrip requires original_excluded_from_reconstruction == true for independent equivalence verification",
			false,
			nil,
		)
	}
	for _, ctxItem := range in.ReconstructionContextIncluded {
		key := strings.ToLower(strings.TrimSpace(ctxItem))
		if !allowedReconstructionContext[key] {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("prohibited context %q leaked into independent formula reconstruction", ctxItem),
				false,
				nil,
			)
		}
	}

	// Validate formula bytes as single, well-formed UTF-8 SMT-LIB terms free of commands and empty lists.
	origStr, origExpr, err := validateSMTTermExpr("original_formula_bytes", in.OriginalFormulaBytes)
	if err != nil {
		return nil, err
	}
	reconStr, reconExpr, err := validateSMTTermExpr("reconstructed_formula_bytes", in.ReconstructedFormulaBytes)
	if err != nil {
		return nil, err
	}
	// R03/R06/R16: Never fall back silently to OriginalFormulaBytes for premise_sat,
	// because an implication `(=> A B)` (or any boolean/arithmetic rewrite thereof) with an
	// unsatisfiable precondition A is vacuously true (sat) and would falsely pass premise
	// satisfiability! Normalize via bounded let-expansion + Boolean constant folding before
	// checking implications/tautologies, AND emit a companion PremiseNonTautologyQuery
	// asserting `(not premise)` expecting `sat` for solver-level soundness (R2-P0-1).
	origNorm, err := normalizeSMTForSoundness("original_formula_bytes", origExpr)
	if err != nil {
		return nil, err
	}
	reconNorm, err := normalizeSMTForSoundness("reconstructed_formula_bytes", reconExpr)
	if err != nil {
		return nil, err
	}
	var premiseStr string
	if len(in.PremiseFormulaBytes) > 0 {
		var premExpr smtExpr
		premiseStr, premExpr, err = validateSMTTermExpr("premise_formula_bytes", in.PremiseFormulaBytes)
		if err != nil {
			return nil, err
		}
		premNorm, normErr := normalizeSMTForSoundness("premise_formula_bytes", premExpr)
		if normErr != nil {
			return nil, normErr
		}
		if isTrivialTautology(premNorm) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"premise_formula_bytes must not be a trivial tautology (e.g. true, (not false), (let ((t true)) t), or (= x x))",
				false,
				nil,
			)
		}
		if containsImplicationOrEquivalent(premNorm) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"premise_formula_bytes must state the concrete precondition itself, not an implication or boolean implication rewrite",
				false,
				nil,
			)
		}
		// When original_formula_bytes is an explicit implication (=> P Q), ensure
		// premise_formula_bytes references at least one free symbol from P (prevents
		// supplying an unrelated dummy variable to bypass vacuity detection).
		if implPrem, isImpl := extractTopImplicationPremise(origNorm); isImpl {
			pSyms := collectFreeSymbols(implPrem, nil)
			if len(pSyms) > 0 {
				premSyms := collectFreeSymbols(premNorm, nil)
				shared := false
				for sym := range premSyms {
					if pSyms[sym] {
						shared = true
						break
					}
				}
				if !shared {
					return nil, oath.NewGateError(
						oath.StatusPolicyViolation,
						oath.ReasonPolicyViolation,
						"premise_formula_bytes shares no free symbols with the implication antecedent in original_formula_bytes",
						false,
						nil,
					)
				}
			}
		}
	} else if in.PremiseFreeRule {
		for _, m := range in.StatementMappings {
			if strings.EqualFold(strings.TrimSpace(m.Kind), "premise") {
				return nil, oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("premise_free_rule=true is forbidden when statement_mappings declares premise %q; supply explicit premise_formula_bytes", m.StatementID),
					false,
					nil,
				)
			}
		}
		if isTrivialTautology(origNorm) || isTrivialTautology(reconNorm) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"premise_free_rule=true is forbidden on a trivial tautology",
				false,
				nil,
			)
		}
		if containsImplicationOrEquivalent(origNorm) || containsImplicationOrEquivalent(reconNorm) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"premise_free_rule=true is forbidden on an implication formula or boolean/arithmetic implication rewrite; supply explicit premise_formula_bytes to test precondition satisfiability",
				false,
				nil,
			)
		}
		premiseStr = origStr
	} else {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonRequiredCaseMissing,
			"roundtrip premise_sat requires explicit premise_formula_bytes (or premise_free_rule=true for unconditional non-implication rules)",
			false,
			nil,
		)
	}
	sigStr, err := validateSharedSignature(in.SharedSignature)
	if err != nil {
		return nil, err
	}
	logicStmt, domBody, err := validateDomain(in.Domain)
	if err != nil {
		return nil, err
	}

	// Validate typed statement mapping and check coverage of required statements.
	seenStmt := make(map[string]bool, len(in.StatementMappings))
	leafID := strings.TrimSpace(in.LeafID)
	for _, m := range in.StatementMappings {
		if strings.TrimSpace(m.StatementID) == "" || strings.TrimSpace(m.NodeID) == "" || strings.TrimSpace(m.FormulaTerm) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "roundtrip statement mapping requires non-empty statement_id, node_id, and formula_term", false, nil)
		}
		if strings.TrimSpace(m.NodeID) != leafID {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("roundtrip statement mapping %q node_id %q != leaf_id %q", m.StatementID, m.NodeID, leafID), false, nil)
		}
		if _, err := validateSMTTerm(fmt.Sprintf("statement_mappings[%s].formula_term", m.StatementID), []byte(m.FormulaTerm)); err != nil {
			return nil, err
		}
		if !allowedStatementMappingKinds[m.Kind] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("roundtrip statement mapping %q has unknown kind %q", m.StatementID, m.Kind), false, nil)
		}
		if seenStmt[m.StatementID] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("duplicate roundtrip statement mapping for %q", m.StatementID), false, nil)
		}
		seenStmt[m.StatementID] = true
	}
	for _, reqID := range in.RequiredStatementIDs {
		if !seenStmt[reqID] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonRequiredCaseMissing, fmt.Sprintf("roundtrip missing typed mapping for required statement %q", reqID), false, nil)
		}
	}

	// Synthesize deterministic equivalence query: (not (= orig recon)) -> UNSAT.
	// Per SMT-LIB 2.7 §4.1.2/§4.2.1, (set-logic ...) MUST appear at most once and
	// strictly BEFORE all declare-*/define-*/assert commands (P1-R3-01).
	var eqBuf strings.Builder
	eqBuf.WriteString("; ")
	eqBuf.WriteString(RoundtripGeneratorVersion)
	eqBuf.WriteString(" equivalence query\n")
	eqBuf.WriteString("; leaf: ")
	eqBuf.WriteString(sanitizeComment(in.LeafID))
	eqBuf.WriteString("\n")
	if logicStmt != "" {
		eqBuf.WriteString(logicStmt)
		eqBuf.WriteString("\n")
	}
	eqBuf.WriteString(sigStr)
	eqBuf.WriteString("\n")
	if domBody != "" {
		eqBuf.WriteString(domBody)
		eqBuf.WriteString("\n")
	}
	eqBuf.WriteString("(define-fun _oath_orig () Bool\n  ")
	eqBuf.WriteString(origStr)
	eqBuf.WriteString("\n)\n")
	eqBuf.WriteString("(define-fun _oath_recon () Bool\n  ")
	eqBuf.WriteString(reconStr)
	eqBuf.WriteString("\n)\n")
	eqBuf.WriteString("(assert (not (= _oath_orig _oath_recon)))\n")
	eqBuf.WriteString("(check-sat)\n")
	eqQuery := eqBuf.String()

	// Synthesize deterministic premise-SAT query -> SAT.
	var satBuf strings.Builder
	satBuf.WriteString("; ")
	satBuf.WriteString(RoundtripGeneratorVersion)
	satBuf.WriteString(" premise_sat query\n")
	satBuf.WriteString("; leaf: ")
	satBuf.WriteString(sanitizeComment(in.LeafID))
	satBuf.WriteString("\n")
	if logicStmt != "" {
		satBuf.WriteString(logicStmt)
		satBuf.WriteString("\n")
	}
	satBuf.WriteString(sigStr)
	satBuf.WriteString("\n")
	if domBody != "" {
		satBuf.WriteString(domBody)
		satBuf.WriteString("\n")
	}
	satBuf.WriteString("(assert\n  ")
	satBuf.WriteString(premiseStr)
	satBuf.WriteString("\n)\n")
	satBuf.WriteString("(check-sat)\n")
	satQuery := satBuf.String()

	// Synthesize deterministic premise non-tautology (falsifiability) query -> SAT (R2-P0-1).
	// Any vacuous implication rewrite or theory tautology makes (not premise) UNSAT,
	// providing solver-level soundness independent of syntactic encodings!
	var nonTautBuf strings.Builder
	nonTautBuf.WriteString("; ")
	nonTautBuf.WriteString(RoundtripGeneratorVersion)
	nonTautBuf.WriteString(" premise_non_tautology query\n")
	nonTautBuf.WriteString("; leaf: ")
	nonTautBuf.WriteString(sanitizeComment(in.LeafID))
	nonTautBuf.WriteString("\n")
	if logicStmt != "" {
		nonTautBuf.WriteString(logicStmt)
		nonTautBuf.WriteString("\n")
	}
	nonTautBuf.WriteString(sigStr)
	nonTautBuf.WriteString("\n")
	if domBody != "" {
		nonTautBuf.WriteString(domBody)
		nonTautBuf.WriteString("\n")
	}
	nonTautBuf.WriteString("(assert (not\n  ")
	nonTautBuf.WriteString(premiseStr)
	nonTautBuf.WriteString("\n))\n")
	nonTautBuf.WriteString("(check-sat)\n")
	nonTautQuery := nonTautBuf.String()

	// Compute canonical input digest (excluding legacy bare-flag noise).
	mappingsCopy := append([]StatementMapping(nil), in.StatementMappings...)
	sort.Slice(mappingsCopy, func(i, j int) bool {
		return mappingsCopy[i].StatementID < mappingsCopy[j].StatementID
	})
	domCanon := logicStmt
	if domBody != "" {
		if domCanon != "" {
			domCanon += "\n"
		}
		domCanon += domBody
	}
	inputDigest, err := receipt.SHA256Canonical(struct {
		Generator string             `json:"generator"`
		LeafID    string             `json:"leaf_id"`
		Signature string             `json:"signature"`
		Domain    string             `json:"domain"`
		OrigSHA   string             `json:"orig_sha"`
		ReconSHA  string             `json:"recon_sha"`
		PremSHA   string             `json:"prem_sha"`
		Mappings  []StatementMapping `json:"mappings"`
	}{
		Generator: RoundtripGeneratorVersion,
		LeafID:    in.LeafID,
		Signature: sigStr,
		Domain:    domCanon,
		OrigSHA:   sha256Hex(in.OriginalFormulaBytes),
		ReconSHA:  sha256Hex(in.ReconstructedFormulaBytes),
		PremSHA:   sha256Hex([]byte(premiseStr)),
		Mappings:  mappingsCopy,
	})
	if err != nil {
		return nil, err
	}

	return &RoundtripQueries{
		GeneratorVersion:          RoundtripGeneratorVersion,
		LeafID:                    in.LeafID,
		EquivalenceQueryType:      "equivalence",
		EquivalenceExpected:       "unsat",
		EquivalenceQuery:          eqQuery,
		EquivalenceQuerySHA:       sha256Hex([]byte(eqQuery)),
		PremiseSATQueryType:       "premise_sat",
		PremiseSATExpected:        "sat",
		PremiseSATQuery:           satQuery,
		PremiseSATQuerySHA:        sha256Hex([]byte(satQuery)),
		PremiseNonTautologyType:   "premise_non_tautology",
		PremiseNonTautologyExpect: "sat",
		PremiseNonTautologyQuery:  nonTautQuery,
		PremiseNonTautologySHA:    sha256Hex([]byte(nonTautQuery)),
		OriginalFormulaSHA:        sha256Hex(in.OriginalFormulaBytes),
		ReconstructedSHA:          sha256Hex(in.ReconstructedFormulaBytes),
		InputDigest:               inputDigest,
		UsedTranslationLLM:        false,
	}, nil
}

func validateSMTTerm(field string, raw []byte) (string, error) {
	s, _, err := validateSMTTermExpr(field, raw)
	return s, err
}

func validateSMTTermExpr(field string, raw []byte) (string, smtExpr, error) {
	if !utf8.Valid(raw) {
		return "", smtExpr{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s must be valid UTF-8", field), false, nil)
	}
	s := strings.TrimSpace(string(raw))
	if s == "" || strings.IndexByte(s, 0) >= 0 {
		return "", smtExpr{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s must not be empty or contain NUL bytes", field), false, nil)
	}
	exprs, err := parseSMTLibExprs(field, s)
	if err != nil {
		return "", smtExpr{}, err
	}
	if len(exprs) != 1 {
		return "", smtExpr{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("%s must be exactly one SMT-LIB S-expression term, got %d", field, len(exprs)), false, nil)
	}
	if containsEmptySMTList(exprs[0]) {
		return "", smtExpr{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s must not contain empty SMT-LIB S-expression ()", field), false, nil)
	}
	if err := rejectCommandHeads(field, exprs[0]); err != nil {
		return "", smtExpr{}, err
	}
	return s, exprs[0], nil
}

func containsEmptySMTList(e smtExpr) bool {
	if !e.isList {
		return false
	}
	if len(e.list) == 0 {
		return true
	}
	for _, child := range e.list {
		if containsEmptySMTList(child) {
			return true
		}
	}
	return false
}

func validateSharedSignature(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "shared_signature must be valid UTF-8", false, nil)
	}
	s := strings.TrimSpace(raw)
	if s == "" || strings.IndexByte(s, 0) >= 0 {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "shared_signature must not be empty or contain NUL bytes", false, nil)
	}
	exprs, err := parseSMTLibExprs("shared_signature", s)
	if err != nil {
		return "", err
	}
	if len(exprs) == 0 {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "shared_signature must contain at least one declaration", false, nil)
	}
	for _, expr := range exprs {
		if !expr.isList || len(expr.list) < 2 || expr.list[0].isList || expr.list[0].isStr {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "shared_signature entries must be SMT-LIB declaration lists", false, nil)
		}
		head := canonicalSMTSymbol(expr.list[0].atom)
		if !allowedSharedSigHeads[head] {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("shared_signature contains disallowed command %q", head), false, nil)
		}
		for _, arg := range expr.list[1:] {
			if err := rejectCommandHeads("shared_signature", arg); err != nil {
				return "", err
			}
		}
	}
	return s, nil
}

func validateDomain(raw string) (string, string, error) {
	if !utf8.ValidString(raw) {
		return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "domain must be valid UTF-8", false, nil)
	}
	s := strings.TrimSpace(raw)
	if s == "" || strings.IndexByte(s, 0) >= 0 {
		return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "domain must not be empty or contain NUL bytes", false, nil)
	}
	exprs, err := parseSMTLibExprs("domain", s)
	if err != nil {
		return "", "", err
	}
	if len(exprs) == 0 {
		return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "domain must contain at least one declaration, assertion, or logic identifier", false, nil)
	}
	// Permit a single bare SMT-LIB logic identifier symbol (e.g., "QF_LIA") and
	// normalize it to valid SMT-LIB 2.7 `(set-logic <ident>)` syntax (P1-R2-02, P1-R3-01).
	if len(exprs) == 1 && !exprs[0].isList && !exprs[0].isStr && isBareLogicIdent(exprs[0].atom) {
		return "(set-logic " + exprs[0].atom + ")", "", nil
	}
	var logicStmt string
	var bodyParts []string
	for _, expr := range exprs {
		if !expr.isList || len(expr.list) < 2 || expr.list[0].isList || expr.list[0].isStr {
			return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "domain entries must be safe SMT-LIB declaration, set-logic, or assert commands", false, nil)
		}
		head := canonicalSMTSymbol(expr.list[0].atom)
		if head == "set-logic" {
			if logicStmt != "" {
				return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "domain must contain at most one (set-logic ...) command", false, nil)
			}
			if len(expr.list) != 2 || expr.list[1].isList || expr.list[1].isStr || !isBareLogicIdent(expr.list[1].atom) {
				return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "domain (set-logic ...) must take a single valid SMT-LIB logic identifier", false, nil)
			}
			logicStmt = "(set-logic " + expr.list[1].atom + ")"
			continue
		}
		if !allowedDomainHeads[head] {
			return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("domain contains disallowed command %q", head), false, nil)
		}
		if head == "assert" {
			if len(expr.list) != 2 {
				return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "domain (assert ...) must have exactly one body term", false, nil)
			}
			if isTrivialContradiction(expr.list[1]) {
				return "", "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "domain must not assert a trivial contradiction", false, nil)
			}
		}
		for _, arg := range expr.list[1:] {
			if err := rejectCommandHeads("domain", arg); err != nil {
				return "", "", err
			}
		}
		bodyParts = append(bodyParts, renderSMTExpr(expr))
	}
	return logicStmt, strings.Join(bodyParts, "\n"), nil
}

func renderSMTExpr(e smtExpr) string {
	if !e.isList {
		return e.atom
	}
	parts := make([]string, len(e.list))
	for i, child := range e.list {
		parts[i] = renderSMTExpr(child)
	}
	return "(" + strings.Join(parts, " ") + ")"
}

func isBareLogicIdent(s string) bool {
	if s == "" || strings.HasPrefix(s, "|") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isBoolConst(e smtExpr, val string) bool {
	return !e.isList && !e.isStr && canonicalSMTSymbol(e.atom) == val
}

const (
	maxSMTNormDepth  = 32
	maxSMTNormBudget = 8192
)

// normalizeSMTForSoundness performs bounded let-expansion and Boolean constant folding
// before implication/tautology analysis so let-bound negations, constant wrappers
// ((not false), (distinct true false), (xor true false)), and double negations cannot
// hide vacuous implications or trivial tautologies (R2-P0-1).
func normalizeSMTForSoundness(field string, e smtExpr) (smtExpr, error) {
	budget := maxSMTNormBudget
	out, err := expandAndFoldSMT(e, nil, 0, &budget)
	if err != nil {
		return smtExpr{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("%s failed soundness normalization: %v", field, err), false, err)
	}
	return out, nil
}

func expandAndFoldSMT(e smtExpr, env map[string]smtExpr, depth int, budget *int) (smtExpr, error) {
	if depth > maxSMTNormDepth {
		return smtExpr{}, fmt.Errorf("exceeded max let/AST normalization depth (%d)", maxSMTNormDepth)
	}
	*budget--
	if *budget <= 0 {
		return smtExpr{}, fmt.Errorf("exceeded max AST normalization node budget (%d)", maxSMTNormBudget)
	}
	if !e.isList {
		if !e.isStr && env != nil {
			if bound, ok := env[canonicalSMTSymbol(e.atom)]; ok {
				return bound, nil
			}
		}
		return e, nil
	}
	if len(e.list) == 0 {
		return e, nil
	}
	if !e.list[0].isList && !e.list[0].isStr {
		head := canonicalSMTSymbol(e.list[0].atom)
		switch head {
		case "let":
			// (let ((v1 e1) (v2 e2) ...) body) — SMT-LIB 2.7 parallel bindings evaluated in outer env!
			if len(e.list) == 3 && e.list[1].isList {
				nextEnv := make(map[string]smtExpr, len(env)+len(e.list[1].list))
				for k, v := range env {
					nextEnv[k] = v
				}
				for _, b := range e.list[1].list {
					if b.isList && len(b.list) == 2 && !b.list[0].isList && !b.list[0].isStr {
						val, err := expandAndFoldSMT(b.list[1], env, depth+1, budget)
						if err != nil {
							return smtExpr{}, err
						}
						nextEnv[canonicalSMTSymbol(b.list[0].atom)] = val
					}
				}
				return expandAndFoldSMT(e.list[2], nextEnv, depth+1, budget)
			}
		case "forall", "exists":
			// Shadow bound variables when expanding inside quantifier bodies.
			if len(e.list) == 3 && e.list[1].isList {
				nextEnv := make(map[string]smtExpr, len(env))
				for k, v := range env {
					nextEnv[k] = v
				}
				for _, b := range e.list[1].list {
					if b.isList && len(b.list) == 2 && !b.list[0].isList && !b.list[0].isStr {
						delete(nextEnv, canonicalSMTSymbol(b.list[0].atom))
					}
				}
				body, err := expandAndFoldSMT(e.list[2], nextEnv, depth+1, budget)
				if err != nil {
					return smtExpr{}, err
				}
				return smtExpr{isList: true, list: []smtExpr{e.list[0], e.list[1], body}}, nil
			}
		case "!":
			// Strip SMT-LIB term annotations (! term :named foo) during semantic normalization.
			if len(e.list) >= 2 {
				return expandAndFoldSMT(e.list[1], env, depth+1, budget)
			}
		}
	}

	folded := make([]smtExpr, len(e.list))
	folded[0] = e.list[0]
	for i := 1; i < len(e.list); i++ {
		ch, err := expandAndFoldSMT(e.list[i], env, depth+1, budget)
		if err != nil {
			return smtExpr{}, err
		}
		folded[i] = ch
	}
	res := smtExpr{isList: true, list: folded}
	return foldBooleanConstants(res), nil
}

func foldBooleanConstants(e smtExpr) smtExpr {
	if !e.isList || len(e.list) == 0 || e.list[0].isList || e.list[0].isStr {
		return e
	}
	head := canonicalSMTSymbol(e.list[0].atom)
	switch head {
	case "not":
		if len(e.list) == 2 {
			if isBoolConst(e.list[1], "true") {
				return smtExpr{atom: "false"}
			}
			if isBoolConst(e.list[1], "false") {
				return smtExpr{atom: "true"}
			}
			if isNegationExpr(e.list[1]) {
				return e.list[1].list[1]
			}
		}
	case "and":
		if len(e.list) >= 2 {
			kept := make([]smtExpr, 0, len(e.list))
			kept = append(kept, e.list[0])
			for _, arg := range e.list[1:] {
				if isBoolConst(arg, "false") {
					return smtExpr{atom: "false"}
				}
				if isBoolConst(arg, "true") {
					continue
				}
				kept = append(kept, arg)
			}
			if len(kept) == 1 {
				return smtExpr{atom: "true"}
			}
			if len(kept) == 2 {
				return kept[1]
			}
			return smtExpr{isList: true, list: kept}
		}
	case "or":
		if len(e.list) >= 2 {
			kept := make([]smtExpr, 0, len(e.list))
			kept = append(kept, e.list[0])
			for _, arg := range e.list[1:] {
				if isBoolConst(arg, "true") {
					return smtExpr{atom: "true"}
				}
				if isBoolConst(arg, "false") {
					continue
				}
				kept = append(kept, arg)
			}
			if len(kept) == 1 {
				return smtExpr{atom: "false"}
			}
			if len(kept) == 2 {
				return kept[1]
			}
			return smtExpr{isList: true, list: kept}
		}
	case "=":
		if len(e.list) == 3 {
			if renderSMTExpr(e.list[1]) == renderSMTExpr(e.list[2]) {
				return smtExpr{atom: "true"}
			}
			if (isBoolConst(e.list[1], "true") && isBoolConst(e.list[2], "false")) ||
				(isBoolConst(e.list[1], "false") && isBoolConst(e.list[2], "true")) {
				return smtExpr{atom: "false"}
			}
			if isBoolConst(e.list[1], "true") {
				return e.list[2]
			}
			if isBoolConst(e.list[2], "true") {
				return e.list[1]
			}
		}
	case "distinct":
		if len(e.list) == 3 {
			if renderSMTExpr(e.list[1]) == renderSMTExpr(e.list[2]) {
				return smtExpr{atom: "false"}
			}
			if (isBoolConst(e.list[1], "true") && isBoolConst(e.list[2], "false")) ||
				(isBoolConst(e.list[1], "false") && isBoolConst(e.list[2], "true")) {
				return smtExpr{atom: "true"}
			}
			if isBoolConst(e.list[1], "false") {
				return e.list[2]
			}
			if isBoolConst(e.list[2], "false") {
				return e.list[1]
			}
		}
	case "xor":
		if len(e.list) == 3 {
			if renderSMTExpr(e.list[1]) == renderSMTExpr(e.list[2]) {
				return smtExpr{atom: "false"}
			}
			if (isBoolConst(e.list[1], "true") && isBoolConst(e.list[2], "false")) ||
				(isBoolConst(e.list[1], "false") && isBoolConst(e.list[2], "true")) {
				return smtExpr{atom: "true"}
			}
			if isBoolConst(e.list[1], "false") {
				return e.list[2]
			}
			if isBoolConst(e.list[2], "false") {
				return e.list[1]
			}
		}
	case "ite":
		if len(e.list) == 4 {
			if isBoolConst(e.list[1], "true") {
				return e.list[2]
			}
			if isBoolConst(e.list[1], "false") {
				return e.list[3]
			}
			if renderSMTExpr(e.list[2]) == renderSMTExpr(e.list[3]) {
				return e.list[2]
			}
		}
	}
	return e
}

// isBoolNegatedAtom reports whether e is a Boolean negation encoded as
// (not X), (= X false), (= false X), (distinct X true), (distinct true X),
// (xor X true), or (xor true X).
func isBoolNegatedAtom(e smtExpr) bool {
	if isNegationExpr(e) {
		return true
	}
	if !e.isList || len(e.list) != 3 || e.list[0].isList || e.list[0].isStr {
		return false
	}
	head := canonicalSMTSymbol(e.list[0].atom)
	switch head {
	case "=":
		return isBoolConst(e.list[1], "false") || isBoolConst(e.list[2], "false")
	case "distinct", "xor":
		return isBoolConst(e.list[1], "true") || isBoolConst(e.list[2], "true")
	}
	return false
}

// areComplementaryDisjuncts detects statically complementary pairs inside `(or ...)`
// that cover the domain vacuously, including arithmetic De Morgan rewrites such as
// `(<= x 0)` + `(>= x 0)`, `(< x 0)` + `(>= x 0)`, `(<= x 0)` + `(> x 0)`,
// `(= a b)` + `(distinct a b)`, or `P` + `(not P)` (R2-P0-1).
func areComplementaryDisjuncts(a, b smtExpr) bool {
	if isNegationExpr(a) && renderSMTExpr(a.list[1]) == renderSMTExpr(b) {
		return true
	}
	if isNegationExpr(b) && renderSMTExpr(b.list[1]) == renderSMTExpr(a) {
		return true
	}
	if !a.isList || !b.isList || len(a.list) != 3 || len(b.list) != 3 {
		return false
	}
	if a.list[0].isList || a.list[0].isStr || b.list[0].isList || b.list[0].isStr {
		return false
	}
	ha := canonicalSMTSymbol(a.list[0].atom)
	hb := canonicalSMTSymbol(b.list[0].atom)
	a1, a2 := renderSMTExpr(a.list[1]), renderSMTExpr(a.list[2])
	b1, b2 := renderSMTExpr(b.list[1]), renderSMTExpr(b.list[2])

	sameOrder := a1 == b1 && a2 == b2
	swappedOrder := a1 == b2 && a2 == b1
	if !sameOrder && !swappedOrder {
		return false
	}
	if swappedOrder {
		// Flip hb direction so both compare (a1 op a2).
		switch hb {
		case "<":
			hb = ">"
		case "<=":
			hb = ">="
		case ">":
			hb = "<"
		case ">=":
			hb = "<="
		}
	}
	pair := ha + "|" + hb
	switch pair {
	case "<=|>= ", "<=|>=", ">=<=", ">=<", ">=|<=", "<|>=", ">=|<", "<=|>", ">|<=", "=|distinct", "distinct|=":
		return true
	}
	return false
}

// containsImplicationOrEquivalent recursively inspects a normalized SMT-LIB AST
// for any implication `(=> ...)` or semantically equivalent Boolean/arithmetic rewrite:
//   - `(or ... (not ...) ...)`, `(or ... (= A false) ...)`, `(or ... (distinct A true) ...)`, `(or ... (xor A true) ...)`
//   - `(or ...)` containing complementary arithmetic/equality pairs (e.g. `(or (<= x 0) (>= x 0) Q)`)
//   - `(ite A B true)` / `(ite A true B)` (after constant folding `(not false) -> true` & let expansion)
//   - `(not (and ... <negated> ...))`
//   - `(= (and A B) A)` / `(= (or A B) B)` (algebraic absorption encodings of `A => B`)
//   - `(xor true (and ...))` / `(xor (and ...) true)`
func containsImplicationOrEquivalent(e smtExpr) bool {
	if !e.isList || len(e.list) == 0 {
		return false
	}
	if !e.list[0].isList && !e.list[0].isStr {
		head := canonicalSMTSymbol(e.list[0].atom)
		switch head {
		case "=>":
			return true
		case "or":
			if len(e.list) >= 3 {
				for i, arg := range e.list[1:] {
					if isBoolNegatedAtom(arg) {
						return true
					}
					for j := i + 1; j < len(e.list[1:]); j++ {
						if areComplementaryDisjuncts(arg, e.list[1+j]) {
							return true
						}
					}
				}
			}
		case "ite":
			if len(e.list) == 4 && (isBoolConst(e.list[2], "true") || isBoolConst(e.list[3], "true")) {
				return true
			}
		case "not":
			if len(e.list) == 2 && isListWithHead(e.list[1], "and") && len(e.list[1].list) >= 3 {
				for _, arg := range e.list[1].list[1:] {
					if isBoolNegatedAtom(arg) {
						return true
					}
				}
			}
		case "=":
			// (= (and A B) A) == (=> A B); (= (or A B) B) == (=> A B).
			if len(e.list) == 3 {
				if isAbsorptionImplication(e.list[1], e.list[2]) || isAbsorptionImplication(e.list[2], e.list[1]) {
					return true
				}
			}
		case "xor":
			// (xor true (and A (not B))) == (=> A B).
			if len(e.list) == 3 {
				if (isBoolConst(e.list[1], "true") && isListWithHead(e.list[2], "and")) ||
					(isBoolConst(e.list[2], "true") && isListWithHead(e.list[1], "and")) {
					return true
				}
			}
		}
	}
	for _, child := range e.list {
		if containsImplicationOrEquivalent(child) {
			return true
		}
	}
	return false
}

func isAbsorptionImplication(compound, single smtExpr) bool {
	if !isListWithHead(compound, "and") && !isListWithHead(compound, "or") {
		return false
	}
	if len(compound.list) < 3 {
		return false
	}
	target := renderSMTExpr(single)
	for _, arg := range compound.list[1:] {
		if renderSMTExpr(arg) == target {
			return true
		}
	}
	return false
}

func extractTopImplicationPremise(e smtExpr) (smtExpr, bool) {
	if !e.isList || len(e.list) == 0 || e.list[0].isList || e.list[0].isStr {
		return smtExpr{}, false
	}
	head := canonicalSMTSymbol(e.list[0].atom)
	switch head {
	case "=>":
		if len(e.list) >= 3 {
			if len(e.list) == 3 {
				return e.list[1], true
			}
			// Right-associative (=> P1 P2 ... Q) has antecedent (and P1 P2 ...).
			conj := append([]smtExpr{{atom: "and"}}, e.list[1:len(e.list)-1]...)
			return smtExpr{isList: true, list: conj}, true
		}
	case "forall", "exists":
		if len(e.list) == 3 {
			return extractTopImplicationPremise(e.list[2])
		}
	}
	return smtExpr{}, false
}

var smtBuiltinSymbols = map[string]bool{
	"true": true, "false": true, "not": true, "and": true, "or": true, "xor": true,
	"=>": true, "=": true, "distinct": true, "ite": true, "forall": true, "exists": true,
	"let": true, "!": true, "+": true, "-": true, "*": true, "/": true, "div": true, "mod": true,
	"abs": true, "<": true, "<=": true, ">": true, ">=": true, "Int": true, "Bool": true, "Real": true,
}

func collectFreeSymbols(e smtExpr, bound map[string]bool) map[string]bool {
	out := make(map[string]bool)
	var walk func(node smtExpr, b map[string]bool)
	walk = func(node smtExpr, b map[string]bool) {
		if !node.isList {
			if node.isStr {
				return
			}
			sym := canonicalSMTSymbol(node.atom)
			if sym == "" || smtBuiltinSymbols[sym] || b[sym] {
				return
			}
			// Skip numeric literals.
			if sym[0] >= '0' && sym[0] <= '9' {
				return
			}
			out[sym] = true
			return
		}
		if len(node.list) == 0 {
			return
		}
		start := 0
		if !node.list[0].isList && !node.list[0].isStr {
			head := canonicalSMTSymbol(node.list[0].atom)
			if (head == "forall" || head == "exists") && len(node.list) == 3 && node.list[1].isList {
				nb := make(map[string]bool, len(b)+len(node.list[1].list))
				for k, v := range b {
					nb[k] = v
				}
				for _, decl := range node.list[1].list {
					if decl.isList && len(decl.list) == 2 && !decl.list[0].isList && !decl.list[0].isStr {
						nb[canonicalSMTSymbol(decl.list[0].atom)] = true
					}
				}
				walk(node.list[2], nb)
				return
			}
			if smtBuiltinSymbols[head] {
				start = 1
			}
		}
		for _, ch := range node.list[start:] {
			walk(ch, b)
		}
	}
	walk(e, bound)
	return out
}

// isImplicationFormula retains compatibility with internal callers and delegates
// to bounded let-expansion/folding + containsImplicationOrEquivalent.
func isImplicationFormula(e smtExpr) bool {
	norm, err := normalizeSMTForSoundness("formula", e)
	if err != nil {
		return true
	}
	return containsImplicationOrEquivalent(norm)
}

func isListWithHead(e smtExpr, want string) bool {
	return e.isList && len(e.list) > 0 && !e.list[0].isList && !e.list[0].isStr && canonicalSMTSymbol(e.list[0].atom) == want
}

func isNegationExpr(e smtExpr) bool {
	return isListWithHead(e, "not") && len(e.list) == 2
}

func isTrivialTautology(e smtExpr) bool {
	if norm, err := normalizeSMTForSoundness("tautology", e); err == nil {
		e = norm
	}
	if isBoolConst(e, "true") {
		return true
	}
	if !e.isList || len(e.list) == 0 || e.list[0].isList || e.list[0].isStr {
		return false
	}
	head := canonicalSMTSymbol(e.list[0].atom)
	switch head {
	case "not":
		return len(e.list) == 2 && isTrivialContradiction(e.list[1])
	case "or":
		for i, arg := range e.list[1:] {
			if isTrivialTautology(arg) {
				return true
			}
			for j := i + 1; j < len(e.list[1:]); j++ {
				if areComplementaryDisjuncts(arg, e.list[1+j]) {
					return true
				}
			}
		}
	case "and":
		if len(e.list) > 1 {
			allTaut := true
			for _, arg := range e.list[1:] {
				if !isTrivialTautology(arg) {
					allTaut = false
					break
				}
			}
			return allTaut
		}
	case "=":
		if len(e.list) == 3 && renderSMTExpr(e.list[1]) == renderSMTExpr(e.list[2]) {
			return true
		}
	}
	return false
}

func isTrivialContradiction(e smtExpr) bool {
	if isBoolConst(e, "false") {
		return true
	}
	if !e.isList || len(e.list) == 0 || e.list[0].isList || e.list[0].isStr {
		return false
	}
	head := canonicalSMTSymbol(e.list[0].atom)
	switch head {
	case "not":
		return len(e.list) == 2 && isBoolConst(e.list[1], "true")
	case "and":
		for _, arg := range e.list[1:] {
			if isTrivialContradiction(arg) {
				return true
			}
		}
	case "=":
		if len(e.list) == 3 {
			return (isBoolConst(e.list[1], "true") && isBoolConst(e.list[2], "false")) ||
				(isBoolConst(e.list[1], "false") && isBoolConst(e.list[2], "true"))
		}
	case "distinct":
		if len(e.list) == 3 {
			return (isBoolConst(e.list[1], "true") && isBoolConst(e.list[2], "true")) ||
				(isBoolConst(e.list[1], "false") && isBoolConst(e.list[2], "false"))
		}
	case "=>":
		return len(e.list) == 3 && isBoolConst(e.list[1], "true") && isTrivialContradiction(e.list[2])
	}
	return false
}

func canonicalSMTSymbol(atom string) string {
	s := atom
	if len(s) >= 2 && s[0] == '|' && s[len(s)-1] == '|' {
		s = s[1 : len(s)-1]
	}
	return strings.ToLower(s)
}

func isForbiddenCommandHead(head string) bool {
	if forbiddenFormulaCommands[head] {
		return true
	}
	return strings.HasPrefix(head, "declare-") || strings.HasPrefix(head, "define-")
}

func rejectCommandHeads(field string, e smtExpr) error {
	if !e.isList {
		return nil
	}
	if len(e.list) > 0 && !e.list[0].isList && !e.list[0].isStr {
		head := canonicalSMTSymbol(e.list[0].atom)
		if isForbiddenCommandHead(head) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("%s contains forbidden SMT-LIB command %q", field, head), false, nil)
		}
	}
	for _, child := range e.list {
		if err := rejectCommandHeads(field, child); err != nil {
			return err
		}
	}
	return nil
}

type smtTokenKind int

const (
	tokLParen smtTokenKind = iota
	tokRParen
	tokAtom
	tokString
)

type smtToken struct {
	kind smtTokenKind
	text string
}

func lexSMTLib(field, s string) ([]smtToken, error) {
	var tokens []smtToken
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		// Whitespace
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		// SMT-LIB line comment
		if c == ';' {
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		// Delimiters
		if c == '(' {
			tokens = append(tokens, smtToken{kind: tokLParen, text: "("})
			i++
			continue
		}
		if c == ')' {
			tokens = append(tokens, smtToken{kind: tokRParen, text: ")"})
			i++
			continue
		}
		// String literal with "" escape
		if c == '"' {
			start := i
			i++
			closed := false
			for i < n {
				if s[i] == '"' {
					if i+1 < n && s[i+1] == '"' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s has unclosed SMT-LIB string literal", field), false, nil)
			}
			tokens = append(tokens, smtToken{kind: tokString, text: s[start:i]})
			continue
		}
		// Quoted symbol |...|
		if c == '|' {
			start := i
			i++
			closed := false
			for i < n {
				if s[i] == '\\' {
					return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s contains illegal backslash in quoted SMT-LIB symbol", field), false, nil)
				}
				if s[i] == '|' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s has unclosed quoted SMT-LIB symbol", field), false, nil)
			}
			tokens = append(tokens, smtToken{kind: tokAtom, text: s[start:i]})
			continue
		}
		// Simple symbol, numeral, keyword, hex/bin literal
		start := i
		for i < n {
			ch := s[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '(' || ch == ')' || ch == ';' || ch == '"' || ch == '|' {
				break
			}
			i++
		}
		tokens = append(tokens, smtToken{kind: tokAtom, text: s[start:i]})
	}
	return tokens, nil
}

func parseSMTLibExprs(field, s string) ([]smtExpr, error) {
	tokens, err := lexSMTLib(field, s)
	if err != nil {
		return nil, err
	}
	pos := 0
	var parseOne func() (smtExpr, error)
	parseOne = func() (smtExpr, error) {
		tok := tokens[pos]
		pos++
		switch tok.kind {
		case tokLParen:
			var list []smtExpr
			for {
				if pos >= len(tokens) {
					return smtExpr{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s has unclosed '(' in SMT-LIB expression", field), false, nil)
				}
				if tokens[pos].kind == tokRParen {
					pos++
					return smtExpr{isList: true, list: list}, nil
				}
				elem, err := parseOne()
				if err != nil {
					return smtExpr{}, err
				}
				list = append(list, elem)
			}
		case tokRParen:
			return smtExpr{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s has unbalanced closing parenthesis", field), false, nil)
		case tokString:
			return smtExpr{isStr: true, atom: tok.text}, nil
		default:
			return smtExpr{atom: tok.text}, nil
		}
	}
	var out []smtExpr
	for pos < len(tokens) {
		expr, err := parseOne()
		if err != nil {
			return nil, err
		}
		out = append(out, expr)
	}
	return out, nil
}

func sanitizeComment(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ")
	return r.Replace(strings.TrimSpace(s))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
