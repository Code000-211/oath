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
	StatementMappings                  []StatementMapping `json:"statement_mappings"`
	RequiredStatementIDs               []string           `json:"required_statement_ids,omitempty"`
	OriginalExcludedFromReconstruction bool               `json:"original_excluded_from_reconstruction"`
	ReconstructionContextIncluded      []string           `json:"reconstruction_context_included,omitempty"`
	// Legacy bare-claim fields — explicitly refused when supporting artifacts are missing:
	ComparisonHash string `json:"comparison_hash,omitempty"`
	ReportedPass   bool   `json:"reported_pass,omitempty"`
}

// RoundtripQueries contains deterministically generated SMT-LIB equivalence and premise-SAT queries.
type RoundtripQueries struct {
	GeneratorVersion      string `json:"generator_version"`
	LeafID                string `json:"leaf_id"`
	EquivalenceQueryType  string `json:"equivalence_query_type"`
	EquivalenceExpected   string `json:"equivalence_expected"`
	EquivalenceQuery      string `json:"equivalence_query"`
	EquivalenceQuerySHA   string `json:"equivalence_query_sha256"`
	PremiseSATQueryType   string `json:"premise_sat_query_type"`
	PremiseSATExpected    string `json:"premise_sat_expected"`
	PremiseSATQuery       string `json:"premise_sat_query"`
	PremiseSATQuerySHA    string `json:"premise_sat_query_sha256"`
	OriginalFormulaSHA    string `json:"original_formula_sha256"`
	ReconstructedSHA      string `json:"reconstructed_formula_sha256"`
	InputDigest           string `json:"input_digest"`
	UsedTranslationLLM    bool   `json:"used_translation_llm"`
}

// forbiddenFormulaDirectives rejects SMT-LIB commands embedded inside raw formula terms.
var forbiddenFormulaDirectives = []string{
	"(check-sat",
	"(exit",
	"(reset",
	"(set-option",
	"(get-model",
	"(echo",
	"(set-logic",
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

	// Validate formula bytes as clean, balanced UTF-8 SMT-LIB terms free of control directives.
	origStr, err := validateSMTTerm("original_formula_bytes", in.OriginalFormulaBytes)
	if err != nil {
		return nil, err
	}
	reconStr, err := validateSMTTerm("reconstructed_formula_bytes", in.ReconstructedFormulaBytes)
	if err != nil {
		return nil, err
	}
	premiseStr := origStr
	if len(in.PremiseFormulaBytes) > 0 {
		premiseStr, err = validateSMTTerm("premise_formula_bytes", in.PremiseFormulaBytes)
		if err != nil {
			return nil, err
		}
	}
	if !utf8.ValidString(in.SharedSignature) || !utf8.ValidString(in.Domain) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "roundtrip signature and domain must be valid UTF-8", false, nil)
	}
	if strings.Contains(strings.ToLower(in.SharedSignature), "(check-sat") || strings.Contains(strings.ToLower(in.Domain), "(check-sat") {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "shared_signature and domain must not embed (check-sat)", false, nil)
	}

	// Validate typed statement mapping and check coverage of required statements.
	seenStmt := make(map[string]bool, len(in.StatementMappings))
	for _, m := range in.StatementMappings {
		if strings.TrimSpace(m.StatementID) == "" || strings.TrimSpace(m.NodeID) == "" || strings.TrimSpace(m.FormulaTerm) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "roundtrip statement mapping requires non-empty statement_id, node_id, and formula_term", false, nil)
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
	var eqBuf strings.Builder
	eqBuf.WriteString("; ")
	eqBuf.WriteString(RoundtripGeneratorVersion)
	eqBuf.WriteString(" equivalence query\n")
	eqBuf.WriteString("; leaf: ")
	eqBuf.WriteString(sanitizeComment(in.LeafID))
	eqBuf.WriteString("\n")
	eqBuf.WriteString(strings.TrimSpace(in.SharedSignature))
	eqBuf.WriteString("\n")
	eqBuf.WriteString(strings.TrimSpace(in.Domain))
	eqBuf.WriteString("\n")
	eqBuf.WriteString("(define-fun _oath_orig () Bool ")
	eqBuf.WriteString(origStr)
	eqBuf.WriteString(")\n")
	eqBuf.WriteString("(define-fun _oath_recon () Bool ")
	eqBuf.WriteString(reconStr)
	eqBuf.WriteString(")\n")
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
	satBuf.WriteString(strings.TrimSpace(in.SharedSignature))
	satBuf.WriteString("\n")
	satBuf.WriteString(strings.TrimSpace(in.Domain))
	satBuf.WriteString("\n")
	satBuf.WriteString("(assert ")
	satBuf.WriteString(premiseStr)
	satBuf.WriteString(")\n")
	satBuf.WriteString("(check-sat)\n")
	satQuery := satBuf.String()

	// Compute canonical input digest (excluding legacy bare-flag noise).
	mappingsCopy := append([]StatementMapping(nil), in.StatementMappings...)
	sort.Slice(mappingsCopy, func(i, j int) bool {
		return mappingsCopy[i].StatementID < mappingsCopy[j].StatementID
	})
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
		Signature: strings.TrimSpace(in.SharedSignature),
		Domain:    strings.TrimSpace(in.Domain),
		OrigSHA:   sha256Hex(in.OriginalFormulaBytes),
		ReconSHA:  sha256Hex(in.ReconstructedFormulaBytes),
		PremSHA:   sha256Hex([]byte(premiseStr)),
		Mappings:  mappingsCopy,
	})
	if err != nil {
		return nil, err
	}

	return &RoundtripQueries{
		GeneratorVersion:     RoundtripGeneratorVersion,
		LeafID:               in.LeafID,
		EquivalenceQueryType: "equivalence",
		EquivalenceExpected:  "unsat",
		EquivalenceQuery:     eqQuery,
		EquivalenceQuerySHA:  sha256Hex([]byte(eqQuery)),
		PremiseSATQueryType:  "premise_sat",
		PremiseSATExpected:   "sat",
		PremiseSATQuery:      satQuery,
		PremiseSATQuerySHA:   sha256Hex([]byte(satQuery)),
		OriginalFormulaSHA:   sha256Hex(in.OriginalFormulaBytes),
		ReconstructedSHA:     sha256Hex(in.ReconstructedFormulaBytes),
		InputDigest:          inputDigest,
		UsedTranslationLLM:   false,
	}, nil
}

func validateSMTTerm(field string, raw []byte) (string, error) {
	if !utf8.Valid(raw) {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s must be valid UTF-8", field), false, nil)
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s must not be empty", field), false, nil)
	}
	lower := strings.ToLower(s)
	for _, dir := range forbiddenFormulaDirectives {
		if strings.Contains(lower, dir) {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("%s contains forbidden SMT-LIB directive %q", field, dir), false, nil)
		}
	}
	depth := 0
	inString := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			if inString && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			inString = !inString
			continue
		}
		if inString {
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s has unbalanced closing parenthesis", field), false, nil)
			}
		}
	}
	if inString || depth != 0 {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("%s has unbalanced SMT-LIB expression", field), false, nil)
	}
	return s, nil
}

func sanitizeComment(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ")
	return r.Replace(strings.TrimSpace(s))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
